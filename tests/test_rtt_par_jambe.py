"""Le RTT appartient a la jambe de l'emetteur de l'ACK, a travers toute la CLI."""
import json
from pathlib import Path

import pytest
from dpkt.tcp import TH_ACK, TH_FIN, TH_PUSH, TH_RST, TH_SYN
from make_fixtures import CLIENT, SERVER, _tcp, write_pcap

from netverdict.cli import main
from netverdict.flows import build_flows
from netverdict.pcap import read_capture
from netverdict.signals import compute_signals


def _ouverture(debut, port, serveur_ms, client_ms, client=CLIENT, serveur=SERVER, service=443):
    synack = debut + serveur_ms / 1000
    return [
        _tcp(debut, client, serveur, port, service, TH_SYN, seq=1000),
        _tcp(synack, serveur, client, service, port, TH_SYN | TH_ACK, seq=2000, ack=1001),
        _tcp(synack + client_ms / 1000, client, serveur, port, service, TH_ACK, seq=1001, ack=2001),
    ]


def _echanges(trajet_ms, traitement_ms, ack_separe, ack_client_ms):
    port = 51300
    trames = _ouverture(0, port, trajet_ms, 0.1)
    c, s = 1001, 2001
    for seconde in range(1, 9):
        arrivee_ack = seconde + trajet_ms / 1000
        reponse = arrivee_ack + traitement_ms / 1000
        trames.append(_tcp(seconde, CLIENT, SERVER, port, 443, TH_PUSH | TH_ACK,
                           seq=c, ack=s, payload=b"q" * 100))
        c += 100
        if ack_separe:
            trames.append(_tcp(arrivee_ack, SERVER, CLIENT, 443, port, TH_ACK, seq=s, ack=c))
        trames.append(_tcp(reponse, SERVER, CLIENT, 443, port, TH_PUSH | TH_ACK,
                           seq=s, ack=c, payload=b"r" * 200))
        s += 200
        trames.append(_tcp(reponse + ack_client_ms / 1000, CLIENT, SERVER, port, 443,
                           TH_ACK, seq=c, ack=s))
    return trames


def _pcap(tmp_path, trames):
    path = tmp_path / "rtt.pcap"
    write_pcap(path, trames)
    return path


def _analyse(path, capsys, lang="en"):
    code = main(["analyze", str(path), "--json", "--lang", lang])
    return code, json.loads(capsys.readouterr().out)["flows"]


@pytest.mark.parametrize("trajet", [2, 10, 30, 80, 150, 260])
@pytest.mark.parametrize("ack_separe", [False, True])
def test_lien_stable_cote_client(tmp_path, capsys, trajet, ack_separe):
    path = _pcap(tmp_path, _echanges(trajet, 5, ack_separe, 0.1))
    code, (flux,) = _analyse(path, capsys)
    assert (code, flux["verdict"], flux["matches"][0]["rule"]) == (0, "RAS", "clean")
    s = flux["signals"]
    assert s["rtt_leg"] == "server"
    assert s["rtt_ms_min"] == pytest.approx(trajet)
    assert s["rtt_ms_p95"] == pytest.approx(trajet)
    assert s["rtt_samples"] == (9 if ack_separe else 1)
    assert s["rtt_samples_carried"] == (0 if ack_separe else 8)
    assert "rtt_flows_pooled" not in s


@pytest.mark.parametrize("traitement", [8, 30, 150])
@pytest.mark.parametrize("ack_client", [1, 40])
def test_le_temps_applicatif_porte_ne_devient_pas_un_rtt(tmp_path, capsys, traitement, ack_client):
    path = _pcap(tmp_path, _echanges(1, traitement, False, ack_client))
    code, (flux,) = _analyse(path, capsys)
    assert flux["signals"]["rtt_samples_carried"] == 8
    assert all(m["verdict"] != "RESEAU" for m in flux["matches"])
    obtenu = (code, flux["verdict"], flux["matches"][0]["rule"])
    admis = {(0, "RAS", "clean")}
    if ack_client == 40:
        admis.add((1, "AMBIGU", "latency-tail-unexplained"))
    assert obtenu in admis


@pytest.mark.parametrize(("flags", "octets", "seq", "ack", "attendu"), [
    (TH_ACK, b"", 1001, 0, 1),
    (TH_ACK, b"", 1001, 0xffffffff, 0),
    (TH_ACK, b"", 1002, 0, 0),
    (TH_ACK | TH_PUSH, b"bonjour", 1001, 0, 0),
    (TH_ACK | TH_FIN, b"", 1001, 0, 0),
    (TH_ACK | TH_RST, b"", 1001, 0, 0),
])
def test_seul_un_ack_pur_aux_numeros_de_la_poignee_date_le_synack(
        tmp_path, flags, octets, seq, ack, attendu):
    # La trace commence au SYN/ACK et sa sequence boucle a zero.
    trames = [
        _tcp(0, SERVER, CLIENT, 443, 51000, TH_SYN | TH_ACK, seq=0xffffffff, ack=1001),
        _tcp(.03, CLIENT, SERVER, 51000, 443, flags, seq=seq, ack=ack, payload=octets),
    ]
    (flux,) = build_flows(read_capture(_pcap(tmp_path, trames)))
    s = compute_signals(flux)
    assert s.handshake_rtt_ms is None
    assert s.rtt_samples == attendu
    assert s.rtt_leg == ("client" if attendu else "")
    assert s.rtt_samples_carried == int(bool(octets or flags & TH_FIN))
    if attendu:
        assert s.rtt_ms_p50 == pytest.approx(30)
        assert not s.rtt_haut_porte_par_ack_purs


@pytest.mark.parametrize(("flags", "data"), [(TH_ACK | TH_FIN, b""), (TH_ACK | TH_PUSH, b"r")])
def test_ack_porte_retire_les_segments_sans_datation_du_trajet(tmp_path, flags, data):
    trames = _ouverture(0, 51000, 125, 125)
    for i in range(2):
        trames.append(_tcp(1 + i*.01, CLIENT, SERVER, 51000, 443, TH_ACK,
                           seq=1001+10*i, ack=2001, payload=b"x"*10))
    trames += [_tcp(1.25, SERVER, CLIENT, 443, 51000, flags, seq=2001, ack=1021, payload=data),
               _tcp(1.5, SERVER, CLIENT, 443, 51000, TH_ACK, seq=2001+len(data), ack=1021)]
    (flow,) = build_flows(read_capture(_pcap(tmp_path, trames)))
    s = compute_signals(flow)
    assert (s.rtt_leg, s.rtt_samples, s.rtt_samples_carried) == ("server", 1, 2)
    assert s.rtt_ms_p95 == pytest.approx(125)


@pytest.mark.parametrize(("ack_synack", "jambe"), [(0, "client"), (123, "server")])
def test_ouverture_verifie_aussi_l_isn_client_quand_le_syn_est_capture(tmp_path, ack_synack, jambe):
    trames = [
        _tcp(0, CLIENT, SERVER, 51000, 443, TH_SYN, seq=0xffffffff),
        _tcp(.0001, SERVER, CLIENT, 443, 51000, TH_SYN | TH_ACK, seq=2000, ack=ack_synack),
        _tcp(.0801, CLIENT, SERVER, 51000, 443, TH_ACK, seq=ack_synack, ack=2001),
    ]
    (flow,) = build_flows(read_capture(_pcap(tmp_path, trames)))
    s = compute_signals(flow)
    assert s.rtt_leg == jambe
    assert s.rtt_ms_p50 == pytest.approx(80 if jambe == "client" else .1)


@pytest.mark.parametrize("repetition", [None, .04, .15])
def test_ack_ouverture_reordonne_et_synack_unique(tmp_path, repetition):
    syn, synack, confirmation = _ouverture(0, 51000, .125, 80)
    trames = [syn, synack,
              _tcp(.02, CLIENT, SERVER, 51000, 443, TH_PUSH | TH_ACK,
                   seq=1001, ack=2001, payload=b"requete"),
              confirmation,
              _tcp(.25, CLIENT, SERVER, 51000, 443, TH_ACK, seq=1001, ack=2001)]
    if repetition is not None:
        trames.append((repetition, synack[1]))
    (flow,) = build_flows(read_capture(_pcap(tmp_path, sorted(trames))))
    s = compute_signals(flow)
    assert s.handshake_rtt_ms == pytest.approx(.125)
    assert s.rtt_samples_carried == int(repetition is None)
    assert s.rtt_samples == 1
    assert s.rtt_leg == ("client" if repetition is None else "server")
    assert s.rtt_ms_p50 == pytest.approx(80 if repetition is None else .125)


def test_un_synack_avec_donnees_ne_fournit_pas_de_rtt_de_trajet(tmp_path):
    trames = [_tcp(0, CLIENT, SERVER, 51000, 443, TH_SYN, seq=1000),
              _tcp(.25, SERVER, CLIENT, 443, 51000, TH_SYN | TH_ACK,
                   seq=2000, ack=1001, payload=b"contenu")]
    (flow,) = build_flows(read_capture(_pcap(tmp_path, trames)))
    s = compute_signals(flow)
    assert s.handshake_rtt_ms == pytest.approx(250)
    assert s.rtt_leg == "" and s.rtt_samples == 0 and s.rtt_ms_min is None
    assert s.rtt_samples_carried == 1


def test_huit_ouvertures_stables_sont_jugees_separement(tmp_path, capsys):
    trames = []
    for i in range(8):
        trames.extend(_ouverture(i, 51000+i, .125, 30))
    code, flux = _analyse(_pcap(tmp_path, trames), capsys)
    assert code == 0 and len(flux) == 8
    for row in flux:
        s = row["signals"]
        assert row["matches"][0]["rule"] == "clean"
        assert s["rtt_leg"] == "client" and s["rtt_samples"] == 1
        assert s["rtt_ms_p50"] == pytest.approx(30)
        assert "rtt_flows_pooled" not in s


def test_des_connexions_de_latences_differentes_ne_se_pretent_aucune_mesure(tmp_path, capsys):
    delais = (5, 10, 30, 60, 80, 90, 150, 260)
    trames = []
    for i, delai in enumerate(delais):
        trames.extend(_ouverture(i, 51000+i, .125, delai))
    code, flux = _analyse(_pcap(tmp_path, trames), capsys)
    assert code == 0 and len(flux) == len(delais)
    for row in flux:
        s = row["signals"]
        assert row["matches"][0]["rule"] == "clean"
        assert (s["rtt_leg"], s["rtt_samples"]) == ("client", 1)
        assert s["rtt_ms_p50"] == pytest.approx(delais[s["cport"] - 51000])


def test_gigue_lab_mesures_et_verdict_de_chaque_flux(capsys):
    jitter = Path(__file__).parent / "fixtures" / "lab" / "jitter.pcap"
    code, flux = _analyse(jitter, capsys)
    # Code 0 : la seule alerte de cette capture venait du seul renvoi du flux
    # 37026, que le client a declare recu en double : il est tolere
    # (correction du banc du 03/12/2026). La gigue sur des connexions courtes
    # n'est signalee par aucune regle : limite ecrite au README.
    assert code == 0 and len(flux) == 8
    # Mesures en ms relues dans les trames. Avec une ou deux observations,
    # le percentile le plus proche donne ici la meme valeur pour min et p50.
    attendus = {
        36958: (1, 58.094, 58.094, "clean"),
        36968: (2, 28.477, 54.431, "clean"),
        36974: (2, 28.186, 84.748, None),
        36990: (1, 53.512, 53.512, "clean"),
        36994: (2, 44.440, 89.014, None),
        37008: (1, 20.693, 20.693, "clean"),
        37014: (1, 85.188, 85.188, "clean"),
        37026: (1, 55.372, 55.372, "clean"),
    }
    assert {row["signals"]["cport"] for row in flux} == set(attendus)
    for row in flux:
        s = row["signals"]
        n, minimum, p95, regle = attendus[s["cport"]]
        assert (s["rtt_leg"], s["rtt_samples"]) == ("client", n)
        assert s["rtt_ms_min"] == pytest.approx(minimum, abs=.001)
        assert s["rtt_ms_p50"] == pytest.approx(minimum, abs=.001)
        assert s["rtt_ms_p95"] == pytest.approx(p95, abs=.001)
        assert (row["matches"][0]["rule"] if row["matches"] else None) == regle


@pytest.mark.parametrize(("lang", "trajet", "exclue"), [
    ("en", "between the capture point and", "1 sample excluded"),
    ("fr", "entre le point de capture et", "1 mesure exclue"),
])
@pytest.mark.parametrize(("jambe", "delais", "regle"), [
    ("client", (12, 21, 53, 54, 55, 58, 70, 82), "rtt-degraded"),
    ("server", (5, 6, 8, 10, 10, 12, 14, 80), "latency-tail-unexplained"),
])
def test_les_preuves_nomment_la_jambe_dans_les_deux_langues(
        tmp_path, capsys, lang, trajet, exclue, jambe, delais, regle):
    # Une poignee et sept ACK purs sur le meme flux. Chaque ACK couvre
    # deux segments : les pics ne s'expliquent pas par un timer sur segment isole.
    serveur, client = (0.5, delais[0]) if jambe == "client" else (delais[0], 0.5)
    trames = _ouverture(0, 51000, serveur, client)
    src, dst = (SERVER, CLIENT) if jambe == "client" else (CLIENT, SERVER)
    sp, dp = (443, 51000) if jambe == "client" else (51000, 443)
    seq, ack = (2001, 1001) if jambe == "client" else (1001, 2001)
    for i, delai in enumerate(delais[1:], 1):
        for ts in (i, i + .0001):
            trames.append(_tcp(ts, src, dst, sp, dp, TH_ACK, seq=seq, ack=ack, payload=b"x" * 1000))
            seq += 1000
        trames.append(_tcp(i + delai / 1000, dst, src, dp, sp, TH_ACK, seq=ack, ack=seq))
    # Ce FIN accuse les derniers octets apres 900 ms. Meme la borne haute
    # de la preuve doit rester celle de la serie d'ACK purs.
    trames.extend([
        _tcp(8, src, dst, sp, dp, TH_ACK, seq=seq, ack=ack, payload=b"fin"),
        _tcp(8.9, dst, src, dp, sp, TH_FIN | TH_ACK, seq=ack, ack=seq + 3),
    ])
    path = _pcap(tmp_path, trames)
    code, flux = _analyse(path, capsys, lang)
    assert code == 1 and len(flux) == 1
    row = flux[0]
    assert row["matches"][0]["rule"] == regle
    s = row["signals"]
    assert (s["rtt_leg"], s["rtt_samples"], s["rtt_samples_carried"]) == (jambe, 15, 1)
    assert s["rtt_haut_max_ms"] == pytest.approx(max(delais))
    preuve = " ".join(row["matches"][0]["evidence"])
    assert f"{trajet} {s[jambe]}" in preuve and exclue in preuve


@pytest.mark.parametrize("min_serveur", [0, 125])
def test_departage_par_effectif_puis_serveur(tmp_path, min_serveur):
    trames = _ouverture(0, 51000, min_serveur, 125)
    (f,) = build_flows(read_capture(_pcap(tmp_path, trames)))
    assert compute_signals(f).rtt_leg == "server"
    trames.extend([_tcp(1, SERVER, CLIENT, 443, 51000, TH_ACK, seq=2001, ack=1001, payload=b"ok"),
                   _tcp(1.125, CLIENT, SERVER, 51000, 443, TH_ACK, seq=1001, ack=2003)])
    (f,) = build_flows(read_capture(_pcap(tmp_path, trames)))
    local = compute_signals(f)
    assert (local.rtt_leg, local.rtt_samples) == ("client", 2)



def _requetes_reponses(cote_capture, trajet_ms, differe_ms, n=8):
    """Lien STABLE a `trajet_ms` et ACK differes de `differe_ms`.

    cote_capture "serveur" : le client est distant ; il acquitte chaque
    reponse par un ACK pur differe (poste Windows : 200 ms).
    cote_capture "client" : le serveur est distant ; son application met
    300 ms a repondre, sa pile acquitte donc d'abord la requete seule."""
    r, d, port = trajet_ms / 1000, differe_ms / 1000, 51400
    if cote_capture == "serveur":
        trames = _ouverture(0, port, 0.1, trajet_ms)
    else:
        trames = _ouverture(0, port, trajet_ms, 0.1)
    c, s = 1001, 2001
    for t in range(1, n + 1):
        trames.append(_tcp(t, CLIENT, SERVER, port, 443, TH_PUSH | TH_ACK,
                           seq=c, ack=s, payload=b"q" * 100))
        c += 100
        if cote_capture == "serveur":
            trames.append(_tcp(t + .005, SERVER, CLIENT, 443, port, TH_PUSH | TH_ACK,
                               seq=s, ack=c, payload=b"r" * 500))
            s += 500
            trames.append(_tcp(t + .005 + r + d, CLIENT, SERVER, port, 443, TH_ACK,
                               seq=c, ack=s))
        else:
            trames.append(_tcp(t + r + d, SERVER, CLIENT, 443, port, TH_ACK, seq=s, ack=c))
            trames.append(_tcp(t + r + .3, SERVER, CLIENT, 443, port, TH_PUSH | TH_ACK,
                               seq=s, ack=c, payload=b"r" * 500))
            s += 500
            trames.append(_tcp(t + r + .3001, CLIENT, SERVER, port, 443, TH_ACK,
                               seq=c, ack=s))
    return trames


@pytest.mark.parametrize("cote_capture", ["serveur", "client"])
@pytest.mark.parametrize("trajet", [30, 80])
@pytest.mark.parametrize("differe", [40, 200])
def test_ack_differes_sur_une_jambe_distante_ne_sont_pas_une_gigue(
        tmp_path, capsys, cote_capture, trajet, differe):
    # Le plancher de la jambe (la poignee de main, 30 ou 80 ms) n'est pas une
    # mesure « haute » : seules le sont celles qui atteignent 20 ms et le
    # double de ce plancher. Sans cela la garde des ACK differes ne jouait
    # plus des que le trajet valait 20 ms, et un lien stable sortait « gigue
    # forte », RESEAU.
    path = _pcap(tmp_path, _requetes_reponses(cote_capture, trajet, differe))
    code, (flux,) = _analyse(path, capsys)
    regles = [m["rule"] for m in flux["matches"]]
    assert "rtt-degraded" not in regles
    assert (code, flux["verdict"], regles[0]) == (0, "RAS", "clean")
    s = flux["signals"]
    assert s["rtt_leg"] == ("client" if cote_capture == "serveur" else "server")
    assert s["rtt_ms_min"] == pytest.approx(trajet)
    assert s["rtt_ms_p50"] == pytest.approx(trajet + differe)
    if differe >= trajet:
        # Le plateau vaut au moins le double du plancher : la garde des ACK
        # differes le reconnait, mesure par mesure.
        assert s["rtt_haut_porte_par_ack_purs"] is True
        assert s["rtt_haut_sur_segment_isole"] is True
        assert s["rtt_haut_max_ms"] == pytest.approx(trajet + differe)
    else:
        # 80 ms puis 120 ms : rien n'atteint le double du plancher, et le
        # rapport mediane / minimum (1,5) ne declenche aucune regle.
        assert s["rtt_haut_max_ms"] is None


def test_une_dispersion_reelle_sur_une_jambe_distante_reste_un_verdict_reseau(tmp_path, capsys):
    # Contre-epreuve du test precedent : meme plancher a 30 ms, mais les
    # acquittements tardifs couvrent DEUX segments. Aucun timer d'ACK differe
    # ne s'arme dans ce cas (RFC 1122) : l'attente vient du chemin.
    port = 51401
    trames = _ouverture(0, port, 0.1, 30)
    s = 2001
    for i, delai in enumerate([30, 30, 150, 150, 160, 150, 170, 150, 150, 160]):
        t = 1 + i
        for k in range(2):
            trames.append(_tcp(t + k * .0001, SERVER, CLIENT, 443, port, TH_ACK,
                               seq=s, ack=1001, payload=b"d" * 1000))
            s += 1000
        trames.append(_tcp(t + .0001 + delai / 1000, CLIENT, SERVER, port, 443, TH_ACK,
                           seq=1001, ack=s))
    path = _pcap(tmp_path, trames)
    code, (flux,) = _analyse(path, capsys)
    assert (code, flux["verdict"], flux["matches"][0]["rule"]) == (1, "RESEAU", "rtt-degraded")
    s_ = flux["signals"]
    assert s_["rtt_leg"] == "client"
    assert s_["rtt_ms_min"] == pytest.approx(30)
    assert s_["rtt_haut_sur_segment_isole"] is False


def _diffusion(plancher_ms, palier_ms, cumulatif_ms):
    """Un segment par seconde, acquitte seul apres `palier_ms`. Seul le
    premier acquittement couvre deux segments, apres `cumulatif_ms`."""
    port = 51402
    trames = _ouverture(0, port, 0.1, plancher_ms)
    s = 2001
    for i, delai in enumerate([cumulatif_ms] + [palier_ms] * 8):
        t = 1 + i
        n = 2 if i == 0 else 1
        for k in range(n):
            trames.append(_tcp(t + k * .0001, SERVER, CLIENT, 443, port, TH_PUSH | TH_ACK,
                               seq=s, ack=1001, payload=b"v" * 1000))
            s += 1000
        trames.append(_tcp(t + (n - 1) * .0001 + delai / 1000, CLIENT, SERVER, port, 443,
                           TH_ACK, seq=1001, ack=s))
    return trames


@pytest.mark.parametrize(("plancher", "cumulatif", "regle"), [
    (0.3, 10.3, "clean"), (30, 40, "clean"), (30, 150, "rtt-degraded")])
def test_limite_assumee_palier_porte_par_des_segments_isoles(
        tmp_path, capsys, plancher, cumulatif, regle):
    # Huit segments envoyes seuls, chacun acquitte 120 ms au-dessus du
    # plancher. Depuis un seul point de capture, deux lectures : un timer
    # d'ACK differe chez le recepteur, ou un trajet qui s'est allonge. Les
    # paquets sont les memes. Le flux n'est donc pas accuse, a 30 ms de
    # plancher comme a 0,3 ms (ou la 0.9.0 rendait deja ce verdict). Limite
    # ecrite au README.
    # Troisieme cas : un seul acquittement tardif couvrant DEUX segments
    # leve le doute (aucun timer ne s'arme alors), et le verdict est RESEAU.
    path = _pcap(tmp_path, _diffusion(plancher, plancher + 120, cumulatif))
    code, (flux,) = _analyse(path, capsys)
    assert flux["matches"][0]["rule"] == regle
    assert code == (1 if regle == "rtt-degraded" else 0)
    s = flux["signals"]
    assert s["rtt_ms_min"] == pytest.approx(plancher)
    assert s["rtt_ms_p50"] == pytest.approx(plancher + 120)
    assert s["rtt_haut_sur_segment_isole"] is (regle == "clean")
