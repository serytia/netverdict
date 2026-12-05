"""Estimation de la charge TCP/53 sur les trames a champ de longueur IP nul.

Une sonde pktmon sur Windows Server 2025 a limite les trames a 128 octets
pendant un transfert sur le port 80. Les 19 grands envois observes avaient
une longueur IPv4 nulle. Les captures TCP/53 de ces tests sont synthetiques.
Les deux grandes reponses IPv4 de type A n'ont aucun suffixe apres
TCP. Leur longueur d'origine permet de retrouver la charge lorsqu'elle
depasse la longueur gardee. Le compteur peut utiliser cette estimation.
Le champ payload_len conserve sa valeur historique.
"""
import json
import socket
import struct

import pytest
from dpkt.tcp import TH_ACK, TH_PUSH, TH_SYN

from netverdict.cli import main
from netverdict.pcap import read_capture
from test_dns_tcp_coupe import _connexion4, _dns, _nom, _tcp6_sll2, _tcp_dns

PA = TH_PUSH | TH_ACK
LINKTYPE_ETHERNET, LINKTYPE_SLL2 = 1, 276


# ------------------------------------------------------------------ ecriture
def _ecrit(chemin, trames, snaplen=None, forme="pcap_le", orig_vraie=True, linktype=LINKTYPE_ETHERNET,
           options=False):
    """Garde au plus snaplen octets par trame (262144 par defaut ou si la valeur vaut zero).
    Avec orig_vraie faux, inscrit la taille gardee dans le champ d'origine.
    Avec options vrai, ajoute un commentaire a chaque bloc de paquet pcapng.
    """
    snaplen = snaplen or 262144
    recs = []
    for ts, buf in sorted(trames, key=lambda p: p[0]):
        pris = buf[:snaplen]
        recs.append((ts, pris, len(buf) if orig_vraie else len(pris)))
    with open(chemin, "wb") as f:
        if forme.startswith("pcap_"):
            e = ">" if forme.endswith("_be") else "<"
            nano = "nano" in forme
            f.write(struct.pack(e + "IHHiIII", 0xA1B23C4D if nano else 0xA1B2C3D4, 2, 4, 0, 0, snaplen,
                                linktype))
            for ts, pris, orig in recs:
                sec = int(ts)
                frac = int(round((ts - sec) * (1e9 if nano else 1e6)))
                f.write(struct.pack(e + "IIII", sec, frac, len(pris), orig) + pris)
        else:
            e = ">" if forme.endswith("_be") else "<"
            f.write(struct.pack(e + "IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28))
            f.write(struct.pack(e + "IIHHII", 1, 20, linktype, 0, snaplen, 20))
            for ts, pris, orig in recs:
                us = int(round(ts * 1e6))
                bourre = pris + b"\x00" * (-len(pris) % 4)
                if options:   # opt_comment « essai », puis opt_endofopt
                    bourre += struct.pack(e + "HH", 1, 5) + b"essai\x00\x00\x00" + struct.pack(e + "HH", 0, 0)
                n = 32 + len(bourre)
                if forme.startswith("pcapng_pb"):
                    corps = struct.pack(e + "HHIIII", 0, 0, us >> 32, us & 0xFFFFFFFF, len(pris), orig)
                    f.write(struct.pack(e + "II", 2, n) + corps + bourre + struct.pack(e + "I", n))
                else:
                    corps = struct.pack(e + "IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(pris), orig)
                    f.write(struct.pack(e + "II", 6, n) + corps + bourre + struct.pack(e + "I", n))
    return chemin


def _json(capsys, chemin):
    capsys.readouterr()
    code = main(["analyze", str(chemin), "--json"])
    d = json.loads(capsys.readouterr().out)
    return code, sorted(m["rule"] for e in d["dns"] for m in e["matches"]), d["stats"]["dns_tcp_cut"]


def _longueur_ip_nulle(trame):
    """Met a zero la longueur totale IPv4 dans une trame Ethernet sans VLAN."""
    assert trame[12:14] == b"\x08\x00"
    return trame[:16] + b"\x00\x00" + trame[18:]


# ------------------------------------------------------------------ la scene
N1, N2 = _nom(10), "z" * 5 + ".test"
R1 = _tcp_dns(_dns(0x9001, N1, True, 0, "10.1.2.3") + b"\x00" * 1754)
R2 = _tcp_dns(_dns(0x9002, N2, True, 0, "10.1.2.4") + b"\x00" * 2354)


def _scene(port=53):
    """Deux questions (60 octets ensemble), puis deux reponses de 1 800 et 2 400 octets.
    Seules les reponses ont une longueur IPv4 nulle et depassent 128 octets par trame.
    """
    assert (len(R1), len(R2)) == (1800, 2400)
    questions = _tcp_dns(_dns(0x9001, N1)) + _tcp_dns(_dns(0x9002, N2))
    assert len(questions) == 60
    trames = _connexion4([(questions, [R1, R2])], fin_a=6.0)
    for i in (4, 5):
        ts, trame = trames[i]
        trames[i] = (ts, _longueur_ip_nulle(trame))
    if port != 53:
        trames = [(ts, t[:34] + _ports(t[34:38], port) + t[38:]) for ts, t in trames]
    return trames


def _ports(deux, port):
    sp, dp = struct.unpack(">HH", deux)
    return struct.pack(">HH", port if sp == 53 else sp, port if dp == 53 else dp)


FORMES = ["pcap_le", "pcap_be", "pcap_nano", "pcap_nano_be", "pcapng_le", "pcapng_be", "pcapng_pb_le",
          "pcapng_pb_be"]


@pytest.mark.parametrize("forme", FORMES)
def test_reponses_a_longueur_ip_nulle_seules_coupees_sont_comptees(tmp_path, capsys, forme):
    # A 128, la seconde reponse devient illisible et dns-no-answer remplace dns-clean.
    # Le code et le compteur passent tous deux de 0 a 1 entre les deux fichiers.
    ext = ".pcapng" if forme.startswith("pcapng") else ".pcap"
    entier = _json(capsys, _ecrit(tmp_path / ("entier" + ext), _scene(), None, forme))
    coupe = _json(capsys, _ecrit(tmp_path / ("s128" + ext), _scene(), 128, forme))
    assert entier == (0, ["dns-clean", "dns-clean"], 0)
    assert coupe == (1, ["dns-clean", "dns-no-answer"], 1)


def test_seul_le_compteur_change_avec_la_longueur_d_origine(tmp_path, capsys):
    chemin = tmp_path / "meme-capture.pcap"
    rapports = []
    for connue in (True, False):
        _ecrit(chemin, _scene(), 128, orig_vraie=connue)
        capsys.readouterr()
        code = main(["analyze", str(chemin), "--json"])
        objet = json.loads(capsys.readouterr().out)
        compteur = objet["stats"].pop("dns_tcp_cut")
        rapports.append((code, compteur, objet))
    assert [r[:2] for r in rapports] == [(1, 1), (1, 0)]
    assert rapports[0][2] == rapports[1][2]


def test_sans_longueur_d_origine_le_sens_reste_muet(tmp_path, capsys):
    # L'origine vaut la taille gardee et les deux reponses ont un champ IPv4 nul.
    # Aucun segment de cette connexion ne presente de deficit exploitable par le compteur.
    coupe = _json(capsys, _ecrit(tmp_path / "s128.pcap", _scene(), 128, orig_vraie=False))
    assert coupe == (1, ["dns-clean", "dns-no-answer"], 0)


@pytest.mark.parametrize("longueur, plusieurs, attendu", [
    (3000, False, 1), (9000, False, 0), (9000, True, 1),
])
def test_garde_sans_longueur_d_origine(tmp_path, capsys, longueur, plusieurs, attendu):
    question = _tcp_dns(_dns(0x9501, N1))
    corps = _dns(0x9501, N1, True)
    if plusieurs:
        grande = _tcp_dns(corps) * (longueur // 30)
    else:
        grande = _tcp_dns(corps + b"\x00" * (longueur - 30))
    assert len(grande) == longueur
    suite = _tcp_dns(_dns(0x9502, N2, True, 0, "10.1.2.3"))
    trames = _connexion4([(question, [grande, suite])])
    ts, trame = trames[4]
    trames[4] = (ts, _longueur_ip_nulle(trame))
    chemin = _ecrit(tmp_path / "sans-origine.pcap", trames, 96, orig_vraie=False)
    assert read_capture(chemin).tcp_packets[4].payload_len_trame is None
    assert _json(capsys, chemin)[2] == attendu


@pytest.mark.parametrize("forme", FORMES)
def test_read_capture_deduit_la_charge_de_la_trame(tmp_path, forme):
    ext = ".pcapng" if forme.startswith("pcapng") else ".pcap"
    cap = read_capture(_ecrit(tmp_path / ("s128" + ext), _scene(), 128, forme))
    lues = [(p.payload_len, p.payload_len_trame) for p in cap.tcp_packets]
    # Pour les deux reponses, payload_len reste a 74 octets (128 - 14 - 20 - 20).
    assert lues == [(0, None), (0, None), (0, None), (60, None), (74, 1800), (74, 2400), (0, None),
                    (0, None), (0, None), (0, None)]
    # Capture entiere : rien n'est coupe, rien a deduire.
    cap = read_capture(_ecrit(tmp_path / ("entier" + ext), _scene(), None, forme))
    assert [p.payload_len_trame for p in cap.tcp_packets] == [None] * 10
    assert [p.payload_len for p in cap.tcp_packets][4:6] == [1800, 2400]


def test_hors_du_port_53_rien_n_est_deduit(tmp_path):
    # Sur 8053, ces deux reponses gardent leur longueur de 74 sans estimation supplementaire.
    cap = read_capture(_ecrit(tmp_path / "s128.pcap", _scene(port=8053), 128))
    assert [p.payload_len_trame for p in cap.tcp_packets] == [None] * 10
    assert [p.payload_len for p in cap.tcp_packets][4:6] == [74, 74]


def test_deduction_suit_les_en_tetes_decodes(tmp_path):
    ts, ethernet = _scene()[4]
    ip = ethernet[14:]
    vlan = ethernet[:12] + b"\x81\x00\x00\x01" + ethernet[12:]
    ip_options = b"\x46" + ip[1:20] + b"\x01\x01\x01\x00" + ip[20:]
    sll = struct.pack(">HHH8sH", 0, 1, 6, b"\x02" * 6, 0x0800) + ip
    _, sll2 = _tcp6_sll2(ts, False, PA, 5000, 1001, b"x" * 1800)
    hbh = b"\x06\x00\x01\x04\x00\x00\x00\x00"
    sll2_ext = sll2[:24] + b"\x00\x00\x00" + sll2[27:60] + hbh + sll2[60:]
    cas = [("raw", 101, ip, 88), ("sll", 113, sll, 72), ("vlan", 1, vlan, 70),
           ("ip4opts", 1, ethernet[:14] + ip_options, 70), ("ip6hbh", 276, sll2_ext, 28)]
    for nom, lien, trame, charge in cas:
        chemin = _ecrit(tmp_path / (nom + ".pcap"), [(ts, trame)], 128, linktype=lien)
        paquets = read_capture(chemin).tcp_packets
        assert [(p.payload_len, p.payload_len_trame) for p in paquets] == [(charge, 1800)], nom


def test_options_tcp_coupees_ne_comptent_pas_dans_la_charge(tmp_path):
    # Dans cette trame SLL2/IPv6, les horodatages portent les en-tetes a 92 octets. A 84,
    # huit octets d'options et toute la charge manquent. La trame d'essai n'a aucun suffixe.
    c, s = 1000, 5000
    q = _tcp_dns(_dns(0x9101, N1))
    r = _tcp_dns(_dns(0x9101, N1, True, 0, "10.1.2.3") + b"\x00" * 1754)
    trames = [_tcp6_sll2(0.000, True, TH_SYN, c, 0),
              _tcp6_sll2(0.001, False, TH_SYN | TH_ACK, s, c + 1),
              _tcp6_sll2(0.002, True, TH_ACK, c + 1, s + 1),
              _tcp6_sll2(0.010, True, PA, c + 1, s + 1, q),
              _tcp6_sll2(0.014, False, PA, s + 1, c + 1 + len(q), r)]
    ts, trame = trames[4]
    assert trame[20] >> 4 == 6
    trames[4] = (ts, trame[:24] + b"\x00\x00" + trame[26:])   # longueur de charge IPv6 nulle
    cap = read_capture(_ecrit(tmp_path / "s84.pcap", trames, 84, linktype=LINKTYPE_SLL2))
    reponse = cap.tcp_packets[4]
    assert (reponse.payload_len, reponse.payload_len_trame) == (0, 1800)
    # Les quatre autres trames ont un champ de longueur IPv6 non nul, meme limitees a 84.
    assert [p.payload_len_trame for p in cap.tcp_packets[:4]] == [None] * 4
    cap = read_capture(_ecrit(tmp_path / "s128.pcap", trames, 128, linktype=LINKTYPE_SLL2))
    reponse = cap.tcp_packets[4]
    assert (reponse.payload_len, reponse.payload_len_trame) == (36, 1800)


@pytest.mark.parametrize("forme", [f for f in FORMES if f.startswith("pcapng")])
def test_blocs_pcapng_a_options_et_snaplen_impair(tmp_path, forme):
    # Chaque bloc de reponse contient 127 octets de trame, un octet de bourrage et des
    # options. La taille totale repetee en fin de bloc permet de remonter a son debut.
    cap = read_capture(_ecrit(tmp_path / "s127.pcapng", _scene(), 127, forme, options=True))
    assert [(p.payload_len, p.payload_len_trame) for p in cap.tcp_packets][4:6] == [(73, 1800), (73, 2400)]


@pytest.mark.parametrize("forme", ["pcapng_le", "pcapng_pb_be"])
def test_blocs_intercalaires_entre_deux_reponses(tmp_path, forme):
    chemin = _ecrit(tmp_path / "intercales.pcapng", _scene()[4:6], 127, forme, options=True)
    brut = chemin.read_bytes()
    e = ">" if forme.endswith("_be") else "<"
    suite = 48 + struct.unpack_from(e + "I", brut, 52)[0]

    def bloc(typ, corps):
        n = len(corps) + 12
        return struct.pack(e + "II", typ, n) + corps + struct.pack(e + "I", n)

    isb = bloc(5, struct.pack(e + "III", 0, 0, 0))
    nrb = bloc(4, struct.pack(e + "HH", 0, 0))
    spb = bloc(3, struct.pack(e + "I", 4) + b"test")
    deuxieme = bytearray(brut[suite:])
    interface_fmt = "H" if forme.startswith("pcapng_pb") else "I"
    struct.pack_into(e + interface_fmt, deuxieme, 8, 1)
    section1 = brut[:suite] + isb + nrb + spb + brut[28:48] + deuxieme
    section2 = brut[:48] + brut[suite:]
    chemin.write_bytes(section1 + section2)
    cap = read_capture(chemin)
    assert [(p.payload_len, p.payload_len_trame) for p in cap.tcp_packets] == [
        (73, 1800), (73, 2400), (73, 2400),
    ]


def test_envoi_du_client_a_longueur_ip_nulle(tmp_path):
    # Question synthetique de 1 800 octets a champ de longueur IPv4 nul, destination TCP/53.
    q = _tcp_dns(_dns(0x9401, N1) + b"\x00" * 1770)
    assert len(q) == 1800
    trames = _connexion4([(q, [_tcp_dns(_dns(0x9401, N1, True, 0, "10.1.2.3"))])], fin_a=6.0)
    ts, trame = trames[3]
    trames[3] = (ts, _longueur_ip_nulle(trame))
    cap = read_capture(_ecrit(tmp_path / "s128.pcap", trames, 128))
    question = cap.tcp_packets[3]
    assert (question.dport, question.payload_len, question.payload_len_trame) == (53, 74, 1800)


def test_charge_deduite_depuis_tous_les_octets_rendus_par_dpkt(tmp_path):
    question = _tcp_dns(_dns(0x9601, N1))
    reponse = _tcp_dns(_dns(0x9601, N1, True) + b"\x00" * 11970)
    assert len(reponse) == 12000
    ts, trame = _connexion4([(question, [reponse])])[4]
    trame = _longueur_ip_nulle(trame)
    chemin = _ecrit(tmp_path / "s9054.pcap", [(ts, trame)], 9054)
    paquet, = read_capture(chemin).tcp_packets
    assert (paquet.payload_len, len(paquet.payload), paquet.payload_len_trame) == (9000, 8192, 12000)


def test_longueur_ip_non_nulle_mais_trop_courte_ne_donne_rien(tmp_path, capsys):
    # En IPv6, plen annonce 20 octets, alors que l'en-tete TCP en annonce 32. Le champ IP
    # non nul exclut la deduction depuis la trame, en entier comme a 128.
    c, s = 1000, 5000
    q = _tcp_dns(_dns(0x9301, N1))
    r = _tcp_dns(_dns(0x9301, N1, True, 0, "10.1.2.3") + b"\x00" * 1754)
    trames = [_tcp6_sll2(0.000, True, TH_SYN, c, 0),
              _tcp6_sll2(0.001, False, TH_SYN | TH_ACK, s, c + 1),
              _tcp6_sll2(0.002, True, TH_ACK, c + 1, s + 1),
              _tcp6_sll2(0.010, True, PA, c + 1, s + 1, q),
              _tcp6_sll2(0.014, False, PA, s + 1, c + 1 + len(q), r)]
    ts, trame = trames[4]
    trames[4] = (ts, trame[:24] + struct.pack(">H", 20) + trame[26:])
    for snaplen in (None, 128):
        chemin = _ecrit(tmp_path / f"s{snaplen}.pcap", trames, snaplen, linktype=LINKTYPE_SLL2)
        assert read_capture(chemin).tcp_packets[4].payload_len_trame is None
        assert _json(capsys, chemin)[2] == 0


def test_ipv4_non_nulle_plus_courte_que_ses_en_tetes(tmp_path, capsys):
    ts, trame = _scene()[4]
    trame = bytearray(trame)
    struct.pack_into(">H", trame, 16, 40)
    trame[46] = 8 << 4
    for limite in (None, 96):
        chemin = _ecrit(tmp_path / f"ipv4-{limite}.pcap", [(ts, bytes(trame))], limite)
        paquets = read_capture(chemin).tcp_packets
        assert [(p.payload_len, p.payload_len_trame) for p in paquets] == [(0, None)]
        assert _json(capsys, chemin)[2] == 0


def test_aucune_longueur_deduite_si_le_segment_tcp_est_plus_court_que_son_en_tete_declare(tmp_path):
    # La longueur IPv4 est nulle. TCP annonce 60 octets d'en-tete, mais seuls 30 octets
    # suivent IPv4 avant la fin de la trame de 64 octets. A 60, l'estimation serait negative.
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 0, 1, 0, 64, 6, 0, socket.inet_aton("10.1.2.53"),
                     socket.inet_aton("10.1.2.9"))
    tcp = struct.pack(">HHIIBBHHH", 53, 55000, 5000, 1000, 15 << 4, PA, 65535, 0, 0) + b"\x01" * 10
    trame = b"\x02" * 12 + b"\x08\x00" + ip + tcp
    assert len(trame) == 64
    cap = read_capture(_ecrit(tmp_path / "s60.pcap", [(0.0, trame)], 60))
    assert [(p.payload_len, p.payload_len_trame) for p in cap.tcp_packets] == [(0, None)]


@pytest.mark.parametrize("longueur, attendu", [(91, None), (92, 0), (93, 1)])
def test_deduction_a_la_fin_des_options_tcp(tmp_path, longueur, attendu):
    ts, trame = _tcp6_sll2(0, False, TH_ACK, 5000, 1001, b"x")
    trame = (trame[:24] + b"\x00\x00" + trame[26:])[:longueur]
    chemin = _ecrit(tmp_path / "s84.pcap", [(ts, trame)], 84, linktype=LINKTYPE_SLL2)
    paquets = read_capture(chemin).tcp_packets
    assert [(p.payload_len, p.payload_len_trame) for p in paquets] == [(0, attendu)]


def test_derniere_trame_tronquee_par_la_fin_du_fichier(tmp_path):
    # Dans ce pcap classique tronque, le dernier enregistrement annonce 128 octets gardes
    # et dpkt n'en rend que 108. Aucune charge n'est deduite pour ce dernier paquet.
    chemin = _ecrit(tmp_path / "s128.pcap", _scene()[:5], 128)
    donnees = chemin.read_bytes()
    chemin.write_bytes(donnees[:-20])
    cap = read_capture(chemin)
    assert [p.payload_len_trame for p in cap.tcp_packets] == [None, None, None, None, None]


def test_dernier_enregistrement_incomplet_a_longueur_ip_positive(tmp_path, capsys):
    questions = _tcp_dns(_dns(0x9701, N1), _dns(0x9702, N2))
    reponses = _tcp_dns(_dns(0x9701, N1, True), _dns(0x9702, N2, True))
    assert len(questions) == len(reponses) == 60
    trames = _connexion4([(questions, [reponses])])[:5]
    chemin = _ecrit(tmp_path / "copie-incomplete.pcap", trames)
    assert _json(capsys, chemin)[2] == 0
    chemin.write_bytes(chemin.read_bytes()[:-20])
    dernier = read_capture(chemin).tcp_packets[-1]
    assert (dernier.payload_len, len(dernier.payload), dernier.payload_len_trame) == (60, 40, None)
    assert _json(capsys, chemin)[2] == 1
