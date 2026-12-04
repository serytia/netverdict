"""Deux corrections designees par le banc de verite du 03/12/2026.

Le banc : du trafic reel entre trois machines, la verite de chaque essai prise
dans les compteurs des noyaux des deux bouts.

1. Un renvoi que le pair declare avoir recu en double (DSACK, RFC 2883) etait
   compte comme n'importe quelle retransmission, sans que rien ne dise le
   DSACK. Sur un echange court, un seul suffisait a faire sortir un flux sain
   du verdict « transport sain ». Desormais ces renvois sont comptes A PART
   (sans quitter le compte des retransmissions), les alertes disent combien ils
   sont, et un flux dont le SEUL renvoi est dans ce cas reste un transport
   sain, s'il ne montre aucun autre paquet reemis et compte au moins 20
   segments. Rien de plus : trois relectures adverses (04/12/2026) ont montre,
   captures a l'appui, qu'un DSACK ne prouve pas que l'original etait arrive
   a temps, et qu'une tolerance sans ces deux bornes rendait sains un chemin
   mort et une capture prise sous gigue.
2. Un envoi du client que le serveur acquitte et auquel il ne repond pas etait
   rendu « transport sain : le probleme n'est pas dans cette conversation »
   (onze prises sur onze). Le rapport dit desormais le fait. Il n'en fait
   pas une alerte : dans une capture, un long-poll sain a la meme forme.
"""
import io
import itertools
import json
import socket
import struct
from pathlib import Path

import dpkt
import pytest
import yaml
from dpkt.tcp import TH_ACK, TH_FIN, TH_PUSH, TH_RST, TH_SYN
from make_fixtures import CLIENT, SERVER, write_pcap
from rich.console import Console

from netverdict.cli import main
from netverdict.flows import build_flows
from netverdict.pcap import _bloc_dsack, read_capture
from netverdict.report import render_console
from netverdict.rules.engine import Rule, RuleError, evaluate, load_rules
from netverdict.signals import compute_signals

M = 0xFFFFFFFF
PA = TH_PUSH | TH_ACK
_ident = itertools.count(1)


def _seg(ts, src, dst, sport, dport, flags, seq, ack, charge=0, sack=(), win=65535):
    """Un segment TCP, avec ses blocs SACK quand il en porte."""
    opts = b""
    if sack:
        corps = b"".join(struct.pack(">II", g & M, d & M) for g, d in sack)
        opts = b"\x01\x01" + bytes([5, 2 + len(corps)]) + corps
    seg = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, seq=seq & M, ack=ack & M, win=win)
    seg.opts = opts
    seg.off = 5 + len(opts) // 4
    seg.data = b"x" * charge
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst),
                    p=dpkt.ip.IP_PROTO_TCP, ttl=64, id=next(_ident) & 0xFFFF)
    ip.data = seg
    ip.len = 20 + 20 + len(opts) + charge
    eth = dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x04" * 6, type=dpkt.ethernet.ETH_TYPE_IP)
    eth.data = ip
    return (ts, bytes(eth))


def _c(ts, port, flags, seq, ack, charge=0, sack=(), service=5999):
    return _seg(ts, CLIENT, SERVER, port, service, flags, seq, ack, charge, sack)


def _s(ts, port, flags, seq, ack, charge=0, sack=(), service=5999):
    return _seg(ts, SERVER, CLIENT, service, port, flags, seq, ack, charge, sack)


def _ouverture(t, port, c0, s0, service=5999):
    return [_c(t, port, TH_SYN, c0, 0, service=service),
            _s(t + 0.0010, port, TH_SYN | TH_ACK, s0, c0 + 1, service=service),
            _c(t + 0.0011, port, TH_ACK, c0 + 1, s0 + 1, service=service)]


def _analyse(tmp_path, trames, capsys, lang="fr"):
    chemin = tmp_path / "banc.pcap"
    write_pcap(chemin, sorted(trames, key=lambda x: x[0]))
    code = main(["analyze", str(chemin), "--json", "--lang", lang])
    flux = json.loads(capsys.readouterr().out)["flows"]
    return code, {str(f["signals"]["cport"]): f for f in flux}, flux


def _signaux(tmp_path, trames, t_fin=None):
    chemin = tmp_path / "banc.pcap"
    write_pcap(chemin, sorted(trames, key=lambda x: x[0]))
    cap = read_capture(chemin)
    return [compute_signals(fl, cap.t_fin_fiable if t_fin is None else t_fin) for fl in build_flows(cap)]


def _regle(flux):
    return (flux["verdict"], flux["matches"][0]["rule"])


# --------------------------------------------------------------------------
# 1. Le renvoi que le pair declare avoir recu en double (DSACK)
# --------------------------------------------------------------------------

def _echanges_courts(cote, renvois=(7,), dsack=True, tours=20, c0=1000, s0=5000, bloc=None):
    """Des echanges de 200 octets contre 2000. Aux tours choisis, le serveur
    renvoie la fin de sa reponse (772 octets) une dizaine de millisecondes
    apres l'avoir emise ; le client acquitte, et signale par un DSACK qu'il a
    recu ces octets deux fois. `cote` = le point de capture : cote serveur,
    l'accuse arrive apres le depart du renvoi ; cote client, il part avant
    l'arrivee du renvoi. `bloc` impose le bloc DSACK du client, ou la liste de
    ses blocs SACK. `dsack` : vrai, faux, ou les tours dont le renvoi est
    declare recu en double."""
    port = 50100
    trames = _ouverture(0.0, port, c0, s0)
    c, s = c0 + 1, s0 + 1
    for k in range(tours):
        t = 1.0 + 0.3 * k
        fin = s + 2000
        avec = dsack if isinstance(dsack, bool) else k in dsack
        signale = (bloc if isinstance(bloc, list) else [bloc or (s + 1228, fin)]) if avec else ()
        if cote == "serveur":
            trames += [_c(t, port, PA, c, s, 200), _s(t + 0.0003, port, PA, s, c + 200, 2000)]
            if k in renvois:
                trames += [_s(t + 0.0101, port, PA, s + 1228, c + 200, 772),
                           _c(t + 0.0121, port, TH_ACK, c + 200, fin),
                           _c(t + 0.0123, port, TH_ACK, c + 200, fin, sack=signale)]
            else:
                trames.append(_c(t + 0.0015, port, TH_ACK, c + 200, fin))
        else:
            trames += [_c(t, port, PA, c, s, 200), _s(t + 0.0040, port, PA, s, c + 200, 2000),
                       _c(t + 0.0060, port, TH_ACK, c + 200, fin)]
            if k in renvois:
                trames += [_s(t + 0.0119, port, PA, s + 1228, c + 200, 772),
                           _c(t + 0.0120, port, TH_ACK, c + 200, fin, sack=signale)]
        c, s = c + 200, fin
    return trames


@pytest.mark.parametrize("cote", ["serveur", "client"])
def test_un_flux_dont_le_seul_renvoi_est_declare_recu_en_double_reste_sain(tmp_path, capsys, cote):
    code, _, (flux,) = _analyse(tmp_path, _echanges_courts(cote), capsys)
    s = flux["signals"]
    # Le renvoi RESTE dans tous les comptes : rien n'est cache a qui compare
    # avec un autre outil. C'est la regle qui le tolere, et sa preuve le dit.
    assert (s["retrans_total"], s["retrans_events"], s["retrans_inutiles"]) == (1, 1, 1)
    assert s["retrans_rate"] > 0.01
    assert (s["renvois_hors_compte"], s["retrans_base"]) == (0, 41)
    assert (code, *_regle(flux)) == (0, "RAS", "clean")
    preuve = " ".join(flux["matches"][0]["evidence"])
    assert "1 seul renvoi de donnees" in preuve and "DSACK" in preuve and "tolere" in preuve
    assert "aucun autre paquet reemis" in preuve
    # La preuve ne pretend pas que rien n'etait perdu.
    assert "ne dit pas si l'original, ou son accuse, s'etait perdu" in preuve


def test_la_meme_preuve_en_anglais(tmp_path, capsys):
    code, _, (flux,) = _analyse(tmp_path, _echanges_courts("client"), capsys, lang="en")
    preuve = " ".join(flux["matches"][0]["evidence"])
    assert (code, *_regle(flux)) == (0, "RAS", "clean")
    assert "single data resend" in preuve and "DSACK" in preuve and "tolerated" in preuve
    assert "no other re-sent packet" in preuve


@pytest.mark.parametrize("cote", ["serveur", "client"])
def test_sans_dsack_le_meme_renvoi_garde_son_alerte(tmp_path, capsys, cote):
    code, _, (flux,) = _analyse(tmp_path, _echanges_courts(cote, dsack=False), capsys)
    s = flux["signals"]
    assert (s["retrans_total"], s.get("retrans_inutiles", 0)) == (1, 0)
    assert (code, *_regle(flux)) == (1, "AMBIGU", "fallback-ambigu")
    assert "retrans=1 dsack=0 " in flux["matches"][0]["evidence"][0]


@pytest.mark.parametrize("cote", ["serveur", "client"])
def test_deux_renvois_declares_recus_en_double_gardent_leur_alerte(tmp_path, capsys, cote):
    """La tolerance vaut pour UN renvoi sur tout le flux. Deux, c'est deja une
    repetition : la capture ne dit pas si ce sont deux accuses en retard ou
    deux accuses perdus, et l'alerte reste, avec le compte des DSACK."""
    code, _, (flux,) = _analyse(tmp_path, _echanges_courts(cote, renvois=(3, 11)), capsys)
    s = flux["signals"]
    assert (s["retrans_total"], s["retrans_events"], s["retrans_inutiles"]) == (2, 2, 2)
    assert (code, *_regle(flux)) == (1, "AMBIGU", "fallback-ambigu")
    assert "retrans=2 dsack=2 " in flux["matches"][0]["evidence"][0]


def test_un_renvoi_refute_et_un_autre_qui_ne_l_est_pas_gardent_leur_alerte(tmp_path, capsys):
    # Douze tours : le flux passe le plancher de vingt segments, c'est bien le
    # second renvoi qui retire la tolerance.
    trames = _echanges_courts("serveur", renvois=(11,), tours=12)
    s11 = 5001 + 2000 * 11
    # 300 ms apres le renvoi refute, la meme fin repart et personne ne dit
    # l'avoir recue en double.
    trames.append(_s(1.0 + 0.3 * 11 + 0.31, 50100, PA, s11 + 1228, 1001 + 200 * 12, 772))
    code, _, (flux,) = _analyse(tmp_path, trames, capsys)
    s = flux["signals"]
    assert (s["retrans_total"], s["retrans_inutiles"]) == (2, 1)
    assert (s["renvois_hors_compte"], s["retrans_base"]) == (0, 26)
    assert code == 1 and flux["verdict"] != "RAS"


@pytest.mark.parametrize("cote", ["serveur", "client"])
def test_huit_renvois_sur_trente_echanges_restent_une_perte(tmp_path, capsys, cote):
    """La capture qui a fait tomber la premiere version de cette correction
    (relecture du 04/12/2026). Vu du cote client : huit fois sur trente,
    l'accuse de fin part, se perd sur le retour, et le serveur renvoie ; le
    client repond par un DSACK. Les donnees sont arrivees, mais un chemin qui
    perd un accuse sur quatre n'est pas sain : le verdict de perte reste, et
    il dit que le pair avait deja ces octets."""
    renvois = (1, 4, 8, 11, 15, 19, 23, 27)
    code, _, (flux,) = _analyse(tmp_path, _echanges_courts(cote, renvois=renvois, tours=30), capsys)
    s = flux["signals"]
    assert (s["retrans_total"], s["retrans_inutiles"], s["retrans_events"]) == (8, 8, 8)
    assert (code, *_regle(flux)) == (1, "RESEAU", "retrans-heavy")
    assert any("DSACK" in ligne and "8 sur 8" in ligne for ligne in flux["matches"][0]["evidence"])


def test_un_flux_long_et_sain_dit_ses_renvois_declares_recus_en_double(tmp_path, capsys):
    # Deux renvois sur trois cents segments : sous 1 %, le flux etait deja
    # sain. La preuve dit maintenant que le pair les avait recus en double.
    code, _, (flux,) = _analyse(tmp_path, _renvois_hors_fin(2, n_tours=100), capsys)
    s = flux["signals"]
    assert (s["retrans_total"], s["retrans_inutiles"]) == (2, 2)
    assert s["retrans_rate"] < 0.01
    assert (code, *_regle(flux)) == (0, "RAS", "clean")
    assert "(DSACK) : 2 sur 2" in " ".join(flux["matches"][0]["evidence"])


def test_un_dsack_qui_nomme_d_autres_octets_ne_dit_rien_du_renvoi(tmp_path, capsys):
    # Le bloc designe la reponse du tour precedent, pas le renvoi.
    trames = _echanges_courts("serveur", bloc=(5001 + 2000 * 6, 5001 + 2000 * 6 + 772))
    code, _, (flux,) = _analyse(tmp_path, trames, capsys)
    assert (flux["signals"]["retrans_total"], flux["signals"].get("retrans_inutiles", 0)) == (1, 0)
    assert (code, flux["verdict"]) == (1, "AMBIGU")


def test_un_premier_bloc_qui_deborde_du_second_n_est_pas_un_dsack(tmp_path, capsys):
    """RFC 2883 : le premier bloc dit un doublon s'il est SOUS l'accuse ou
    CONTENU dans le second. Un bloc qui commence dans le second mais en
    deborde ne dit pas que ces octets etaient deja recus : le renvoi n'est pas
    declare recu en double, et le flux garde son alerte (relecture du
    04/12/2026)."""
    s7 = 5001 + 2000 * 7
    blocs = [(s7 + 1228, s7 + 2400), (s7 + 1000, s7 + 2000)]
    code, _, (flux,) = _analyse(tmp_path, _echanges_courts("client", bloc=blocs), capsys)
    s = flux["signals"]
    assert (s["retrans_total"], s["retrans_inutiles"]) == (1, 0)
    assert (code, *_regle(flux)) == (1, "AMBIGU", "fallback-ambigu")


def test_un_dsack_partiel_ne_dit_rien_du_renvoi(tmp_path, capsys):
    # Le pair n'a recu en double que 500 des 772 octets renvoyes : le reste a
    # pu combler un vrai trou.
    s7 = 5001 + 2000 * 7
    code, _, (flux,) = _analyse(tmp_path, _echanges_courts("serveur", bloc=(s7 + 1228, s7 + 1728)), capsys)
    assert (flux["signals"]["retrans_total"], flux["signals"].get("retrans_inutiles", 0)) == (1, 0)
    assert (code, flux["verdict"]) == (1, "AMBIGU")


def test_la_numerotation_qui_reboucle_ne_change_rien(tmp_path, capsys):
    # Le renvoi du tour 7 chevauche le passage de 2^32 a 0.
    s0 = (1 << 32) - 2000 * 7 - 1500
    code, _, (flux,) = _analyse(tmp_path, _echanges_courts("serveur", s0=s0), capsys)
    assert (flux["signals"]["retrans_total"], flux["signals"]["retrans_inutiles"]) == (1, 1)
    assert (code, flux["verdict"]) == (0, "RAS")


def test_dsack_coupe_par_la_longueur_de_capture(tmp_path, capsys):
    # Trame Ethernet : 14 + 20 + 20 d'en-tetes, puis 2 NOP, type, longueur et
    # deux bornes de quatre octets. Coupee a 60 octets, la seconde borne
    # manque : le DSACK n'est pas vu, et l'alerte reste celle d'avant.
    trames = [(ts, t[:60]) if len(t) == 66 else (ts, t) for ts, t in _echanges_courts("serveur")]
    assert sum(1 for _, t in trames if len(t) == 60) == 1
    code, _, (flux,) = _analyse(tmp_path, trames, capsys)
    assert (flux["signals"]["retrans_total"], flux["signals"].get("retrans_inutiles", 0)) == (1, 0)
    assert (code, flux["verdict"]) == (1, "AMBIGU")


def _reponse_puis_renvois(renvois):
    """Un echange dont la reponse (trois segments) est acquittee normalement,
    puis des renvois du serveur. `renvois` : liste de (delai en s, debut,
    fin, bloc DSACK du client ou None) relatifs au debut de la reponse."""
    port = 50600
    trames = _ouverture(0.0, port, 1000, 5000)
    c, s = 1001, 5001
    trames += [_c(1.0, port, PA, c, s, 200), _s(1.004, port, PA, s, c + 200, 1000),
               _s(1.0042, port, PA, s + 1000, c + 200, 1000), _s(1.0044, port, PA, s + 2000, c + 200, 772),
               _c(1.006, port, TH_ACK, c + 200, s + 2772)]
    for delai, debut, fin, bloc in renvois:
        trames.append(_s(1.004 + delai, port, PA, s + debut, c + 200, fin - debut))
        if bloc is not None:
            trames.append(_c(1.004 + delai + 0.0002, port, TH_ACK, c + 200, s + 2772,
                             sack=[(s + bloc[0], s + bloc[1])]))
    return trames


def test_un_dsack_ne_compte_qu_un_renvoi(tmp_path):
    # La meme fin repart trois fois ; un seul DSACK : un seul renvoi est dit
    # recu en double, pas les trois.
    fin = (2000, 2772)
    (sig,) = _signaux(tmp_path, _reponse_puis_renvois([(0.030, *fin, None), (0.230, *fin, None), (0.630, *fin, fin)]))
    assert (sig.retrans_total, sig.retrans_events, sig.retrans_inutiles) == (3, 1, 1)
    # Trois DSACK : les trois.
    (sig,) = _signaux(tmp_path, _reponse_puis_renvois([(0.030, *fin, fin), (0.230, *fin, fin), (0.630, *fin, fin)]))
    assert (sig.retrans_total, sig.retrans_events, sig.retrans_inutiles) == (3, 1, 3)


@pytest.mark.parametrize("dsack_avant_le_second", [True, False])
def test_les_comptes_ne_dependent_pas_de_l_ordre_du_dsack_et_du_renvoi_suivant(tmp_path, capsys,
                                                                             dsack_avant_le_second):
    """Deux renvois de la meme fin a une milliseconde d'ecart et un DSACK pour
    le premier. Que ce DSACK arrive juste avant ou juste apres le second
    renvoi, la capture decrit la meme salve : memes comptes, meme verdict
    (relecture du 04/12/2026 : la premiere version donnait deux verdicts)."""
    port = 50600
    trames = _ouverture(0.0, port, 1000, 5000)
    c, s = 1001, 5001
    trames += [_c(1.0, port, PA, c, s, 200), _s(1.004, port, PA, s, c + 200, 772),
               _c(1.006, port, TH_ACK, c + 200, s + 772),
               _s(1.034, port, PA, s, c + 200, 772),
               _c(1.0345 if dsack_avant_le_second else 1.0355, port, TH_ACK, c + 200, s + 772,
                  sack=[(s, s + 772)]),
               _s(1.035, port, PA, s, c + 200, 772)]
    code, _, (flux,) = _analyse(tmp_path, trames, capsys)
    sig = flux["signals"]
    assert (sig["retrans_total"], sig["retrans_events"], sig["retrans_inutiles"]) == (2, 1, 1)
    assert (code, *_regle(flux)) == (1, "AMBIGU", "fallback-ambigu")


def _echange_ferme(bloc_jusqu_au_fin, fin_deja_acquitte):
    """Dix echanges, puis le serveur emet 600 octets et un FIN seul, puis
    renvoie les 600 octets AVEC le FIN. Le client signale le renvoi par un
    DSACK."""
    port = 50700
    trames = _ouverture(0.0, port, 1000, 5000)
    c, s = 1001, 5001
    for k in range(10):
        t = 0.1 + 0.05 * k
        trames += [_c(t, port, PA, c, s, 200), _s(t + 0.004, port, PA, s, c + 200, 600),
                   _c(t + 0.006, port, TH_ACK, c + 200, s + 600)]
        c, s = c + 200, s + 600
    trames += [_c(1.0, port, PA, c, s, 200), _s(1.004, port, PA, s, c + 200, 600),
               _s(1.0041, port, TH_FIN | TH_ACK, s + 600, c + 200),
               _c(1.006, port, TH_ACK, c + 200, s + (601 if fin_deja_acquitte else 600)),
               _s(1.204, port, TH_FIN | PA, s, c + 200, 600),
               _c(1.2042, port, TH_ACK, c + 200, s + 601, sack=[(s, s + (601 if bloc_jusqu_au_fin else 600))])]
    return trames


def test_un_renvoi_qui_livre_le_fin_n_est_pas_declare_recu_en_double(tmp_path, capsys):
    """Le premier FIN s'est perdu : le client signale les octets en double,
    mais son DSACK s'arrete avant le FIN, qu'il recoit pour la premiere fois.
    Le renvoi a livre quelque chose : il n'entre pas dans le compte des
    renvois recus en double, et le flux garde son alerte."""
    code, _, (flux,) = _analyse(tmp_path, _echange_ferme(False, False), capsys)
    sig = flux["signals"]
    assert (sig["retrans_total"], sig.get("retrans_inutiles", 0)) == (1, 0)
    assert code == 1 and flux["verdict"] != "RAS"


def test_un_renvoi_avec_fin_entierement_recu_en_double_est_tolere(tmp_path, capsys):
    # Le client avait deja le FIN, et son DSACK va jusqu'au FIN compris, comme
    # le fait un noyau Linux pour un doublon entier (tests/fixtures/lab/jitter.pcap).
    code, _, (flux,) = _analyse(tmp_path, _echange_ferme(True, True), capsys)
    sig = flux["signals"]
    assert (sig["retrans_total"], sig["retrans_inutiles"]) == (1, 1)
    # Le renvoi porte des octets : c'est une retransmission comptee, pas un
    # FIN seul reemis hors compte.
    assert (sig["renvois_hors_compte"], sig["retrans_base"]) == (0, 23)
    assert (code, flux["verdict"]) == (0, "RAS")


def _renvois_hors_fin(n_refutes, n_tours=40):
    """Un envoi continu du serveur ou, de loin en loin, un segment DEJA suivi
    d'autres est renvoye puis declare recu en double : la signature d'un chemin
    qui desordonne ou duplique."""
    port = 50200
    trames = _ouverture(0.0, port, 1000, 5000)
    c, s = 1001, 5001
    trames.append(_c(0.99, port, PA, c, s, 200))
    c += 200
    t = 1.0
    for k in range(n_tours):
        a, b, fin = s, s + 1000, s + 3000
        trames += [_s(t, port, PA, a, c, 1000), _s(t + 0.0002, port, PA, b, c, 1000),
                   _s(t + 0.0004, port, PA, b + 1000, c, 1000)]
        trames.append(_c(t + 0.002, port, TH_ACK, c, fin))
        if k < n_refutes:
            trames += [_s(t + 0.050, port, PA, a, c, 1000),
                       _c(t + 0.052, port, TH_ACK, c, fin, sack=[(a, a + 1000)])]
        s, t = fin, t + 0.2
    return trames


def test_le_verdict_de_perte_dit_combien_de_renvois_le_pair_avait_deja(tmp_path, capsys):
    code, _, (flux,) = _analyse(tmp_path, _renvois_hors_fin(10), capsys)
    s = flux["signals"]
    assert (s["retrans_total"], s["retrans_inutiles"], s["retrans_events"]) == (10, 10, 10)
    assert (code, *_regle(flux)) == (1, "RESEAU", "retrans-heavy")
    assert any("DSACK" in ligne and "10 sur 10" in ligne for ligne in flux["matches"][0]["evidence"])
    _, _, (flux,) = _analyse(tmp_path, _renvois_hors_fin(10), capsys, lang="en")
    assert any("(DSACK): 10 of 10" in ligne for ligne in flux["matches"][0]["evidence"])


@pytest.mark.parametrize(("rang", "compte"), [(1, 1), (256, 1), (257, 0), (258, 0)])
def test_un_dsack_remonte_aux_256_derniers_renvois_et_pas_au_dela(tmp_path, rang, compte):
    """Borne assumee : on ne garde que les 256 derniers renvois de chaque
    sens. `rang` compte depuis le dernier renvoi (1). Un DSACK qui nomme le
    256e est compte, un DSACK qui nomme le 257e ne l'est pas. Sans effet sur
    un verdict : la tolerance ne vaut que pour un flux a un renvoi."""
    port = 50200
    trames = _ouverture(0.0, port, 1000, 5000)
    c, s = 1001, 5001
    trames.append(_c(0.99, port, PA, c, s, 200))
    c += 200
    t = 1.0
    blocs = []
    for k in range(258):
        trames += [_s(t, port, PA, s, c, 1000), _c(t + 0.002, port, TH_ACK, c, s + 1000),
                   _s(t + 0.050, port, PA, s, c, 1000)]
        blocs.append((s, s + 1000))
        s, t = s + 1000, t + 0.1
    trames.append(_c(t, port, TH_ACK, c, s, sack=[blocs[-rang]]))
    (sig,) = _signaux(tmp_path, trames)
    assert (sig.retrans_total, sig.retrans_inutiles) == (258, compte)


def test_un_dsack_designe_le_renvoi_le_plus_recent_qu_il_couvre(tmp_path):
    """Deux renvois voisins. Un premier DSACK les couvre tous les deux : il
    compte pour le plus recent. Un second ne couvre que le plus ancien : il le
    compte a son tour. Parcourus dans l'autre sens, le premier DSACK
    prendrait l'ancien et le second ne trouverait plus rien."""
    trames = _reponse_puis_renvois([(0.030, 0, 1000, None), (0.031, 1000, 2000, (0, 2000))])
    trames.append(_c(1.004 + 0.040, 50600, TH_ACK, 1201, 5001 + 2772, sack=[(5001, 5001 + 1000)]))
    (sig,) = _signaux(tmp_path, trames)
    assert (sig.retrans_total, sig.retrans_inutiles) == (2, 2)


def test_la_capture_du_lab_prise_sous_gigue_garde_son_alerte():
    """tests/fixtures/lab/jitter.pcap, prise sur deux noyaux Linux sous
    `netem delay 60ms 50ms` : un flux dont la fin de reponse (500 octets et le
    FIN) est renvoyee 31 ms plus tard et que le client declare recue en
    double, FIN compris. Le DSACK est lu et compte. Mais le flux tient en 4
    segments, et ce renvoi est le seul signal que la gigue injectee laisse
    dans toute la capture : le tolerer rendait « tout sain », code 0, une
    capture prise sur un chemin degrade (relecture du 04/12/2026)."""
    cap = read_capture(Path(__file__).parent / "fixtures" / "lab" / "jitter.pcap")
    sigs = [compute_signals(fl, cap.t_fin_fiable) for fl in build_flows(cap)]
    (sig,) = [x for x in sigs if x.cport == 37026]
    assert (sig.retrans_total, sig.retrans_inutiles) == (1, 1)
    assert (sig.renvois_hors_compte, sig.retrans_base) == (0, 4)
    verdicts = evaluate(sigs, load_rules(), lang="fr")
    (fv,) = [v for v in verdicts if v.signals.cport == 37026]
    assert (fv.verdict, fv.primary.rule.id) == ("AMBIGU", "fallback-ambigu")
    assert "retrans=1 dsack=1 hors_compte=0 " in fv.primary.evidence[0]
    assert [v.verdict for v in verdicts].count("AMBIGU") == 1


@pytest.mark.parametrize("opts, ack, attendu", [
    # Un seul bloc, sous l'acquittement cumule : octets recus en double.
    (b"\x01\x01\x05\x0a" + struct.pack(">II", 100, 200), 200, (100, 200)),
    (b"\x01\x01\x05\x0a" + struct.pack(">II", 100, 200), 5000, (100, 200)),
    # Un bloc au-dessus de l'acquittement : SACK ordinaire, il signale un trou.
    (b"\x01\x01\x05\x0a" + struct.pack(">II", 300, 400), 200, None),
    # Premier bloc contenu dans le second : doublon au-dessus d'un trou.
    (b"\x01\x01\x05\x12" + struct.pack(">IIII", 300, 400, 300, 600), 200, (300, 400)),
    (b"\x01\x01\x05\x12" + struct.pack(">IIII", 300, 400, 700, 900), 200, None),
    # Premier bloc qui commence dans le second mais en deborde : ce n'est pas
    # un doublon au sens de RFC 2883.
    (b"\x01\x01\x05\x12" + struct.pack(">IIII", 300, 700, 250, 600), 200, None),
    # Horodatages devant, comme sur le fil.
    (b"\x01\x01\x08\x0a" + b"\x00" * 8 + b"\x01\x01\x05\x0a" + struct.pack(">II", 100, 200), 200, (100, 200)),
    # Aucun bloc, options vides, option coupee, longueur absurde.
    (b"\x01\x01\x08\x0a" + b"\x00" * 8, 200, None),
    (b"", 200, None),
    (b"\x01\x01\x05\x0a" + struct.pack(">I", 100) + b"\x00\x00", 200, None),
    (b"\x01\x01\x05\x0a" + struct.pack(">I", 100), 200, None),
    (b"\x05\x01", 200, None),
    (b"\x05", 200, None),
    # Le bloc reboucle.
    (b"\x01\x01\x05\x0a" + struct.pack(">II", M - 99, 50), 50, (M - 99, 50)),
    # Longueur annoncee qui n'est pas « deux octets plus des blocs de huit ».
    (b"\x01\x05\x0b" + struct.pack(">II", 100, 200) + b"\x00", 200, None),
    (b"\x01\x01\x05\x09" + struct.pack(">II", 100, 200), 200, None),
    # Intervalle a l'envers : la fin precede le debut.
    (b"\x01\x01\x05\x0a" + struct.pack(">II", 200, 100), 200, None),
    # Deux blocs annonces, un seul present alors que l'en-tete est entier.
    (b"\x01\x01\x05\x12" + struct.pack(">II", 100, 200), 200, None),
    # Second bloc a l'envers (sa fin precede son debut) : sur 32 bits qui
    # rebouclent il « contiendrait » le premier. Il ne dit rien.
    (b"\x01\x01\x05\x12" + struct.pack(">IIII", 300, 400, (300 - (1 << 30)) & M, 400 + (1 << 30)), 200, None),
    # Le meme second bloc a l'endroit contient bien le premier.
    (b"\x01\x01\x05\x12" + struct.pack(">IIII", 300, 400, 300 - 100, 400 + (1 << 30)), 200, (300, 400)),
])
def test_lecture_du_bloc_dsack(opts, ack, attendu):
    assert _bloc_dsack(opts, ack) == attendu


def test_un_bloc_coupe_par_la_capture_se_lit_s_il_est_entier():
    """Deux blocs annonces, un seul dans les octets captures. Si c'est la
    capture qui a coupe l'en-tete TCP, le premier bloc est entier et se lit.
    Si l'en-tete est entier, l'option deborde : elle est malformee."""
    opts = b"\x01\x01\x05\x12" + struct.pack(">II", 100, 200)
    assert _bloc_dsack(opts, 200, complet=False) == (100, 200)
    assert _bloc_dsack(opts, 200, complet=True) is None
    # Le premier bloc lui-meme est coupe (six octets sur huit) : rien ne se
    # lit, et les octets manquants ne sont pas pris pour des zeros.
    coupe = b"\x01\x01\x05\x0a" + struct.pack(">I", 100) + b"\x00\x01"
    assert _bloc_dsack(coupe, 70000, complet=False) is None


def test_deux_dsack_pour_un_seul_renvoi_n_en_comptent_qu_un(tmp_path, capsys):
    # Le client repete son DSACK : un renvoi, un seul compte, et la tolerance
    # tient toujours.
    trames = _echanges_courts("serveur")
    s7 = 5001 + 2000 * 7
    trames.append(_c(1.0 + 0.3 * 7 + 0.0125, 50100, TH_ACK, 1001 + 200 * 8, s7 + 2000,
                     sack=[(s7 + 1228, s7 + 2000)]))
    code, _, (flux,) = _analyse(tmp_path, trames, capsys)
    assert (flux["signals"]["retrans_total"], flux["signals"]["retrans_inutiles"]) == (1, 1)
    assert (code, flux["verdict"]) == (0, "RAS")


def _dsack_a_deux_blocs(coupe_a=None, annonce=None, sous_l_accuse=True):
    """La sequence du banc, ou le DSACK du client porte deux blocs.
    `sous_l_accuse` : le premier bloc est sous l'acquittement cumule (il se
    reconnait seul) ; sinon il ne se reconnait que parce que le second le
    contient. `coupe_a` : longueur de capture de cette trame. `annonce` :
    longueur que l'option SACK declare, a la place de la vraie."""
    s7 = 5001 + 2000 * 7
    double = (s7 + 1228, s7 + 2000)
    trames = []
    for ts, t in _echanges_courts("serveur"):
        if len(t) == 66:                    # la trame qui porte le DSACK
            if sous_l_accuse:
                t = _c(ts, 50100, TH_ACK, 1001 + 200 * 8, s7 + 2000, sack=[double, (s7 + 3000, s7 + 4000)])[1]
            else:
                t = _c(ts, 50100, TH_ACK, 1001 + 200 * 8, s7 + 1228, sack=[double, double])[1]
            if annonce is not None:
                t = t[:14 + 20 + 20 + 3] + bytes([annonce]) + t[14 + 20 + 20 + 4:]
            if coupe_a is not None:
                t = t[:coupe_a]
        trames.append((ts, t))
    return trames


def test_un_second_bloc_coupe_par_la_capture_laisse_lire_le_premier(tmp_path):
    # 14 + 20 + 20 d'en-tetes, 2 NOP, type, longueur, premier bloc (jusqu'a
    # 66), second bloc (jusqu'a 74). Capture a 70 octets : le premier bloc est
    # entier, l'en-tete TCP ne l'est pas. Le DSACK se lit.
    for coupe in (None, 70):
        (sig,) = _signaux(tmp_path, _dsack_a_deux_blocs(coupe_a=coupe))
        assert (sig.retrans_total, sig.retrans_inutiles) == (1, 1)
    # Quand le premier bloc ne se reconnait que par le second, il faut le
    # second : coupe, il ne dit plus rien.
    (sig,) = _signaux(tmp_path, _dsack_a_deux_blocs(sous_l_accuse=False))
    assert (sig.retrans_total, sig.retrans_inutiles) == (1, 1)
    (sig,) = _signaux(tmp_path, _dsack_a_deux_blocs(coupe_a=70, sous_l_accuse=False))
    assert (sig.retrans_total, sig.retrans_inutiles) == (1, 0)


def test_une_option_sack_qui_deborde_d_un_en_tete_entier_ne_dit_rien(tmp_path):
    # L'en-tete est entier dans la capture, et l'option annonce trois blocs
    # la ou il n'y a la place que de deux : elle est malformee.
    (sig,) = _signaux(tmp_path, _dsack_a_deux_blocs(annonce=26))
    assert (sig.retrans_total, sig.retrans_inutiles) == (1, 0)


def test_une_option_sack_malformee_ne_fait_pas_tolerer_un_renvoi(tmp_path, capsys):
    # Le « DSACK » du client annonce un intervalle a l'envers : il ne dit rien.
    s7 = 5001 + 2000 * 7
    code, _, (flux,) = _analyse(tmp_path, _echanges_courts("serveur", bloc=(s7 + 2000, s7 + 1228)), capsys)
    assert (flux["signals"]["retrans_total"], flux["signals"].get("retrans_inutiles", 0)) == (1, 0)
    assert (code, flux["verdict"]) == (1, "AMBIGU")


# --------------------------------------------------------------------------
# 2. L'envoi acquitte reste sans reponse
# --------------------------------------------------------------------------

def _flux_temoin(t, port=50900):
    """Une conversation saine et close, ailleurs dans la capture : elle date
    la fin de l'observation."""
    c, s = 7000, 9000
    return (_ouverture(t, port, c, s, service=8080)
            + [_c(t + 0.002, port, PA, c + 1, s + 1, 100, service=8080),
               _s(t + 0.004, port, PA, s + 1, c + 101, 300, service=8080),
               _c(t + 0.005, port, TH_FIN | TH_ACK, c + 101, s + 301, service=8080),
               _s(t + 0.006, port, TH_FIN | TH_ACK, s + 301, c + 102, service=8080),
               _c(t + 0.007, port, TH_ACK, c + 102, s + 302, service=8080)])


def _envoi_muet(avant=0, octets=317, ack_ms=0.1):
    """Ouverture, `avant` echanges repondus, puis un envoi que le serveur
    acquitte sans jamais y repondre. Rend (trames, instant de l'envoi, c, s)."""
    port = 50300
    trames = _ouverture(0.0, port, 1000, 5000)
    c, s = 1001, 5001
    for k in range(avant):
        t = 0.1 + 0.1 * k
        trames += [_c(t, port, PA, c, s, 150), _s(t + 0.0002, port, TH_ACK, s, c + 150),
                   _s(t + 0.012, port, PA, s, c + 150, 600), _c(t + 0.0125, port, TH_ACK, c + 150, s + 600)]
        c, s = c + 150, s + 600
    t = 1.0
    trames += [_c(t, port, PA, c, s, octets), _s(t + ack_ms / 1000, port, TH_ACK, s, c + octets)]
    return trames, t, c + octets, s


@pytest.mark.parametrize("avant", [0, 1, 3])
def test_l_envoi_sans_reponse_est_dit_sans_devenir_une_alerte(tmp_path, capsys, avant):
    trames, t, _, _ = _envoi_muet(avant)
    code, par_port, _ = _analyse(tmp_path, trames + _flux_temoin(t + 6.0), capsys)
    flux = par_port["50300"]
    s = flux["signals"]
    assert s["envoi_sans_reponse_ms"] == pytest.approx(6007, abs=1)
    assert s["envoi_sans_reponse_octets"] == 317
    assert s["envoi_sans_reponse_ack_ms"] == pytest.approx(0.1, abs=0.01)
    assert s["envoi_sans_reponse_fin"] == "capture"
    assert (flux["verdict"], [m["rule"] for m in flux["matches"]]) == ("RAS", ["envoi-sans-reponse"])
    preuve = " ".join(flux["matches"][0]["evidence"])
    assert "317" in preuve and "6007" in preuve
    # « 0 echange repondu, reponse la plus lente n/a ms » ne se lisait pas.
    assert "n/a" not in preuve
    assert ("aucun echange repondu" if avant == 0
            else "%d echange(s) repondu(s), reponse la plus lente 12 ms" % avant) in preuve
    assert code == 0


def _rapport_console(tmp_path, trames, top=99, lang="fr"):
    chemin = tmp_path / "banc.pcap"
    write_pcap(chemin, sorted(trames, key=lambda x: x[0]))
    cap = read_capture(chemin)
    sigs = [compute_signals(fl, cap.t_fin_fiable) for fl in build_flows(cap)]
    con = Console(file=io.StringIO(), width=250, no_color=True)
    render_console(cap, evaluate(sigs, load_rules(), lang=lang), top=top, console=con, lang=lang)
    return con.file.getvalue()


def test_le_rapport_console_affiche_l_envoi_sans_reponse(tmp_path):
    """Le rapport console agrege les conversations saines en une ligne. Sans
    rien de plus, le fait ne serait dit qu'en JSON, et l'ecran continuerait
    d'annoncer « transport sain » sans un mot sur l'envoi reste sans reponse."""
    trames, t, _, _ = _envoi_muet()
    sortie = _rapport_console(tmp_path, trames + _flux_temoin(t + 6.0))
    assert "le dernier envoi du client est reste sans reponse" in sortie
    assert "317 octets" in sortie and "6007 ms" in sortie
    assert "CETTE LIGNE N'EST PAS UNE ALERTE" in sortie
    # Le temoin, lui, reste dans la ligne des conversations saines.
    assert "1 conversation(s) au transport sain" in sortie
    assert "masquee" not in sortie


def test_le_rapport_console_dit_qu_il_en_masque(tmp_path):
    trames, t, _, _ = _envoi_muet()
    sortie = _rapport_console(tmp_path, trames + _flux_temoin(t + 6.0), top=0)
    assert "le dernier envoi du client est reste sans reponse" not in sortie
    assert "1 autre(s) conversation(s) avec verdict masquee(s)" in sortie
    assert "1 conversation(s) au transport sain" in sortie


def test_une_conversation_saine_ordinaire_reste_agregee(tmp_path):
    sortie = _rapport_console(tmp_path, _flux_temoin(1.0))
    assert "1 conversation(s) au transport sain" in sortie
    assert "Rien d'anormal" not in sortie and "masquee" not in sortie


def test_le_rapport_console_dit_le_renvoi_tolere(tmp_path):
    """Le flux tolere se range dans la ligne des conversations saines ; l'ecran
    dit combien de ces conversations portent un renvoi declare recu en double,
    pour que la tolerance ne soit pas visible du seul JSON."""
    sortie = _rapport_console(tmp_path, _echanges_courts("client") + _flux_temoin(8.0))
    assert "2 conversation(s) au transport sain" in sortie
    assert ("dont 1 avec un seul renvoi de donnees, que le pair a declare avoir recu en double (DSACK), "
            "et aucun autre paquet reemis") in sortie
    anglais = _rapport_console(tmp_path, _echanges_courts("client") + _flux_temoin(8.0), lang="en")
    assert "of which 1 with a single data resend" in anglais
    # Sans renvoi, la ligne n'existe pas.
    assert "seul renvoi" not in _rapport_console(tmp_path, _flux_temoin(1.0))
    # Un seul renvoi que le pair n'a PAS declare recu en double, sur un flux
    # assez long pour rester sous 1 % : sain comme avant, et la ligne ne le
    # compte pas.
    long_sans_dsack = _echanges_courts("client", dsack=False, tours=120) + _flux_temoin(40.0)
    (sig,) = [x for x in _signaux(tmp_path, long_sans_dsack) if x.retrans_total]
    assert (sig.retrans_total, sig.retrans_inutiles) == (1, 0) and sig.retrans_rate < 0.01
    sortie = _rapport_console(tmp_path, long_sans_dsack)
    assert "2 conversation(s) au transport sain" in sortie
    assert "seul renvoi" not in sortie
    # Deux renvois dont un seul declare recu en double, sous 1 % : sain par
    # son taux, mais ce n'est pas « un seul renvoi ». La ligne ne le compte pas.
    deux = _echanges_courts("client", renvois=(7, 50), dsack=(7,), tours=120) + _flux_temoin(40.0)
    (sig,) = [x for x in _signaux(tmp_path, deux) if x.retrans_total]
    assert (sig.retrans_total, sig.retrans_inutiles) == (2, 1) and sig.retrans_rate < 0.01
    sortie = _rapport_console(tmp_path, deux)
    assert "2 conversation(s) au transport sain" in sortie
    assert "seul renvoi" not in sortie


def test_notice_se_verifie_au_chargement(tmp_path):
    regle = {"id": "x", "verdict": "RAS", "title": "t", "when": {"all": ["pkts_total >= 1"]}}
    assert Rule.from_dict(regle).notice is False
    assert Rule.from_dict({**regle, "notice": True}).notice is True
    with pytest.raises(RuleError):
        Rule.from_dict({**regle, "notice": "oui"})


def test_le_meme_fait_en_anglais(tmp_path, capsys):
    trames, t, _, _ = _envoi_muet()
    _, par_port, _ = _analyse(tmp_path, trames + _flux_temoin(t + 6.0), capsys, lang="en")
    m = par_port["50300"]["matches"][0]
    assert m["rule"] == "envoi-sans-reponse" and "no reply" in m["title"].lower()
    assert "317" in " ".join(m["evidence"]) and "no answered exchange" in " ".join(m["evidence"])


@pytest.mark.parametrize(("suite_s", "attente_ms", "regle"), [
    (0.4, 407, "clean"),
    (0.5, 507, "envoi-sans-reponse"),
    (4.0, 4007, "envoi-sans-reponse"),
])
def test_le_seuil_est_celui_d_une_reponse_lente(tmp_path, capsys, suite_s, attente_ms, regle):
    # Sous 500 ms, une reponse peut encore arriver sans etre dite lente : rien
    # n'est dit. Au-dela, « transport sain, rien a signaler » ne tient plus.
    trames, t, _, _ = _envoi_muet()
    code, par_port, _ = _analyse(tmp_path, trames + _flux_temoin(t + suite_s), capsys)
    flux = par_port["50300"]
    assert flux["signals"]["envoi_sans_reponse_ms"] == pytest.approx(attente_ms, abs=1)
    assert (code, flux["matches"][0]["rule"]) == (0, regle)


def test_une_capture_reduite_au_flux_ne_mesure_aucune_attente(tmp_path, capsys):
    # Limite assumee : le dernier paquet de la capture est l'acquittement.
    trames, _, _, _ = _envoi_muet()
    code, _, (flux,) = _analyse(tmp_path, trames, capsys)
    assert flux["signals"]["envoi_sans_reponse_ms"] == pytest.approx(0.1, abs=0.01)
    assert (code, flux["matches"][0]["rule"]) == (0, "clean")


def test_l_abandon_du_client_borne_l_attente(tmp_path, capsys):
    # Le client attend sept secondes puis ferme ; la capture continue.
    trames, t, c, s = _envoi_muet()
    trames += [_c(t + 7.0, 50300, TH_FIN | TH_ACK, c, s), _s(t + 7.0002, 50300, TH_ACK, s, c + 1)]
    code, par_port, _ = _analyse(tmp_path, trames + _flux_temoin(t + 60.0), capsys)
    flux = par_port["50300"]
    assert flux["signals"]["envoi_sans_reponse_ms"] == pytest.approx(7000, abs=1)
    assert flux["signals"]["envoi_sans_reponse_fin"] == "client"
    assert (code, flux["matches"][0]["rule"]) == (0, "envoi-sans-reponse")


def test_de_deux_fermetures_la_premiere_borne_l_attente(tmp_path):
    # Le client ferme a sept secondes, le serveur deux secondes plus tard :
    # l'attente s'arrete a la premiere fermeture, et c'est elle qui est nommee.
    trames, t, c, s = _envoi_muet()
    trames += [_c(t + 7.0, 50300, TH_FIN | TH_ACK, c, s), _s(t + 7.0002, 50300, TH_ACK, s, c + 1),
               _s(t + 9.0, 50300, TH_FIN | TH_ACK, s, c + 1), _c(t + 9.0002, 50300, TH_ACK, c + 1, s + 1)]
    sig = [x for x in _signaux(tmp_path, trames + _flux_temoin(t + 60.0)) if x.cport == 50300][0]
    assert sig.envoi_sans_reponse_ms == pytest.approx(7000, abs=1)
    assert sig.envoi_sans_reponse_fin == "client"


def test_la_fermeture_du_serveur_borne_l_attente(tmp_path):
    trames, t, c, s = _envoi_muet()
    trames += [_s(t + 9.0, 50300, TH_FIN | TH_ACK, s, c), _c(t + 9.0002, 50300, TH_ACK, c, s + 1)]
    sig = [x for x in _signaux(tmp_path, trames + _flux_temoin(t + 60.0)) if x.cport == 50300][0]
    assert sig.envoi_sans_reponse_ms == pytest.approx(9000, abs=1)
    assert sig.envoi_sans_reponse_fin == "server"


def test_un_message_de_fermeture_suivi_du_fin_n_est_pas_une_attente(tmp_path, capsys):
    """Vu vingt-huit fois sur une ecoute reelle : le client envoie 24 octets
    (l'avis de fermeture TLS), ferme aussitot, et le serveur n'a rien a
    repondre. La capture continue une minute."""
    trames, t, c, s = _envoi_muet(avant=2, octets=24)
    trames += [_c(t + 0.0003, 50300, TH_FIN | TH_ACK, c, s), _s(t + 0.0005, 50300, TH_ACK, s, c + 1)]
    code, par_port, _ = _analyse(tmp_path, trames + _flux_temoin(t + 60.0), capsys)
    flux = par_port["50300"]
    assert flux["signals"]["envoi_sans_reponse_ms"] < 1
    assert (code, flux["matches"][0]["rule"]) == (0, "clean")


def test_un_envoi_non_acquitte_n_est_pas_dit_livre(tmp_path):
    trames, t, _, _ = _envoi_muet()
    trames = trames[:-1]                 # l'acquittement du serveur n'est pas dans la capture
    sig = [x for x in _signaux(tmp_path, trames + _flux_temoin(t + 6.0)) if x.cport == 50300][0]
    assert sig.envoi_sans_reponse_ms is None


def test_une_reponse_arrivee_ferme_l_attente(tmp_path, capsys):
    trames, t, c, s = _envoi_muet()
    trames += [_s(t + 0.2, 50300, PA, s, c, 800), _c(t + 0.2002, 50300, TH_ACK, c, s + 800)]
    code, par_port, _ = _analyse(tmp_path, trames + _flux_temoin(t + 60.0), capsys)
    flux = par_port["50300"]
    assert flux["signals"].get("envoi_sans_reponse_ms") is None
    assert (code, flux["matches"][0]["rule"]) == (0, "clean")


def test_les_sondes_de_maintien_ne_sont_ni_un_envoi_ni_une_reponse(tmp_path):
    # Pendant l'attente, le client sonde la connexion (un octet deja acquitte)
    # et le serveur acquitte : l'attente court toujours depuis le vrai envoi.
    trames, t, c, s = _envoi_muet()
    for k in (1, 2, 3):
        trames += [_c(t + 2.0 * k, 50300, TH_ACK, c - 1, s, 1), _s(t + 2.0 * k + 0.0002, 50300, TH_ACK, s, c)]
    sig = [x for x in _signaux(tmp_path, trames + _flux_temoin(t + 8.0)) if x.cport == 50300][0]
    assert sig.envoi_sans_reponse_ms == pytest.approx(8007, abs=1)
    assert sig.envoi_sans_reponse_octets == 317


def test_sans_fin_de_capture_l_attente_s_arrete_au_dernier_paquet_du_flux(tmp_path):
    trames, t, _, _ = _envoi_muet()
    chemin = tmp_path / "seul.pcap"
    write_pcap(chemin, trames)
    (fl,) = build_flows(read_capture(chemin))
    assert compute_signals(fl).envoi_sans_reponse_ms == pytest.approx(0.1, abs=0.01)
    assert compute_signals(fl, t + 6.0).envoi_sans_reponse_ms == pytest.approx(6000, abs=1)


def test_la_copie_d_un_envoi_ne_raccourcit_pas_l_attente(tmp_path):
    """Le client renvoie sa requete 900 ms apres l'avoir emise, le serveur
    ferme 100 ms plus tard. L'attente court depuis l'envoi d'origine."""
    trames, t, c, s = _envoi_muet()
    trames += [_c(t + 0.9, 50300, PA, c - 317, s, 317), _s(t + 0.9002, 50300, TH_ACK, s, c),
               _s(t + 1.0, 50300, TH_FIN | TH_ACK, s, c), _c(t + 1.0002, 50300, TH_ACK, c, s + 1)]
    sig = [x for x in _signaux(tmp_path, trames + _flux_temoin(t + 60.0)) if x.cport == 50300][0]
    assert sig.envoi_sans_reponse_ms == pytest.approx(1000, abs=1)
    assert sig.envoi_sans_reponse_octets == 317
    assert sig.envoi_sans_reponse_ack_ms == pytest.approx(0.1, abs=0.01)


def test_la_copie_tardive_d_une_requete_servie_n_est_pas_un_envoi(tmp_path):
    """La requete a recu sa reponse. Sa copie, arrivee 900 ms plus tard, ne
    porte aucun octet neuf : ce n'est pas un nouvel envoi reste sans reponse."""
    port = 50300
    trames = _ouverture(0.0, port, 1000, 5000)
    c, s = 1001, 5001
    trames += [_c(1.0, port, PA, c, s, 150), _s(1.012, port, PA, s, c + 150, 600),
               _c(1.0125, port, TH_ACK, c + 150, s + 600),
               _c(1.9, port, PA, c, s + 600, 150), _s(1.901, port, TH_ACK, s + 600, c + 150)]
    sig = [x for x in _signaux(tmp_path, trames + _flux_temoin(8.0)) if x.cport == port][0]
    assert sig.envoi_sans_reponse_ms is None


def test_la_copie_d_une_ancienne_reponse_ne_ferme_pas_l_attente(tmp_path):
    """Apres le nouvel envoi, le seul paquet de donnees du serveur est la
    copie de sa reponse PRECEDENTE. Ce n'est pas une reponse a cet envoi."""
    trames, t, c, s = _envoi_muet(avant=1)
    trames.append(_s(t + 0.3, 50300, PA, s - 600, c - 317, 600))
    sig = [x for x in _signaux(tmp_path, trames + _flux_temoin(t + 6.0)) if x.cport == 50300][0]
    assert sig.envoi_sans_reponse_ms == pytest.approx(6007, abs=1)
    assert sig.envoi_sans_reponse_octets == 317


def test_des_octets_recouvrants_ne_sont_comptes_qu_une_fois(tmp_path):
    # Deux segments de 100 octets qui se recouvrent sur 50 : 150 octets neufs.
    port = 50300
    trames = _ouverture(0.0, port, 1000, 5000)
    c, s = 1001, 5001
    trames += [_c(1.0, port, PA, c, s, 100), _c(1.0001, port, PA, c + 50, s, 100),
               _s(1.0003, port, TH_ACK, s, c + 150)]
    sig = [x for x in _signaux(tmp_path, trames + _flux_temoin(7.0)) if x.cport == port][0]
    assert sig.envoi_sans_reponse_octets == 150
    assert sig.envoi_sans_reponse_ms == pytest.approx(6007, abs=1)


def test_une_regle_d_utilisateur_juste_au_dessus_du_transport_sain_reste_devant(tmp_path):
    """Une regle chargee par --rules, placee juste au-dessus de `clean`, dit
    qu'un service doit repondre. La nouvelle ligne ne passe pas devant elle :
    l'alerte de l'utilisateur garde la premiere place et le code de sortie."""
    trames, t, _, _ = _envoi_muet()
    chemin = tmp_path / "banc.pcap"
    write_pcap(chemin, sorted(trames + _flux_temoin(t + 6.0), key=lambda x: x[0]))
    cap = read_capture(chemin)
    sigs = [compute_signals(fl, cap.t_fin_fiable) for fl in build_flows(cap)]
    service = Rule.from_dict({"id": "service-reponse-obligatoire", "verdict": "APP", "priority": 11,
                              "title": "Ce service doit repondre",
                              "when": {"all": ["sport == 5999", "envoi_sans_reponse_ms >= 500"]}})
    verdicts = evaluate(sigs, load_rules() + [service], lang="fr")
    (fv,) = [v for v in verdicts if v.signals.cport == 50300]
    assert (fv.verdict, fv.primary.rule.id) == ("APP", "service-reponse-obligatoire")
    assert "envoi-sans-reponse" in [m.rule.id for m in fv.matches]


def test_un_flux_abime_garde_son_alerte(tmp_path, capsys):
    """La regle ne doit jamais couvrir une anomalie : un flux qui perd des
    paquets ET attend une reponse reste juge sur ses pertes."""
    port = 50300
    trames = _ouverture(0.0, port, 1000, 5000)
    c, s = 1001, 5001
    for k in range(10):
        t = 0.1 + 0.05 * k
        trames += [_c(t, port, PA, c, s, 150), _s(t + 0.004, port, PA, s, c + 150, 600)]
        if k % 2:
            trames.append(_s(t + 0.030, port, PA, s, c + 150, 600))
        trames.append(_c(t + 0.031, port, TH_ACK, c + 150, s + 600))
        c, s = c + 150, s + 600
    trames += [_c(1.0, port, PA, c, s, 317), _s(1.0001, port, TH_ACK, s, c + 317)]
    code, par_port, _ = _analyse(tmp_path, trames + _flux_temoin(7.0), capsys)
    flux = par_port["50300"]
    assert flux["signals"]["envoi_sans_reponse_ms"] > 5000
    assert code == 1 and flux["verdict"] != "RAS"
    assert "envoi-sans-reponse" not in [m["rule"] for m in flux["matches"]]


def test_la_regle_reprend_exactement_les_conditions_du_transport_sain():
    """« Envoi sans reponse » remplace « transport sain », et rien d'autre : ses
    conditions sont celles de `clean`, plus l'attente. Si l'une bouge sans
    l'autre, la nouvelle regle se mettrait a couvrir un flux que `clean`
    refuse, et l'alerte de repli disparaitrait avec."""
    chemin = Path(__file__).resolve().parents[1] / "netverdict" / "rules" / "builtin.yaml"
    regles = {r["id"]: r for r in yaml.safe_load(chemin.read_text(encoding="utf-8"))["rules"]}
    clean, envoi = regles["clean"], regles["envoi-sans-reponse"]
    attente = "envoi_sans_reponse_ms >= 500"
    assert envoi["when"]["all"] == clean["when"]["all"] + [attente]
    assert clean["unless"] == [attente]
    # Meme priorite : la nouvelle ligne prend la place de `clean`, pas celle
    # d'une regle rangee au-dessus de lui.
    assert envoi["verdict"] == "RAS" and envoi["priority"] == clean["priority"]
    # Le seuil est celui de la lenteur : une attente que `clean` accepterait
    # encore comme temps de reponse ne doit pas faire parler la nouvelle regle,
    # et inversement.
    lenteur = [c for bloc in clean["when"]["all"] if isinstance(bloc, dict)
               for c in bloc.get("any", []) if isinstance(c, str) and c.startswith("ttfb_ms_p95 <")]
    assert lenteur == ["ttfb_ms_p95 < 500"]


def test_la_meme_tolerance_vaut_pour_l_envoi_sans_reponse(tmp_path, capsys):
    """Les deux regles ont les memes conditions : un flux dont le seul renvoi
    a ete declare recu en double, et qui finit sur un envoi sans reponse, le
    dit aussi au lieu de retomber dans l'alerte de repli."""
    trames = _echanges_courts("client", tours=12)
    c, s = 1001 + 200 * 12, 5001 + 2000 * 12
    trames += [_c(5.0, 50100, PA, c, s, 317), _s(5.0001, 50100, TH_ACK, s, c + 317)]
    code, par_port, _ = _analyse(tmp_path, trames + _flux_temoin(11.0), capsys)
    flux = par_port["50100"]
    assert (flux["signals"]["retrans_total"], flux["signals"]["retrans_inutiles"]) == (1, 1)
    assert (code, flux["verdict"], flux["matches"][0]["rule"]) == (0, "RAS", "envoi-sans-reponse")
    assert "1 seul renvoi" in " ".join(flux["matches"][0]["evidence"])


def test_plusieurs_segments_sans_reponse_font_un_envoi_et_la_preuve_le_dit(tmp_path, capsys):
    # Trois messages de 100 octets a une seconde d'ecart, acquittes, sans
    # reponse : un envoi de 300 octets, et l'attente part du dernier segment.
    port = 50300
    trames = _ouverture(0.0, port, 1000, 5000)
    c, s = 1001, 5001
    for k in range(3):
        trames += [_c(1.0 + k, port, PA, c, s, 100), _s(1.0001 + k, port, TH_ACK, s, c + 100)]
        c += 100
    code, par_port, _ = _analyse(tmp_path, trames + _flux_temoin(9.0), capsys)
    flux = par_port["50300"]
    assert flux["signals"]["envoi_sans_reponse_octets"] == 300
    assert flux["signals"]["envoi_sans_reponse_ms"] == pytest.approx(6007, abs=1)
    preuve = flux["matches"][0]["evidence"][0]
    assert "300 octets en tout" in preuve and "apres son dernier segment" in preuve
    assert (code, flux["matches"][0]["rule"]) == (0, "envoi-sans-reponse")


def test_un_envoi_apres_la_fermeture_du_serveur_n_ouvre_pas_d_attente(tmp_path, capsys):
    """Le serveur a repondu, puis ferme son cote. Ce que le client envoie
    ensuite ne peut plus recevoir de reponse : le dire « reste sans reponse »
    renverrait vers une application qui n'a plus la parole."""
    port = 50300
    trames = _ouverture(0.0, port, 1000, 5000)
    c, s = 1001, 5001
    trames += [_c(1.0, port, PA, c, s, 150), _s(1.012, port, PA, s, c + 150, 600),
               _c(1.0125, port, TH_ACK, c + 150, s + 600),
               _s(1.5, port, TH_FIN | TH_ACK, s + 600, c + 150), _c(1.5002, port, TH_ACK, c + 150, s + 601),
               _c(2.0, port, PA, c + 150, s + 601, 100), _s(2.0002, port, TH_ACK, s + 601, c + 250)]
    code, par_port, _ = _analyse(tmp_path, trames + _flux_temoin(8.0), capsys)
    flux = par_port["50300"]
    assert flux["signals"].get("envoi_sans_reponse_ms") is None
    assert (code, flux["matches"][0]["rule"]) == (0, "clean")


@pytest.mark.parametrize("fermeture", ["fin", "rst"])
def test_une_attente_fermee_par_le_serveur_ne_repart_pas(tmp_path, fermeture):
    """Le serveur ferme (FIN) ou coupe (RST) une seconde apres un envoi reste
    sans reponse. Des octets du client qui passent ensuite ne rouvrent pas
    l'attente : elle reste bornee par cette fermeture, sur le premier envoi."""
    trames, t, c, s = _envoi_muet()
    if fermeture == "fin":
        trames += [_s(t + 1.0, 50300, TH_FIN | TH_ACK, s, c), _c(t + 1.0002, 50300, TH_ACK, c, s + 1)]
    else:
        trames.append(_s(t + 1.0, 50300, TH_RST, s, 0))
    trames += [_c(t + 2.0, 50300, PA, c, s + 1, 100)]
    sig = [x for x in _signaux(tmp_path, trames + _flux_temoin(t + 60.0)) if x.cport == 50300][0]
    assert sig.envoi_sans_reponse_ms == pytest.approx(1000, abs=1)
    assert (sig.envoi_sans_reponse_fin, sig.envoi_sans_reponse_octets) == ("server", 317)


# --------------------------------------------------------------------------
# 3. Les bornes de la tolerance (relecture du 04/12/2026)
# --------------------------------------------------------------------------

_PORT = 50100
# Ou en sont les deux sens apres les vingt tours de _echanges_courts (le
# dernier part a 6,7 s).
_C20, _S20, _T20 = 1001 + 200 * 20, 5001 + 2000 * 20, 8.0


def _pannes_hors_compte():
    """Le flux court du banc, avec son seul renvoi declare recu en double, et
    en plus un paquet reemis que le compte des retransmissions ne voit pas.
    Rend {nom: (trames, paquets hors compte attendus)}."""
    base = _echanges_courts("serveur")
    c, s, t = _C20, _S20, _T20
    return {
        # Le premier SYN part une seconde plus tot et se perd.
        "syn-perdu": ([_c(0.0, _PORT, TH_SYN, 1000, 0)] + [(ts + 1.0, tr) for ts, tr in base], 1),
        "synack-reemis": (base + [_s(0.2, _PORT, TH_SYN | TH_ACK, 5000, 1001)], 1),
        # Le FIN du serveur repart trois fois, jamais acquitte.
        "fin-jamais-acquitte": (base + [_s(t + d, _PORT, TH_FIN | TH_ACK, s, c) for d in (0, 0.2, 0.6, 1.4)], 3),
        # La derniere reponse porte le FIN ; l'accuse de ce FIN se perd, et il
        # repart seul trois fois, a la position qui SUIT ces donnees.
        "fin-porte-par-des-donnees-puis-reemis-seul": (
            base + [_c(t, _PORT, PA, c, s, 200), _s(t + 0.0003, _PORT, PA | TH_FIN, s, c + 200, 2000),
                    _c(t + 0.0015, _PORT, TH_ACK, c + 200, s + 2000)]
            + [_s(t + d, _PORT, TH_FIN | TH_ACK, s + 2000, c + 200) for d in (0.2, 0.6, 1.4)], 3),
        # Chemin mort : le dernier octet du client repart trois fois.
        "dernier-octet-jamais-acquitte": (base + [_c(t + d, _PORT, PA, c, s, 1) for d in (0, 0.2, 0.6, 1.4)], 3),
        # Pair disparu : trois sondes de maintien sans reponse.
        "sondes-sans-octet": (base + [_c(t + d, _PORT, TH_ACK, c - 1, s) for d in (0, 1, 2)], 3),
        "sondes-d-un-octet": (base + [_c(t + d, _PORT, TH_ACK, c - 1, s, 1) for d in (0, 1, 2)], 3),
        # Le client a ferme son cote (FIN acquitte) et sonde encore : la sonde se
        # place sur le numero du FIN.
        "sondes-apres-son-fin": (base + [_c(t, _PORT, TH_FIN | TH_ACK, c, s), _s(t + 0.0002, _PORT, TH_ACK, s, c + 1)]
                                 + [_c(t + 1 + d, _PORT, TH_ACK, c, s) for d in (0, 1)], 2),
        # Une sonde a laquelle le pair repond compte aussi : le champ compte des
        # paquets reemis, il ne juge pas.
        "sonde-repondue": (base + [_c(t, _PORT, TH_ACK, c - 1, s), _s(t + 0.0002, _PORT, TH_ACK, s, c)], 1),
        # La reponse du tour 3 repasse une milliseconde apres : trop pres pour
        # etre comptee comme retransmission.
        "copie-rapprochee": (base + [_s(1.0 + 0.3 * 3 + 0.0013, _PORT, PA, 5001 + 2000 * 3, 1001 + 200 * 4, 2000)], 1),
        # Un segment qui reemet 500 octets deja partis et en ajoute 500 neufs.
        "recouvrement": (base + [_s(t, _PORT, PA, s - 500, c, 1000), _c(t + 0.001, _PORT, TH_ACK, c, s + 500)], 1),
    }


@pytest.mark.parametrize("panne", sorted(_pannes_hors_compte()))
def test_un_autre_paquet_reemis_retire_la_tolerance(tmp_path, capsys, panne):
    """La tolerance affirme « c'est le seul paquet reemis de ce flux ». Avec un
    SYN perdu, un FIN ou un dernier octet jamais acquitte, des sondes sans
    reponse ou une copie rapprochee, c'est faux : le flux garde l'alerte
    qu'il avait avant la correction, et elle dit le compte."""
    trames, attendu = _pannes_hors_compte()[panne]
    code, _, (flux,) = _analyse(tmp_path, trames, capsys)
    s = flux["signals"]
    assert (s["retrans_total"], s["retrans_inutiles"]) == (1, 1)
    assert s["renvois_hors_compte"] == attendu
    assert (code, *_regle(flux)) == (1, "AMBIGU", "fallback-ambigu")
    assert f"retrans=1 dsack=1 hors_compte={attendu} " in flux["matches"][0]["evidence"][0]


@pytest.mark.parametrize("qui", ["client", "serveur"])
def test_une_rafale_d_accuses_identiques_retire_la_tolerance(tmp_path, capsys, qui):
    """Trois accuses identiques de suite : ce cote reclame un segment qui n'est
    pas arrive a sa place, perte ou desordre. Ce n'est plus le renvoi de queue
    isole que le banc a mesure sur des flux sains : le flux garde son alerte."""
    c, s, t = _C20, _S20, _T20
    if qui == "client":           # son dernier accuse du tour 19, puis trois identiques
        rafale = [_c(t + 0.0001 * i, _PORT, TH_ACK, c, s) for i in range(3)]
    else:                         # le serveur n'a encore emis aucun accuse sans donnee
        rafale = [_s(t + 0.0001 * i, _PORT, TH_ACK, s, c) for i in range(4)]
    code, _, (flux,) = _analyse(tmp_path, _echanges_courts("serveur") + rafale, capsys)
    sig = flux["signals"]
    assert (sig["retrans_total"], sig["retrans_inutiles"], sig["renvois_hors_compte"]) == (1, 1, 0)
    assert (sig["dup_ack_bursts_from_client"], sig["dup_ack_bursts_from_server"]) == ((1, 0) if qui == "client" else (0, 1))
    assert (code, *_regle(flux)) == (1, "AMBIGU", "fallback-ambigu")


@pytest.mark.parametrize(("segments", "regle", "code"), [(19, "fallback-ambigu", 1), (20, "clean", 0)])
def test_la_tolerance_demande_vingt_segments(tmp_path, capsys, segments, regle, code):
    """Sous vingt segments de donnees, le renvoi declare recu en double peut
    etre le seul temoin d'un chemin qui retarde : il garde son alerte. Neuf
    tours et un renvoi font 19 segments ; un envoi de plus en fait 20."""
    trames = _echanges_courts("serveur", tours=9)
    if segments == 20:
        c, s = 1001 + 200 * 9, 5001 + 2000 * 9
        trames += [_c(5.0, _PORT, PA, c, s, 200), _s(5.0003, _PORT, TH_ACK, s, c + 200)]
    obtenu, _, (flux,) = _analyse(tmp_path, trames, capsys)
    sig = flux["signals"]
    assert (sig["retrans_total"], sig["retrans_inutiles"], sig["renvois_hors_compte"]) == (1, 1, 0)
    assert sig["retrans_base"] == segments
    assert (obtenu, flux["matches"][0]["rule"]) == (code, regle)


def test_un_flux_long_compte_ses_paquets_reemis_hors_compte(tmp_path, capsys):
    """Sous 1 %, le flux est sain par son taux, tolerance ou pas. Sa preuve ne
    dit alors pas « aucun autre paquet reemis » : elle les compte. Et la ligne
    du rapport console sur les renvois toleres ne le range pas avec eux."""
    c, s = 1001 + 200 * 120, 5001 + 2000 * 120
    trames = _echanges_courts("serveur", tours=120)
    for d in (0.0, 1.0):
        trames += [_c(40.0 + d, _PORT, TH_ACK, c - 1, s), _s(40.0002 + d, _PORT, TH_ACK, s, c)]
    code, _, (flux,) = _analyse(tmp_path, trames, capsys)
    sig = flux["signals"]
    assert (sig["retrans_total"], sig["retrans_inutiles"], sig["renvois_hors_compte"]) == (1, 1, 2)
    assert sig["retrans_rate"] < 0.01
    assert (code, *_regle(flux)) == (0, "RAS", "clean")
    preuve = " ".join(flux["matches"][0]["evidence"])
    assert "(DSACK) : 1 sur 1" in preuve and "hors de ce compte (SYN, FIN, sondes, copies rapprochees) : 2" in preuve
    assert "tolere" not in preuve and "aucun autre paquet reemis" not in preuve
    _, _, (flux,) = _analyse(tmp_path, trames, capsys, lang="en")
    assert "outside that count (SYN, FIN, probes, close copies): 2" in " ".join(flux["matches"][0]["evidence"])
    assert "seul renvoi" not in _rapport_console(tmp_path, trames)


def _salve_renvoyee(n=10):
    """Le serveur emet `n` segments ; les accuses tardent de 400 ms, il les
    renvoie tous au RTO, et le client declare chacun recu en double. Puis la
    session reprend."""
    port = 50800
    trames = _ouverture(0.0, port, 1000, 5000)
    c, s = 1201, 5001
    trames.append(_c(1.0, port, PA, 1001, s, 200))
    for depart in (1.004, 1.210):
        trames += [_s(depart + 0.0001 * i, port, PA, s + 1000 * i, c, 1000) for i in range(n)]
    fin = s + 1000 * n
    trames.append(_c(1.404, port, TH_ACK, c, fin))
    trames += [_c(1.411 + 0.0001 * i, port, TH_ACK, c, fin, sack=[(s + 1000 * i, s + 1000 * (i + 1))])
               for i in range(n)]
    trames += [_c(2.0, port, PA, c, fin, 200), _s(2.004, port, PA, fin, c + 200, 1000),
               _c(2.006, port, TH_ACK, c + 200, fin + 1000)]
    return trames


@pytest.mark.parametrize(("lang", "compte", "lecture"), [
    ("fr", "(DSACK) : 10 sur 10", "SI LA LIGNE DSACK"),
    ("en", "(DSACK): 10 of 10", "IF THE DSACK LINE"),
])
def test_la_rafale_unique_dit_combien_de_renvois_le_pair_avait_deja(tmp_path, capsys, lang, compte, lecture):
    """Dix renvois sur dix declares recus en double : ce n'est pas une file
    qui deborde, et le verdict de rafale ne le disait pas (relecture du
    04/12/2026)."""
    code, _, (flux,) = _analyse(tmp_path, _salve_renvoyee(), capsys, lang=lang)
    s = flux["signals"]
    assert (s["retrans_total"], s["retrans_inutiles"], s["retrans_events"]) == (10, 10, 1)
    assert (code, *_regle(flux)) == (1, "AMBIGU", "perte-rafale-unique")
    assert any(compte in ligne for ligne in flux["matches"][0]["evidence"])
    assert lecture in flux["matches"][0]["remediation"]


@pytest.mark.parametrize(("lang", "compte"), [("fr", "(DSACK) : 1 sur 5"), ("en", "(DSACK): 1 of 5")])
def test_la_perte_sans_reprise_dit_combien_de_renvois_le_pair_avait_deja(tmp_path, capsys, lang, compte):
    # Un renvoi declare recu en double, puis un segment neuf qui repart quatre
    # fois en backoff sans jamais etre acquitte.
    trames = _reponse_puis_renvois([(0.030, 2000, 2772, (2000, 2772))])
    for d in (1.0, 1.2, 1.6, 2.4, 4.0):
        trames.append(_s(1.004 + d, 50600, PA, 5001 + 2772, 1201, 1000))
    code, _, (flux,) = _analyse(tmp_path, trames, capsys, lang=lang)
    s = flux["signals"]
    assert (s["retrans_total"], s["retrans_inutiles"]) == (5, 1)
    assert (code, *_regle(flux)) == (1, "RESEAU", "perte-sans-reprise")
    assert any(compte in ligne for ligne in flux["matches"][0]["evidence"])


def test_un_accuse_ancien_arrive_apres_le_fin_n_est_pas_une_sonde(tmp_path, capsys):
    """Vu sur la capture du lab prise sous gigue : un accuse du client, emis
    avant son FIN, arrive apres lui. Il se trouve une position en arriere,
    comme une sonde de maintien, mais son acquittement retarde sur celui du
    FIN : ce n'est pas un paquet reemis, et la tolerance tient."""
    c, s, t = _C20, _S20, _T20
    trames = _echanges_courts("serveur") + [
        _s(t, _PORT, PA, s, c, 500),
        _c(t + 0.010, _PORT, TH_FIN | TH_ACK, c, s + 500),
        _c(t + 0.030, _PORT, TH_ACK, c, s),                   # parti avant le FIN
        _s(t + 0.031, _PORT, TH_ACK, s + 500, c + 1)]
    code, _, (flux,) = _analyse(tmp_path, trames, capsys)
    assert flux["signals"]["renvois_hors_compte"] == 0
    assert (code, *_regle(flux)) == (0, "RAS", "clean")
