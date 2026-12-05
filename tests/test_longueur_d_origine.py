"""Segment a longueur IP nulle coupe par la capture : la longueur d'origine de la trame le montre (relecture 11).

pktmon, aux options de capture.ps1, garde un envoi LSO d'un serveur Windows en une seule trame dont l'en-tete IP
annonce une longueur nulle (verifie sur Windows Server 2025 le 05/12/2026 : pendant un envoi de 400 000 octets, les 19
envois de plus d'un MSS ont une longueur IP nulle, de 2 800 a 63 000 octets de charge chacun, 128 octets gardes). La
charge annoncee devenait les octets gardes : le segment ne paraissait pas coupe, et quand aucun autre segment du sens ne
l'etait, l'avertissement du DNS porte par TCP se taisait, alors que des reponses n'etaient pas lues. L'enregistrement
garde la longueur d'origine de la trame (pktmon l'ecrit exacte) : `read_capture` en deduit la charge, pour
l'avertissement seulement, et seulement quand le champ de longueur IP est nul (relecture 12).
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
    """Capture ecrite a la main, chaque trame coupee a `snaplen`. `orig_vraie` faux : la longueur d'origine ecrite
    est celle des octets gardes, comme un outil qui ne la garde pas. `options` : chaque bloc de paquet pcapng porte
    un commentaire, comme ceux de Wireshark."""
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
    """Longueur totale IPv4 mise a zero (Ethernet) : un envoi LSO pris avant sa segmentation."""
    assert trame[12:14] == b"\x08\x00"
    return trame[:16] + b"\x00\x00" + trame[18:]


# ------------------------------------------------------------------ la scene
N1, N2 = _nom(10), "z" * 5 + ".test"
R1 = _tcp_dns(_dns(0x9001, N1, True, 0, "10.1.2.3") + b"\x00" * 1754)
R2 = _tcp_dns(_dns(0x9002, N2, True, 0, "10.1.2.4") + b"\x00" * 2354)


def _scene(port=53):
    """Deux questions dans un segment (60 octets, entieres a 128), puis deux reponses de 1 800 et 2 400 octets,
    chacune plus longue qu'un MSS, envoyees en LSO : longueur IP nulle. Seules elles sont coupees a 128."""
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
    # La forme de la relecture 11 : entiere, les deux reponses sont lues ; coupee a 128, la seconde ne l'est pas, sa
    # question sort « pas de reponse », code 1. Avant : clef 0, aucun avertissement. Maintenant : clef 1.
    ext = ".pcapng" if forme.startswith("pcapng") else ".pcap"
    entier = _json(capsys, _ecrit(tmp_path / ("entier" + ext), _scene(), None, forme))
    coupe = _json(capsys, _ecrit(tmp_path / ("s128" + ext), _scene(), 128, forme))
    assert entier == (0, ["dns-clean", "dns-clean"], 0)
    assert coupe == (1, ["dns-clean", "dns-no-answer"], 1)


def test_sans_longueur_d_origine_le_sens_reste_muet(tmp_path, capsys):
    # Un outil qui ecrit pour longueur d'origine les octets gardes : rien ne montre la coupe de ces segments, et
    # aucun autre segment du sens n'est coupe. La limite reste, dite au README.
    coupe = _json(capsys, _ecrit(tmp_path / "s128.pcap", _scene(), 128, orig_vraie=False))
    assert coupe == (1, ["dns-clean", "dns-no-answer"], 0)


@pytest.mark.parametrize("forme", FORMES)
def test_read_capture_deduit_la_charge_de_la_trame(tmp_path, forme):
    ext = ".pcapng" if forme.startswith("pcapng") else ".pcap"
    cap = read_capture(_ecrit(tmp_path / ("s128" + ext), _scene(), 128, forme))
    lues = [(p.payload_len, p.payload_len_trame) for p in cap.tcp_packets]
    # La lecture ne change pas : `payload_len` reste les 74 octets gardes (128 - 14 - 20 - 20).
    assert lues == [(0, None), (0, None), (0, None), (60, None), (74, 1800), (74, 2400), (0, None),
                    (0, None), (0, None), (0, None)]
    # Capture entiere : rien n'est coupe, rien a deduire.
    cap = read_capture(_ecrit(tmp_path / ("entier" + ext), _scene(), None, forme))
    assert [p.payload_len_trame for p in cap.tcp_packets] == [None] * 10
    assert [p.payload_len for p in cap.tcp_packets][4:6] == [1800, 2400]


def test_hors_du_port_53_rien_n_est_deduit(tmp_path):
    # Seul l'avertissement du DNS porte par TCP lit cette longueur : ailleurs, rien ne change.
    cap = read_capture(_ecrit(tmp_path / "s128.pcap", _scene(port=8053), 128))
    assert [p.payload_len_trame for p in cap.tcp_packets] == [None] * 10
    assert [p.payload_len for p in cap.tcp_packets][4:6] == [74, 74]


def test_options_tcp_coupees_ne_comptent_pas_dans_la_charge(tmp_path):
    # IPv6 sous `tcpdump -i any` (SLL2) avec horodatages TCP : 92 octets d'en-tetes. Coupee a 84, la trame perd 8
    # octets d'options TCP et toute la charge : la vraie charge est la longueur d'origine moins les en-tetes entiers.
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
    # Les autres trames sont coupees aussi (92 octets d'en-tetes), mais leur longueur IP est vraie : rien a deduire.
    assert [p.payload_len_trame for p in cap.tcp_packets[:4]] == [None] * 4
    cap = read_capture(_ecrit(tmp_path / "s128.pcap", trames, 128, linktype=LINKTYPE_SLL2))
    reponse = cap.tcp_packets[4]
    assert (reponse.payload_len, reponse.payload_len_trame) == (36, 1800)


@pytest.mark.parametrize("forme", [f for f in FORMES if f.startswith("pcapng")])
def test_blocs_pcapng_a_options_et_snaplen_impair(tmp_path, forme):
    # Relecture 12 : un bloc qui porte des options, et 127 octets gardes (bourrage de 1 octet) ; la longueur ecrite
    # a la fin du bloc dit ou il commence, pas les octets gardes.
    cap = read_capture(_ecrit(tmp_path / "s127.pcapng", _scene(), 127, forme, options=True))
    assert [(p.payload_len, p.payload_len_trame) for p in cap.tcp_packets][4:6] == [(73, 1800), (73, 2400)]


def test_envoi_du_client_a_longueur_ip_nulle(tmp_path):
    # Une question de 1 800 octets envoyee en LSO, vers le port 53 : le sens client se deduit comme l'autre.
    q = _tcp_dns(_dns(0x9401, N1) + b"\x00" * 1770)
    assert len(q) == 1800
    trames = _connexion4([(q, [_tcp_dns(_dns(0x9401, N1, True, 0, "10.1.2.3"))])], fin_a=6.0)
    ts, trame = trames[3]
    trames[3] = (ts, _longueur_ip_nulle(trame))
    cap = read_capture(_ecrit(tmp_path / "s128.pcap", trames, 128))
    question = cap.tcp_packets[3]
    assert (question.dport, question.payload_len, question.payload_len_trame) == (53, 74, 1800)


def test_longueur_ip_non_nulle_mais_trop_courte_ne_donne_rien(tmp_path, capsys):
    # Relecture 12 : une longueur IP qui n'est pas nulle mais plus courte que les en-tetes TCP (20 octets annonces,
    # 32 d'en-tete avec les horodatages) est un paquet mal forme. dpkt coupe ses octets a cette longueur ; rien ne
    # s'en deduit, et rien n'est compte, entier comme coupe.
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


def test_trame_plus_courte_que_ses_en_tetes_tcp_ne_donne_rien(tmp_path):
    # Relecture 12 : longueur IP nulle, mais l'en-tete TCP annonce 60 octets et la trame d'origine n'en porte que
    # 30 (paquet mal forme), coupee a 60. La charge deduite serait negative : rien n'est deduit.
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 0, 1, 0, 64, 6, 0, socket.inet_aton("10.1.2.53"),
                     socket.inet_aton("10.1.2.9"))
    tcp = struct.pack(">HHIIBBHHH", 53, 55000, 5000, 1000, 15 << 4, PA, 65535, 0, 0) + b"\x01" * 10
    trame = b"\x02" * 12 + b"\x08\x00" + ip + tcp
    assert len(trame) == 64
    cap = read_capture(_ecrit(tmp_path / "s60.pcap", [(0.0, trame)], 60))
    assert [(p.payload_len, p.payload_len_trame) for p in cap.tcp_packets] == [(0, None)]


def test_derniere_trame_tronquee_par_la_fin_du_fichier(tmp_path):
    # Fichier coupe au milieu de la derniere trame (copie interrompue) : l'en-tete de l'enregistrement annonce plus
    # d'octets gardes que dpkt n'en rend. Rien n'est deduit de cet en-tete, et la lecture va au bout.
    chemin = _ecrit(tmp_path / "s128.pcap", _scene()[:5], 128)
    donnees = chemin.read_bytes()
    chemin.write_bytes(donnees[:-20])
    cap = read_capture(chemin)
    assert [p.payload_len_trame for p in cap.tcp_packets] == [None, None, None, None, None]
