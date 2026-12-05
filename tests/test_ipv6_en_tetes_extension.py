"""En-tetes d'extension IPv6 sous TCP : la charge ne les compte pas (05/12/2026).

`plen` compte les en-tetes d'extension IPv6 (hop-by-hop, options de
destination, routage, fragment). Les laisser dans la longueur de charge TCP
allongeait chaque segment de leur taille, et la suite du flux passait pour
des retransmissions : le flux sain de ce fichier, derriere l'une des quatre
chaines ci-dessous, sortait RESEAU avec cinq retransmissions et le code de
retour 1 (0.9.0 et main).

Chaque flux est ecrit deux fois, sans et avec en-tetes d'extension : la
lecture doit etre la meme.
"""
import json
import socket
import struct

import pytest
from dpkt.tcp import TH_ACK, TH_FIN, TH_PUSH, TH_SYN

from netverdict.cli import main
from netverdict.pcap import read_capture

C6, S6 = "2001:db8::42", "2001:db8::443"
PA = TH_PUSH | TH_ACK
HOP_BY_HOP, FRAGMENT, OPTIONS_DESTINATION = 0, 44, 60


def _ext(type_, suivant):
    if type_ in (HOP_BY_HOP, OPTIONS_DESTINATION):
        # 8 octets : en-tete suivant, longueur 0, une option PadN de 4 octets.
        return struct.pack(">BB", suivant, 0) + b"\x01\x04\x00\x00\x00\x00"
    if type_ == FRAGMENT:
        # Fragment atomique (RFC 6946) : decalage 0, pas d'autre fragment.
        return struct.pack(">BBHI", suivant, 0, 0, 0x2A2A2A2A)
    raise ValueError(type_)


def _trame(du_client, flags, seq, ack, charge, chaine, horodatage):
    src, dst = (C6, S6) if du_client else (S6, C6)
    sport, dport = (50000, 443) if du_client else (443, 50000)
    opts = b"\x01\x01\x08\x0a" + struct.pack(">II", horodatage, 1)
    l4 = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, ((20 + len(opts)) // 4) << 4,
                     flags, 65535, 0, 0) + opts + charge
    ext = b"".join(_ext(t, chaine[i + 1] if i + 1 < len(chaine) else 6)
                   for i, t in enumerate(chaine))
    ip = (struct.pack(">IHBB", 0x60000000, len(ext) + len(l4), chaine[0] if chaine else 6, 64)
          + socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
          + ext + l4)
    macs = b"\x02\x00\x00\x00\x04\x43\x02\x00\x00\x00\x00\x42"
    return (macs if du_client else macs[6:] + macs[:6]) + b"\x86\xdd" + ip


def _flux_sain(chaine):
    """Poignee de main, trois requetes de 100 octets et leurs reponses de 300,
    fermeture : un flux sans perte ni attente."""
    trames, t = [], 0.0
    c, s = 1000, 5000

    def seg(du_client, flags, seq, ack, charge=b""):
        trames.append((t, _trame(du_client, flags, seq, ack, charge, chaine, int(t * 1000) + 1)))

    seg(True, TH_SYN, c, 0)
    t += 0.010
    seg(False, TH_SYN | TH_ACK, s, c + 1)
    t += 0.010
    c, s = c + 1, s + 1
    seg(True, TH_ACK, c, s)
    for _ in range(3):
        t += 0.050
        seg(True, PA, c, s, b"q" * 100)
        c += 100
        t += 0.020
        seg(False, PA, s, c, b"r" * 300)
        s += 300
        t += 0.010
        seg(True, TH_ACK, c, s)
    t += 0.050
    seg(True, TH_FIN | TH_ACK, c, s)
    t += 0.010
    seg(False, TH_FIN | TH_ACK, s, c + 1)
    t += 0.010
    seg(True, TH_ACK, c + 1, s + 1)
    return trames


def _ecrit(tmp_path, nom, trames):
    chemin = tmp_path / f"{nom}.pcap"
    with open(chemin, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for ts, buf in trames:
            sec = int(ts)
            f.write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)), len(buf), len(buf)) + buf)
    return chemin


def _json(capsys, chemin):
    capsys.readouterr()
    code = main(["analyze", str(chemin), "--json"])
    texte = capsys.readouterr().out.replace(str(chemin), "X").replace(chemin.name, "X")
    return code, json.loads(texte)


CHAINES = {
    "hop_by_hop": (HOP_BY_HOP,),
    "options_destination": (OPTIONS_DESTINATION,),
    "hop_by_hop_puis_options": (HOP_BY_HOP, OPTIONS_DESTINATION),
    "fragment_atomique": (FRAGMENT,),
}


@pytest.mark.parametrize("nom", sorted(CHAINES))
def test_la_charge_ne_compte_pas_les_en_tetes(tmp_path, nom):
    cap = read_capture(str(_ecrit(tmp_path, nom, _flux_sain(CHAINES[nom]))), "fr")
    charges = sorted(p.payload_len for p in cap.tcp_packets if p.payload_len)
    assert charges == [100] * 3 + [300] * 3


@pytest.mark.parametrize("nom", sorted(CHAINES))
def test_meme_lecture_que_sans_en_tete(tmp_path, capsys, nom):
    code_nu, nu = _json(capsys, _ecrit(tmp_path, "nu", _flux_sain(())))
    code, avec = _json(capsys, _ecrit(tmp_path, nom, _flux_sain(CHAINES[nom])))
    assert [f["verdict"] for f in nu["flows"]] == ["RAS"]
    assert avec["flows"][0]["signals"]["retrans_total"] == 0
    assert (code, avec["flows"]) == (code_nu, nu["flows"])
