"""Un paquet inhabituel ne coute ni la capture, ni un faux verdict, ni des minutes.

Trois defauts de la 0.11.0, tous vus sur de vrais paquets possibles :

- une erreur ICMPv6 qui cite un paquet chiffre (ESP) faisait dire « capture
  corrompue » de tout le fichier, code 2 ;
- la suite d'un datagramme IPv6 fragmente, derriere un en-tete Hop-by-Hop,
  etait lue comme un en-tete UDP : une conversation qui n'existe pas sortait ;
- le filtre des doublons UDP comparait chaque datagramme a tous ceux du meme
  instant : deux minutes pour une capture de 19 Mo.

Les trames sont ecrites octet par octet : dpkt ne se relit pas lui-meme.
"""
import json
import random
import socket
import struct
import time

import pytest

from netverdict.cli import main
from netverdict.pcap import DUP_CAPTURE_WINDOW_S, read_capture

C6, S6, R6 = "2001:db8::42", "2001:db8::443", "2001:db8::1"
TCP, UDP, ESP, ICMP6 = 6, 17, 50, 58
HOP_BY_HOP, ROUTAGE, FRAGMENT = 0, 43, 44


def _ip6(src, dst, suivant, corps):
    return (struct.pack("!IHBB", 6 << 28, len(corps), suivant, 64)
            + socket.inet_pton(socket.AF_INET6, src)
            + socket.inet_pton(socket.AF_INET6, dst) + corps)


def _tcp(sport, dport, seq, ack, drapeaux, charge=b""):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, drapeaux,
                       8192, 0, 0) + charge


def _udp(sport, dport, charge, annonce=None, somme=0):
    return struct.pack("!HHHH", sport, dport, 8 + (annonce or len(charge)),
                       somme) + charge


def _pcap(chemin, trames, lien=101):
    """`trames` : (heure en microsecondes, octets, longueur d'origine ou None)."""
    with open(chemin, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, lien))
        for us, octets, *reste in trames:
            entiere = reste[0] if reste else len(octets)
            f.write(struct.pack("<IIII", us // 1_000_000, us % 1_000_000,
                                len(octets), entiere) + octets)
    return chemin


def _connexion(t0=1_000_000):
    return [(t0, _ip6(C6, S6, TCP, _tcp(50000, 443, 1, 0, 0x02))),
            (t0 + 1000, _ip6(S6, C6, TCP, _tcp(443, 50000, 9, 2, 0x12))),
            (t0 + 2000, _ip6(C6, S6, TCP, _tcp(50000, 443, 2, 10, 0x10)))]


def _analyse(capsys, chemin, *options):
    capsys.readouterr()
    code = main(["analyze", str(chemin), "--json", *options])
    sortie = capsys.readouterr()
    return code, (json.loads(sortie.out) if sortie.out else {}), sortie.err


def _comptes_bouclent(st):
    return st["packets"] == sum(st[c] for c in (
        "tcp", "udp", "icmp", "other_ip", "non_ip", "fragments_skipped",
        "parse_errors"))


# --------------------------------------------------------- erreur ICMP et ESP

@pytest.mark.parametrize("chaine", [(), (HOP_BY_HOP,)], ids=["nu", "hop-by-hop"])
def test_une_erreur_sur_un_paquet_chiffre_ne_coute_pas_la_capture(tmp_path, capsys, chaine):
    esp = struct.pack("!II", 0x1234, 1) + b"x" * 24
    if chaine:
        cite = _ip6(C6, S6, HOP_BY_HOP, bytes([ESP, 0, 1, 4, 0, 0, 0, 0]) + esp)
    else:
        cite = _ip6(C6, S6, ESP, esp)
    erreur = _ip6(R6, C6, ICMP6, struct.pack("!BBHI", 1, 1, 0, 0) + cite)
    f = _pcap(tmp_path / "esp.pcap", _connexion() + [(1_500_000, erreur)])

    code, d, err = _analyse(capsys, f)
    assert (code, err) == (0, "")
    assert d["stats"]["tcp"] == 3 and d["stats"]["icmp"] == 1
    assert _comptes_bouclent(d["stats"])
    # Sous ESP les ports sont chiffres : l'erreur se compte, elle ne se
    # rattache a aucun flux.
    assert read_capture(f).icmp_events == []


def test_les_autres_erreurs_de_la_capture_restent_rattachees(tmp_path):
    esp = _ip6(C6, S6, ESP, struct.pack("!II", 0x1234, 1) + b"x" * 24)
    syn = _ip6(C6, S6, TCP, _tcp(50000, 443, 1, 0, 0x02))
    erreurs = [(1_500_000 + i, _ip6(R6, C6, ICMP6, struct.pack("!BBHI", 1, 1, 0, 0) + cite))
               for i, cite in enumerate((esp, syn))]
    ev, = read_capture(_pcap(tmp_path / "deux.pcap", _connexion() + erreurs)).icmp_events
    assert (ev.orig_sport, ev.orig_dport) == (50000, 443)


# ---------------------------------------------------------------- fragments

def _suite_de_fragment(chaine):
    """Le deuxieme fragment d'un datagramme : 16 octets du milieu, qui
    ressemblent a un en-tete UDP de NTP."""
    milieu = _udp(123, 123, b"\x00" * 8)
    corps = struct.pack("!BBHI", UDP, 0, (1448 // 8) << 3, 0x2A2A2A2A) + milieu
    suivant = FRAGMENT
    for type_ in reversed(chaine):
        if type_ == HOP_BY_HOP:
            corps = bytes([suivant, 0, 1, 4, 0, 0, 0, 0]) + corps
        else:      # routage de type 2, une adresse
            corps = (bytes([suivant, 2, 2, 0, 0, 0, 0, 0])
                     + socket.inet_pton(socket.AF_INET6, S6) + corps)
        suivant = type_
    return _ip6(C6, S6, suivant, corps)


@pytest.mark.parametrize("chaine", [(), (HOP_BY_HOP,), (ROUTAGE,), (HOP_BY_HOP, ROUTAGE)],
                         ids=["direct", "hop-by-hop", "routage", "les deux"])
def test_la_suite_d_un_datagramme_ipv6_n_est_pas_une_conversation(tmp_path, capsys, chaine):
    f = _pcap(tmp_path / "suite.pcap", [(1_000_000, _suite_de_fragment(chaine))])
    code, d, _ = _analyse(capsys, f)
    assert code == 0 and d["udp"] == []
    assert d["stats"]["fragments_skipped"] == 1 and d["stats"]["udp"] == 0
    assert _comptes_bouclent(d["stats"])


@pytest.mark.parametrize("chaine", [(), (HOP_BY_HOP,)], ids=["direct", "hop-by-hop"])
def test_une_erreur_sur_la_suite_d_un_datagramme_n_accuse_personne(tmp_path, capsys, chaine):
    """Ses donnees, lues comme des ports, designaient une conversation qui n'y
    est pour rien : « refuse par un pare-feu », code 1."""
    envoi = _ip6(C6, S6, UDP, _udp(123, 123, b"\x00" * 48))
    erreur = _ip6(R6, C6, ICMP6, struct.pack("!BBHI", 1, 1, 0, 0) + _suite_de_fragment(chaine))
    f = _pcap(tmp_path / "cite.pcap", [(1_000_000, envoi), (1_500_000, erreur)])
    code, d, _ = _analyse(capsys, f)
    assert (code, d["stats"]["udp"], d["stats"]["icmp"]) == (0, 1, 1)
    assert read_capture(f).icmp_events == []


def test_un_premier_fragment_garde_ses_ports(tmp_path):
    """Le premier fragment porte l'en-tete UDP : il se lit comme avant."""
    premier = _ip6(C6, S6, HOP_BY_HOP, bytes([FRAGMENT, 0, 1, 4, 0, 0, 0, 0])
                   + struct.pack("!BBHI", UDP, 0, 1, 0x2A2A2A2A)
                   + _udp(4000, 4500, b"z" * 1000, annonce=2000))
    cap = read_capture(_pcap(tmp_path / "premier.pcap", [(1_000_000, premier)]))
    p, = cap.udp_packets
    assert (p.sport, p.dport) == (4000, 4500)
    assert cap.stats.fragments_skipped == 0


# ------------------------------------------------------- doublons de capture

def _datagramme(cle, contenu, longueur, coupe):
    """(octets captures, longueur d'origine) d'un datagramme de `longueur`
    octets dont la capture garde les `coupe` premiers."""
    charge = (bytes([contenu]) * 8 + bytes(longueur))[:longueur]
    entier = _ip6(C6, S6, UDP, _udp(4000 + cle, 9999, charge, somme=1))
    return entier[:48 + min(coupe, longueur)], len(entier)


def _doublons_un_par_un(trames):
    """La definition du filtre, ecrite sans index : le premier datagramme des
    100 dernieres microsecondes qui a la meme cle, la meme longueur et les
    memes octets sur la partie que les deux copies montrent. Rend les rangs
    gardes."""
    recents, gardes = [], []
    for rang, (us, octets, _entiere) in enumerate(trames):
        t = us / 1_000_000 if us % 1_000_000 == 0 else us // 1_000_000 + (us % 1_000_000) / 1e6
        if recents and t < recents[-1][0] - DUP_CAPTURE_WINDOW_S:
            recents = []
        while recents and t - recents[0][0] >= DUP_CAPTURE_WINDOW_S:
            recents.pop(0)
        cle, charge = octets[40:48], octets[48:]
        for r in recents:
            commun = min(len(r[2]), len(charge))
            if (r[1] == cle and abs(t - r[0]) < DUP_CAPTURE_WINDOW_S
                    and r[2][:commun] == charge[:commun]):
                r[2] = max(r[2], charge, key=len)
                break
        else:
            recents.append([t, cle, charge])
            gardes.append(rang)
    return gardes


@pytest.mark.parametrize("graine", range(8))
def test_le_filtre_garde_exactement_les_memes_datagrammes(tmp_path, graine):
    """L'index ne change aucun choix : tirages serres, copies coupees a des
    endroits differents, horloge qui recule."""
    alea = random.Random(graine)
    us, trames = 5_000_000, []
    for _ in range(600):
        us += alea.choice([0, 0, 1, 7, 40, 99, 100, 101, 400, -3, -60, -100, -250])
        octets, entiere = _datagramme(alea.randrange(3), alea.randrange(2),
                                      alea.choice([12, 30]), alea.choice([0, 6, 9, 30]))
        trames.append((us, octets, entiere))
    cap = read_capture(_pcap(tmp_path / "alea.pcap", trames))
    gardes = _doublons_un_par_un(trames)
    assert 50 < len(gardes) < 550                 # le tirage eprouve les deux cas
    assert cap.stats.udp_dup_capture == len(trames) - len(gardes)
    # Le lecteur range ensuite les datagrammes par heure : l'ordre ne compte pas.
    assert (sorted((round(p.ts * 1e6), p.sport, p.payload_len) for p in cap.udp_packets)
            == sorted((trames[r][0], struct.unpack_from("!H", trames[r][1], 40)[0],
                       struct.unpack_from("!H", trames[r][1], 44)[0] - 8) for r in gardes))


def test_des_milliers_de_datagrammes_du_meme_instant_se_lisent_vite(tmp_path):
    """Compare a la MEME capture etalee dans le temps : le rapport ne depend
    pas de la machine, une duree en secondes si."""
    def lecture(nom, pas):
        trames = []
        for i in range(12_000):
            octets, entiere = _datagramme(i % 5000, i % 251, 30, 30)
            trames.append((5_000_000 + i * pas, octets[:-4] + struct.pack("!I", i), entiere))
        f = _pcap(tmp_path / nom, trames)
        depart = time.perf_counter()
        cap = read_capture(f)
        duree = time.perf_counter() - depart
        assert len(cap.udp_packets) == 12_000
        return duree

    etale = min(lecture("etale.pcap", 200) for _ in range(2))
    serre = min(lecture("serre.pcap", 0) for _ in range(2))
    assert serre < 3 * etale, f"{serre:.2f} s contre {etale:.2f} s"
