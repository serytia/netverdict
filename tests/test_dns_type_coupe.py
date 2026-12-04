"""Nom DNS lu en entier, type coupe par la capture (revue du 04/12/2026).

Quand le snaplen tombe sur l'octet nul qui finit le nom de la question, ou
dans les deux octets de son type, le nom se lit en entier et le type non. A et
AAAA du meme nom, que getaddrinfo pose sur le meme socket a quelques
microsecondes avec deux identifiants, tombaient alors sous la meme cle et le
socket commun les faisait passer pour une reemission : une seule resolution
« repondue apres reemission », RESEAU, code retour 1, sur du trafic sain. La
bande est etroite (deux longueurs de nom par encapsulation et par snaplen),
mais elle tombe sur des noms courants : 13 et 14 caracteres en IPv6 sous
`tcpdump -i any -s 96`, 39 et 40 en Ethernet/IPv4 a `-s 96`.

L'oracle de chaque test : la capture coupee se lit comme la capture entiere
(memes regles, memes tentatives, memes latences, memes reponses orphelines),
et le type qu'elle n'a pas s'affiche « ? ».
"""
import itertools
import json
import socket
import struct

import dpkt
import pytest
from dpkt.tcp import TH_ACK, TH_PUSH, TH_SYN

from netverdict.cli import main
from netverdict.dns import parse_dns_datagram

# Adresses de documentation (RFC 5737, RFC 3849).
C4, R4, R4B, AUTRE4 = "192.0.2.42", "192.0.2.53", "192.0.2.54", "198.51.100.10"
C6, R6, AUTRE6 = "2001:db8::42", "2001:db8::53", "2001:db8:1::10"
MAC_C, MAC_R = b"\x02\x00\x00\x00\x00\x42", b"\x02\x00\x00\x00\x00\x01"
ETHERNET, SLL2 = 1, 276
A, AAAA = 1, 28
PA = TH_PUSH | TH_ACK
T0 = 1_700_000_000.0
HORODATAGES = b"\x01\x01\x08\x0a" + struct.pack(">II", 1000, 2000)
_ident = itertools.count(1)

# (identifiant, encapsulation, IPv6, longueur du nom) : a `-s 96`, la coupe
# tombe juste apres l'octet nul du nom (« zero ») ou sur le premier octet du
# type (« type1 »).
BANDE = [("eth_v4_zero", ETHERNET, False, 40), ("eth_v4_type1", ETHERNET, False, 39),
         ("sll2_v6_zero", SLL2, True, 14), ("sll2_v6_type1", SLL2, True, 13)]


# ------------------------------------------------------------------ fabriques
def _nom(n):
    """Un nom de n caracteres sous un domaine reserve (RFC 2606)."""
    fin = ".example.net" if n >= 13 else ".test"
    nom = ("app-" + "x" * 60)[:n - len(fin)] + fin
    assert len(nom) == n and not nom.startswith(".")
    return nom


def _dns(txid, nom, qtype=A, reponse=False, tc=False):
    drapeaux = 0x8180 if reponse else 0x0100
    if tc:
        drapeaux |= 0x0200
    question = b"".join(bytes([len(x)]) + x.encode() for x in nom.split("."))
    question += b"\x00" + struct.pack(">HH", qtype, 1)
    enregistrement = b""
    if reponse and not tc:
        rdata = (socket.inet_pton(socket.AF_INET6, "2001:db8:2::10") if qtype == AAAA
                 else socket.inet_aton("203.0.113.10"))
        enregistrement = b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 60, len(rdata)) + rdata
    return (struct.pack(">HHHHHH", txid, drapeaux, 1, 1 if enregistrement else 0, 0, 0)
            + question + enregistrement)


def _ip(src, dst, proto, couche):
    longueur = len(bytes(couche))
    if ":" in src:
        ip = dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, src),
                          dst=socket.inet_pton(socket.AF_INET6, dst),
                          nxt=proto, hlim=64, plen=longueur)
        ip.data = couche
        return 0x86DD, bytes(ip)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst),
                    p=proto, ttl=64, id=next(_ident) & 0xFFFF)
    ip.data = couche
    ip.len = 20 + longueur
    return 0x0800, bytes(ip)


def _trame(type_eth, ip, sortant, lien, vlan=None):
    mac = MAC_C if sortant else MAC_R
    if lien == SLL2:
        # En-tete de `tcpdump -i any` (LINUX_SLL2, 20 octets).
        return struct.pack(">HHIHBB8s", type_eth, 0, 2, 1, 4 if sortant else 0, 6,
                           mac + b"\x00\x00") + ip
    dst = MAC_R if sortant else MAC_C
    tag = (b"\x81\x00" + struct.pack(">H", vlan)) if vlan else b""
    return dst + mac + tag + struct.pack(">H", type_eth) + ip


def _udp(t, src, dst, sport, dport, charge, lien=ETHERNET, vlan=None):
    u = dpkt.udp.UDP(sport=sport, dport=dport, data=charge)
    u.ulen = 8 + len(charge)
    type_eth, ip = _ip(src, dst, dpkt.ip.IP_PROTO_UDP, u)
    return T0 + t, _trame(type_eth, ip, dport == 53, lien, vlan)


def _tcp(t, src, dst, sport, dport, flags, seq, ack, charge=b"", lien=ETHERNET):
    seg = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, win=65535)
    seg.opts = HORODATAGES
    seg.off = (20 + len(HORODATAGES)) // 4
    seg.data = charge
    type_eth, ip = _ip(src, dst, dpkt.ip.IP_PROTO_TCP, seg)
    return T0 + t, _trame(type_eth, ip, dport == 53, lien)


def _ecrit(tmp_path, nom, trames, lien, snaplen=None):
    """La capture, chaque trame coupee a `snaplen` comme par `tcpdump -s`."""
    chemin = tmp_path / f"{nom}.pcap"
    snap = snaplen or 262144
    with open(chemin, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snap, lien))
        for ts, buf in sorted(trames, key=lambda x: x[0]):
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            if usec >= 1_000_000:
                sec, usec = sec + 1, usec - 1_000_000
            pris = buf[:snap]
            f.write(struct.pack("<IIII", sec, usec, len(pris), len(buf)) + pris)
    return chemin


def _lecture(capsys, chemin):
    """Code retour ; par resolution : debut, regle, tentatives, latence,
    resolveur ; reponses orphelines ; types affiches dans l'ordre du temps."""
    capsys.readouterr()
    code = main(["analyze", str(chemin), "--json"])
    d = json.loads(capsys.readouterr().out)
    par_temps = sorted(d["dns"], key=lambda e: e["signals"]["t_first"])
    resolutions = [
        (round(e["signals"]["t_first"] - T0, 6),
         e["matches"][0]["rule"] if e["matches"] else "-",
         e["signals"]["attempts"],
         None if e["signals"]["latency_ms"] is None else round(e["signals"]["latency_ms"], 1),
         e["signals"]["resolver"])
        for e in par_temps]
    return {"code": code, "resolutions": resolutions,
            "orphelines": d["stats"]["dns_orphelins"],
            "types": [e["qtype"] for e in par_temps], "dns": par_temps}


def _les_deux(capsys, tmp_path, nom, trames, lien, snaplen=96):
    entier = _lecture(capsys, _ecrit(tmp_path, nom, trames, lien))
    coupe = _lecture(capsys, _ecrit(tmp_path, f"{nom}_s{snaplen}", trames, lien, snaplen))
    return entier, coupe


def _meme_lecture(entier, coupe):
    return [entier[k] for k in ("code", "resolutions", "orphelines")] \
        == [coupe[k] for k in ("code", "resolutions", "orphelines")]


def _adresses(v6):
    return (C6, R6, AUTRE6) if v6 else (C4, R4, AUTRE4)


def _a_et_aaaa(nom, v6, lien, reponses=True):
    """getaddrinfo : A puis AAAA sur le MEME socket, 20 us d'ecart, deux
    identifiants ; reponses a 4 et 5 ms."""
    c, r, _autre = _adresses(v6)
    trames = [_udp(0.000000, c, r, 40000, 53, _dns(0x1a01, nom, A), lien),
              _udp(0.000020, c, r, 40000, 53, _dns(0x1a02, nom, AAAA), lien)]
    if reponses:
        trames += [_udp(0.004, r, c, 53, 40000, _dns(0x1a01, nom, A, True), lien),
                   _udp(0.005, r, c, 53, 40000, _dns(0x1a02, nom, AAAA, True), lien)]
    return trames


# ------------------------------------------------------------------ la bande
COUPES = [(ETHERNET, False, 41, "nom coupe"), (ETHERNET, False, 40, "type coupe"),
          (ETHERNET, False, 39, "type coupe"), (ETHERNET, False, 38, "type lu"),
          (SLL2, True, 15, "nom coupe"), (SLL2, True, 14, "type coupe"),
          (SLL2, True, 13, "type coupe"), (SLL2, True, 12, "type lu")]


@pytest.mark.parametrize("lien,v6,n,attendu", COUPES, ids=[
    f"{'sll2_v6' if c[0] == SLL2 else 'eth_v4'}_{c[2]}" for c in COUPES])
def test_la_coupe_a_96_octets_tombe_ou_on_l_attend(lien, v6, n, attendu):
    c, r, _autre = _adresses(v6)
    _ts, trame = _udp(0.0, c, r, 40000, 53, _dns(0x1a01, _nom(n), AAAA), lien)
    entete = (20 if lien == SLL2 else 14) + (40 if v6 else 20) + 8
    charge = trame[entete:]
    m = parse_dns_datagram(0.0, c, r, 40000, 53, trame[:96][entete:], len(charge))
    assert m.capture_truncated is True
    lu = ("nom coupe" if m.qname is None
          else "type coupe" if m.qtype is None else "type lu")
    assert lu == attendu
    if attendu != "nom coupe":
        assert m.qname == _nom(n)
    if attendu == "type lu":
        assert m.qtype == AAAA


# ------------------------------------------------------------------ B1
class TestNomEntierTypeCoupe:
    @pytest.mark.parametrize("cas,lien,v6,n", BANDE, ids=[b[0] for b in BANDE])
    def test_a_et_aaaa_sains_restent_deux_resolutions_saines(self, tmp_path, capsys,
                                                               cas, lien, v6, n):
        # Avant : une resolution, deux tentatives, « reponse apres
        # reemission », RESEAU, code 1, et la reponse AAAA orpheline.
        entier, coupe = _les_deux(capsys, tmp_path, cas, _a_et_aaaa(_nom(n), v6, lien), lien)
        assert _meme_lecture(entier, coupe)
        assert coupe["code"] == 0 and coupe["orphelines"] == 0
        assert [(r[1], r[2]) for r in coupe["resolutions"]] == [("dns-clean", 1)] * 2

    def test_le_type_inconnu_s_affiche_point_d_interrogation(self, tmp_path, capsys):
        entier, coupe = _les_deux(capsys, tmp_path, "types",
                                  _a_et_aaaa(_nom(14), True, SLL2), SLL2)
        assert entier["types"] == ["A", "AAAA"]
        assert coupe["types"] == ["?", "?"]
        assert [e["qname"] for e in coupe["dns"]] == [_nom(14)] * 2
        assert [e["signals"]["qname_truncated"] for e in coupe["dns"]] == [False, False]

    def test_a_et_aaaa_sans_reponse_capture_courte(self, tmp_path, capsys):
        # Capture arretee 2 s apres les questions : indecidable, AMBIGU, deux
        # fois. Avant : une question « reemise », RESEAU, confiance haute.
        trames = _a_et_aaaa(_nom(14), True, SLL2, reponses=False)
        trames.append(_udp(2.0, C6, AUTRE6, 47000, 47001, b"bruit", SLL2))
        entier, coupe = _les_deux(capsys, tmp_path, "muet", trames, SLL2)
        assert _meme_lecture(entier, coupe)
        assert [(r[1], r[2]) for r in coupe["resolutions"]] \
            == [("dns-unanswered-capture-too-short", 1)] * 2

    def test_aaaa_perdue_puis_les_deux_reposees(self, tmp_path, capsys):
        # La reponse AAAA se perd ; cinq secondes plus tard la libc repose A
        # puis AAAA, memes identifiants, meme socket. La question A deja
        # repondue ouvre une resolution neuve ; AAAA, toujours ouverte, est
        # reemise et sort lente (5008 ms). Avant : la lenteur disparaissait.
        nom = _nom(39)
        trames = [_udp(0.000000, C4, R4, 40020, 53, _dns(0x1d01, nom, A)),
                  _udp(0.000020, C4, R4, 40020, 53, _dns(0x1d02, nom, AAAA)),
                  _udp(0.004000, R4, C4, 53, 40020, _dns(0x1d01, nom, A, True)),
                  _udp(5.000000, C4, R4, 40020, 53, _dns(0x1d01, nom, A)),
                  _udp(5.004000, R4, C4, 53, 40020, _dns(0x1d01, nom, A, True)),
                  _udp(5.004100, C4, R4, 40020, 53, _dns(0x1d02, nom, AAAA)),
                  _udp(5.008000, R4, C4, 53, 40020, _dns(0x1d02, nom, AAAA, True))]
        entier, coupe = _les_deux(capsys, tmp_path, "aaaa_perdue", trames, ETHERNET)
        assert _meme_lecture(entier, coupe)
        assert [(r[1], r[2], r[3]) for r in coupe["resolutions"]] == [
            ("dns-clean", 1, 4.0), ("dns-slow", 2, 5008.0), ("dns-clean", 1, 4.0)]

    REEMISSIONS = [("meme_socket_meme_identifiant", 40000, 0x1a01, R4, 1.0),
                   ("meme_socket_nouvel_identifiant", 40000, 0x1a03, R4, 1.0),
                   ("second_resolveur_meme_identifiant", 40001, 0x1a01, R4B, 5.0),
                   ("second_resolveur_nouvel_identifiant", 40001, 0x1a03, R4B, 5.0)]

    @pytest.mark.parametrize("variante,sport,txid,resolveur,t", REEMISSIONS,
                             ids=[r[0] for r in REEMISSIONS])
    def test_la_vraie_reemission_reste_une_reemission(self, tmp_path, capsys,
                                                      variante, sport, txid, resolveur, t):
        # A et AAAA partent ensemble ; AAAA est repondue, A non. Apres le
        # delai, A est reposee (meme socket ou suivant, meme identifiant ou
        # non) : une resolution A a deux tentatives, comme en capture entiere.
        nom = _nom(40)
        trames = [_udp(0.000000, C4, R4, 40000, 53, _dns(0x1a01, nom, A)),
                  _udp(0.000020, C4, R4, 40000, 53, _dns(0x1a02, nom, AAAA)),
                  _udp(0.005000, R4, C4, 53, 40000, _dns(0x1a02, nom, AAAA, True)),
                  _udp(t, C4, resolveur, sport, 53, _dns(txid, nom, A)),
                  _udp(t + 0.004, resolveur, C4, 53, sport, _dns(txid, nom, A, True))]
        entier, coupe = _les_deux(capsys, tmp_path, variante, trames, ETHERNET)
        assert _meme_lecture(entier, coupe)
        assert [(r[1], r[2]) for r in coupe["resolutions"]] == [
            ("dns-slow", 2), ("dns-clean", 1)]

    def test_a_et_aaaa_reposees_au_second_resolveur(self, tmp_path, capsys):
        # Le premier serveur se tait ; cinq secondes plus tard A et AAAA
        # partent vers le second, d'un socket neuf, avec les memes
        # identifiants. Chaque question reposee retrouve SA resolution par
        # l'identifiant : l'ecart seul les aurait croisees. La reponse
        # tardive du premier serveur reste orpheline, comme en entier.
        nom = _nom(40)
        trames = [_udp(0.000000, C4, R4, 40300, 53, _dns(0x3a01, nom, A)),
                  _udp(0.000020, C4, R4, 40300, 53, _dns(0x3a02, nom, AAAA)),
                  _udp(5.000000, C4, R4B, 40301, 53, _dns(0x3a01, nom, A)),
                  _udp(5.000020, C4, R4B, 40301, 53, _dns(0x3a02, nom, AAAA)),
                  _udp(5.010000, R4B, C4, 53, 40301, _dns(0x3a01, nom, A, True)),
                  _udp(5.011000, R4B, C4, 53, 40301, _dns(0x3a02, nom, AAAA, True)),
                  _udp(5.030000, R4, C4, 53, 40300, _dns(0x3a01, nom, A, True))]
        entier, coupe = _les_deux(capsys, tmp_path, "second_resolveur", trames, ETHERNET)
        assert _meme_lecture(entier, coupe)
        assert [(r[1], r[2], r[3]) for r in coupe["resolutions"]] == [
            ("dns-slow", 2, 5010.0), ("dns-slow", 2, 5011.0)]
        assert coupe["orphelines"] == 1

    def _vlan(self, question_taguee):
        # Ethernet/IPv4 a -s 96 : le tag 802.1Q d'un seul cote decale la coupe
        # de quatre octets. Avec 36 caracteres, le cote tague perd le type et
        # l'autre le lit.
        nom = _nom(36)
        q = _udp(0.000, C4, R4, 40600, 53, _dns(0x6a01, nom, A),
                 vlan=100 if question_taguee else None)
        r = _udp(0.005, R4, C4, 53, 40600, _dns(0x6a01, nom, A, True),
                 vlan=None if question_taguee else 100)
        return [q, r, _udp(7.0, C4, AUTRE4, 47000, 47001, b"bruit")]

    @pytest.mark.parametrize("question_taguee", [True, False],
                             ids=["question_taguee", "reponse_taguee"])
    def test_question_et_reponse_coupees_a_des_endroits_differents(self, tmp_path, capsys,
                                                                   question_taguee):
        # Avant : la reponse ne retrouvait pas sa question, qui sortait « le
        # serveur DNS ne repond pas », RESEAU, avec une reponse orpheline.
        entier, coupe = _les_deux(capsys, tmp_path, f"vlan_{question_taguee}",
                                  self._vlan(question_taguee), ETHERNET)
        assert _meme_lecture(entier, coupe)
        assert coupe["code"] == 0 and coupe["orphelines"] == 0
        assert [r[1] for r in coupe["resolutions"]] == ["dns-clean"]
        # Le type lu d'un cote vaut pour la resolution, d'ou qu'il vienne.
        assert coupe["types"] == ["A"]

    def test_repli_tcp_apres_reponse_tronquee(self, tmp_path, capsys):
        # A et AAAA en UDP, A repondue TC=1, AAAA repondue ; A et AAAA
        # rejouees en TCP sur une connexion neuve. Le repli se reconnait au
        # nom, pas au type. Avant : code 1 sur la capture coupee.
        nom = _nom(40)
        qa, q4 = _dns(0x9b01, nom, A), _dns(0x9b02, nom, AAAA)
        ra, r4 = _dns(0x9b01, nom, A, True), _dns(0x9b02, nom, AAAA, True)
        qt = struct.pack(">H", len(qa)) + qa + struct.pack(">H", len(q4)) + q4
        rt = struct.pack(">H", len(ra)) + ra + struct.pack(">H", len(r4)) + r4
        trames = [_udp(5.000000, C4, R4, 40900, 53, _dns(0x9a01, nom, A)),
                  _udp(5.000020, C4, R4, 40900, 53, _dns(0x9a02, nom, AAAA)),
                  _udp(5.010000, R4, C4, 53, 40900, _dns(0x9a01, nom, A, True, tc=True)),
                  _udp(5.011000, R4, C4, 53, 40900, _dns(0x9a02, nom, AAAA, True)),
                  _tcp(5.012, C4, R4, 40901, 53, TH_SYN, 1000, 0),
                  _tcp(5.013, R4, C4, 53, 40901, TH_SYN | TH_ACK, 2000, 1001),
                  _tcp(5.014, C4, R4, 40901, 53, TH_ACK, 1001, 2001),
                  _tcp(5.020, C4, R4, 40901, 53, PA, 1001, 2001, qt),
                  _tcp(5.025, R4, C4, 53, 40901, PA, 2001, 1001 + len(qt), rt),
                  _tcp(5.026, C4, R4, 40901, 53, TH_ACK, 1001 + len(qt), 2001 + len(rt))]
        entier, coupe = _les_deux(capsys, tmp_path, "repli_tcp", trames, ETHERNET)
        assert entier["code"] == coupe["code"] == 0
        # Les deux resolutions UDP se lisent comme en entier. Les messages
        # portes par TCP, eux, sont coupes plus tot (en-tete TCP plus long) :
        # leur compte n'est pas l'objet de ce test.
        udp = [r for r in coupe["resolutions"] if r[0] < 5.01]
        assert udp == [r for r in entier["resolutions"] if r[0] < 5.01]
        assert [r[1] for r in udp] == ["-", "dns-clean"]
        tronquee = next(e["signals"] for e in coupe["dns"] if e["signals"]["dns_truncated"])
        assert tronquee["tcp_retry_ok"] is True

    PRIX = [("une_seule_reponse", False, 1, [("dns-no-answer", 1), ("dns-clean", 1)]),
            ("les_deux_reponses", True, 0, [("dns-clean", 1), ("dns-clean", 1)])]

    @pytest.mark.parametrize("variante,deux,code,lecture", PRIX, ids=[p[0] for p in PRIX])
    def test_prix_connu_la_meme_question_reposee_vite_avec_un_nouvel_identifiant(
            self, tmp_path, capsys, variante, deux, code, lecture):
        # UNE LIMITE, dite au README, pas un comportement voulu. Le type
        # coupe, la meme question A reposee du meme socket avec un nouvel
        # identifiant 0,2 s plus tard ne se distingue pas de la paire A et
        # AAAA d'une libc : elle se lit comme deux resolutions. La capture
        # entiere y voit une reemission, RESEAU, code 1. Si une question
        # reste sans reponse l'alerte reste, sous un autre nom ; si les deux
        # sont repondues elle est perdue. Ce test tient le README a jour :
        # s'il casse, la limite a bouge.
        nom = _nom(40)
        trames = [_udp(0.000, C4, R4, 40700, 53, _dns(0x7a01, nom, A)),
                  _udp(0.200, C4, R4, 40700, 53, _dns(0x7a03, nom, A)),
                  _udp(0.204, R4, C4, 53, 40700, _dns(0x7a03, nom, A, True))]
        if deux:
            trames.append(_udp(0.230, R4, C4, 53, 40700, _dns(0x7a01, nom, A, True)))
        trames.append(_udp(9.0, C4, AUTRE4, 47000, 47001, b"bruit"))
        entier, coupe = _les_deux(capsys, tmp_path, variante, trames, ETHERNET)
        assert entier["code"] == 1
        assert [(r[1], r[2]) for r in entier["resolutions"]] == [("dns-answered-after-retry", 2)]
        assert coupe["code"] == code
        assert [(r[1], r[2]) for r in coupe["resolutions"]] == lecture
        assert coupe["types"] == ["?", "?"]

    FRONTIERE = [("a_0_49_s", 0.49, 0, [("dns-clean", 1), ("dns-clean", 1)]),
                 ("a_0_50_s", 0.50, 1, [("dns-answered-after-retry", 2)])]

    @pytest.mark.parametrize("variante,ecart,code,lecture", FRONTIERE,
                             ids=[f[0] for f in FRONTIERE])
    def test_la_frontiere_du_prix_est_a_0_5_s(self, tmp_path, capsys,
                                              variante, ecart, code, lecture):
        # La frontiere que publie le README : reposee avec un nouvel
        # identifiant 0,49 s apres, la question se lit comme une seconde
        # resolution ; 0,50 s apres, comme la reemission que voit la capture
        # entiere. Les deux reponses arrivent.
        nom = _nom(40)
        trames = [_udp(0.000, C4, R4, 40710, 53, _dns(0x7b01, nom, A)),
                  _udp(ecart, C4, R4, 40710, 53, _dns(0x7b03, nom, A)),
                  _udp(ecart + 0.004, R4, C4, 53, 40710, _dns(0x7b03, nom, A, True)),
                  _udp(ecart + 0.030, R4, C4, 53, 40710, _dns(0x7b01, nom, A, True)),
                  _udp(9.0, C4, AUTRE4, 47000, 47001, b"bruit")]
        entier, coupe = _les_deux(capsys, tmp_path, variante, trames, ETHERNET)
        assert entier["code"] == 1
        assert [(r[1], r[2]) for r in entier["resolutions"]] == [("dns-answered-after-retry", 2)]
        assert coupe["code"] == code
        assert [(r[1], r[2]) for r in coupe["resolutions"]] == lecture

    def test_la_meme_question_reposee_vite_avec_le_meme_identifiant(self, tmp_path, capsys):
        # Meme socket, meme identifiant, 0,3 s plus tard : la meme question
        # rejouee, une resolution a deux tentatives, comme en capture
        # entiere. L'identifiant lie seul, sans attendre l'ecart d'un
        # timeout ; c'est aussi ce qui laisse A et AAAA posees avec le meme
        # identifiant se lire comme une reemission (limite dite au README).
        nom = _nom(40)
        trames = [_udp(0.000, C4, R4, 40720, 53, _dns(0x7c01, nom, A)),
                  _udp(0.300, C4, R4, 40720, 53, _dns(0x7c01, nom, A)),
                  _udp(0.304, R4, C4, 53, 40720, _dns(0x7c01, nom, A, True)),
                  _udp(9.0, C4, AUTRE4, 47000, 47001, b"bruit")]
        entier, coupe = _les_deux(capsys, tmp_path, "meme_id_vite", trames, ETHERNET)
        assert _meme_lecture(entier, coupe)
        assert [r[2] for r in coupe["resolutions"]] == [2]

    TROIS = [("meme_identifiant_que_la_deuxieme", 0x7d03, [3]),
             ("identifiant_neuf", 0x7d05, [2, 1])]

    @pytest.mark.parametrize("variante,txid3,tentatives", TROIS, ids=[t[0] for t in TROIS])
    def test_trois_questions_l_ecart_se_mesure_depuis_la_precedente(
            self, tmp_path, capsys, variante, txid3, tentatives):
        # A part a 0 s, repart a 0,6 s avec un nouvel identifiant (l'ecart
        # d'un timeout la lie a la premiere), puis a 0,8 s. Avec
        # l'identifiant de la deuxieme, elle la rejoint : une resolution a
        # trois tentatives, comme en capture entiere. Avec un identifiant
        # neuf, 0,2 s apres la precedente, c'est le prix dit au README : une
        # seconde resolution. Le code retour reste celui de l'entiere.
        nom = _nom(40)
        trames = [_udp(0.000, C4, R4, 40730, 53, _dns(0x7d01, nom, A)),
                  _udp(0.600, C4, R4, 40730, 53, _dns(0x7d03, nom, A)),
                  _udp(0.800, C4, R4, 40730, 53, _dns(txid3, nom, A)),
                  _udp(0.804, R4, C4, 53, 40730, _dns(txid3, nom, A, True)),
                  _udp(9.0, C4, AUTRE4, 47000, 47001, b"bruit")]
        entier, coupe = _les_deux(capsys, tmp_path, variante, trames, ETHERNET)
        assert [r[2] for r in entier["resolutions"]] == [3]
        assert [r[2] for r in coupe["resolutions"]] == tentatives
        assert coupe["code"] == entier["code"] == 1


# ------------------------------------------------------------------ meme txid, reponse en double
def _servfail(txid, nom, qtype):
    question = b"".join(bytes([len(x)]) + x.encode() for x in nom.split("."))
    question += b"\x00" + struct.pack(">HH", qtype, 1)
    return struct.pack(">HHHHHH", txid, 0x8182, 1, 0, 0, 0) + question


MEME_TXID = [("a_et_aaaa_ensemble", 0.000020,
              [("dns-no-answer", 1), ("dns-no-answer", 1)]),
             ("aaaa_deux_secondes_apres", 2.0,
              [("dns-clean", 1), ("dns-no-answer", 1)])]


@pytest.mark.parametrize("variante,t_aaaa,lecture", MEME_TXID, ids=[v[0] for v in MEME_TXID])
def test_une_reponse_recue_deux_fois_ne_ferme_pas_l_autre_question(tmp_path, capsys,
                                                                   variante, t_aaaa, lecture):
    # A et AAAA posees du meme socket avec le MEME identifiant (ensemble, ou
    # AAAA deux secondes apres, comme un client a identifiant fixe). Les
    # reponses portent un tag VLAN : la coupe prend leur type et laisse celui
    # des questions. La reponse A arrive deux fois (port-miroir), AAAA recoit
    # SERVFAIL. Rien ne dit quelle question une reponse sans type ferme quand
    # deux resolutions ont ce socket et cet identifiant : elle reste
    # orpheline, et la panne reste une alerte. Sans cette garde, le double de
    # la reponse A fermait la question AAAA et le SERVFAIL restait
    # orphelin : « 2 resolutions saines », code retour 0, la ou la capture
    # entiere rend le SERVFAIL, code 1 (relecture du 04/12/2026).
    nom = _nom(36)
    trames = [_udp(0.000, C4, R4, 40800, 53, _dns(0x8a01, nom, A)),
              _udp(0.004, R4, C4, 53, 40800, _dns(0x8a01, nom, A, True), vlan=100),
              _udp(t_aaaa, C4, R4, 40800, 53, _dns(0x8a01, nom, AAAA)),
              _udp(t_aaaa + 0.006, R4, C4, 53, 40800, _dns(0x8a01, nom, A, True), vlan=100),
              _udp(t_aaaa + 0.008, R4, C4, 53, 40800, _servfail(0x8a01, nom, AAAA), vlan=100),
              _udp(9.0, C4, AUTRE4, 47000, 47001, b"bruit")]
    entier, coupe = _les_deux(capsys, tmp_path, variante, trames, ETHERNET)
    assert entier["code"] == 1
    assert [r[1] for r in entier["resolutions"]] == ["dns-clean", "dns-servfail"]
    assert coupe["code"] == 1
    assert [(r[1], r[2]) for r in coupe["resolutions"]] == lecture


MEME_TXID_QUESTIONS = [("a_et_aaaa_ensemble", 0.000020,
                        [("dns-answered-after-retry", 2)]),
                       ("aaaa_deux_secondes_apres", 2.0,
                        [("dns-clean", 1), ("dns-servfail", 1)])]


@pytest.mark.parametrize("variante,t_aaaa,lecture", MEME_TXID_QUESTIONS,
                         ids=[v[0] for v in MEME_TXID_QUESTIONS])
def test_le_double_de_la_reponse_a_ne_ferme_pas_la_question_aaaa_au_type_coupe(
        tmp_path, capsys, variante, t_aaaa, lecture):
    # Le meme cas, l'etiquette VLAN cette fois sur les QUESTIONS : la coupe
    # prend leur type et laisse celui des reponses. La resolution A apprend
    # son type de sa reponse ; quand le double de cette reponse arrive, elle
    # compte parmi les resolutions qu'il peut viser, et il reste orphelin.
    # Sans cela, la question AAAA posee deux secondes apres, seule sans type
    # sur ce socket, recevait le double : « 2 resolutions saines », code
    # retour 0, le SERVFAIL orphelin (balayage du 04/12/2026). Posees
    # ensemble avec le meme identifiant, A et AAAA se lisent comme une seule
    # question reemise, limite dite au README : l'alerte reste.
    nom = _nom(36)
    trames = [_udp(0.000, C4, R4, 40820, 53, _dns(0x8c01, nom, A), vlan=100),
              _udp(0.004, R4, C4, 53, 40820, _dns(0x8c01, nom, A, True)),
              _udp(t_aaaa, C4, R4, 40820, 53, _dns(0x8c01, nom, AAAA), vlan=100),
              _udp(t_aaaa + 0.006, R4, C4, 53, 40820, _dns(0x8c01, nom, A, True)),
              _udp(t_aaaa + 0.008, R4, C4, 53, 40820, _servfail(0x8c01, nom, AAAA)),
              _udp(9.0, C4, AUTRE4, 47000, 47001, b"bruit")]
    entier, coupe = _les_deux(capsys, tmp_path, variante, trames, ETHERNET)
    assert entier["code"] == 1
    assert [r[1] for r in entier["resolutions"]] == ["dns-clean", "dns-servfail"]
    assert coupe["code"] == 1
    assert [(r[1], r[2]) for r in coupe["resolutions"]] == lecture


REPOSEE = [("etiquette_sur_les_questions", 100, None),
           ("etiquette_sur_les_reponses", None, 100)]


@pytest.mark.parametrize("variante,vlan_q,vlan_r", REPOSEE, ids=[v[0] for v in REPOSEE])
def test_prix_connu_une_question_reposee_telle_quelle_apres_sa_reponse(
        tmp_path, capsys, variante, vlan_q, vlan_r):
    # UNE LIMITE, dite au README, pas un comportement voulu. Le client
    # repose la meme question A, du meme port avec le meme identifiant, deux
    # secondes apres sa reponse, et la recoit. La question et sa reponse ne
    # sont pas coupees au meme endroit : leurs cles different, la reponse
    # passe par le repli par socket, ou la premiere resolution, deja
    # repondue, compte aussi. Rien ne dit laquelle la reponse vise : elle
    # reste orpheline, et la seconde question sort « pas de reponse »,
    # RESEAU, code retour 1, sur du trafic sain. C'est le prix de la garde
    # des deux tests ci-dessus. Ce test tient le README a jour : s'il
    # casse, la limite a bouge.
    nom = _nom(36)
    trames = [_udp(0.000, C4, R4, 40830, 53, _dns(0x8d01, nom, A), vlan=vlan_q),
              _udp(0.004, R4, C4, 53, 40830, _dns(0x8d01, nom, A, True), vlan=vlan_r),
              _udp(2.000, C4, R4, 40830, 53, _dns(0x8d01, nom, A), vlan=vlan_q),
              _udp(2.004, R4, C4, 53, 40830, _dns(0x8d01, nom, A, True), vlan=vlan_r),
              _udp(9.0, C4, AUTRE4, 47000, 47001, b"bruit")]
    entier, coupe = _les_deux(capsys, tmp_path, variante, trames, ETHERNET)
    assert entier["code"] == 0
    assert [(r[1], r[2]) for r in entier["resolutions"]] == [("dns-clean", 1), ("dns-clean", 1)]
    assert coupe["code"] == 1
    assert [(r[1], r[2]) for r in coupe["resolutions"]] == [("dns-clean", 1), ("dns-no-answer", 1)]
    assert coupe["orphelines"] == 1


DOUBLE_TARDIF = [("aaaa_en_servfail", True, ["dns-clean", "dns-servfail"]),
                 ("aaaa_sans_reponse", False, ["dns-clean", "dns-no-answer"])]


@pytest.mark.parametrize("variante,servfail,entiere", DOUBLE_TARDIF,
                         ids=[d[0] for d in DOUBLE_TARDIF])
def test_limite_un_double_tardif_ferme_la_question_suivante_du_meme_identifiant(
        tmp_path, capsys, variante, servfail, entiere):
    # UNE LIMITE, dite au README, deja dans main, pas un comportement voulu.
    # Client a port et identifiant fixes : A, sa reponse, puis AAAA deux
    # secondes apres ; un double de la reponse A arrive juste apres la
    # question AAAA (port-miroir). Coupes au meme endroit (type coupe des
    # deux cotes), la question AAAA et le double ont la meme cle, le meme
    # port et le meme identifiant : l'appariement exact les marie. La panne
    # de AAAA (SERVFAIL, ou pas de reponse) est perdue, code retour 0, la ou
    # la capture entiere rend 1. Ce test tient le README a jour : s'il
    # casse, la limite a bouge.
    nom = _nom(40)
    trames = [_udp(0.000, C4, R4, 40840, 53, _dns(0x0000, nom, A)),
              _udp(0.004, R4, C4, 53, 40840, _dns(0x0000, nom, A, True)),
              _udp(2.000, C4, R4, 40840, 53, _dns(0x0000, nom, AAAA)),
              _udp(2.002, R4, C4, 53, 40840, _dns(0x0000, nom, A, True))]
    if servfail:
        trames.append(_udp(2.005, R4, C4, 53, 40840, _servfail(0x0000, nom, AAAA)))
    trames.append(_udp(9.0, C4, AUTRE4, 47000, 47001, b"bruit"))
    entier, coupe = _les_deux(capsys, tmp_path, variante, trames, ETHERNET)
    assert entier["code"] == 1
    assert [r[1] for r in entier["resolutions"]] == entiere
    assert coupe["code"] == 0
    assert [(r[1], r[2]) for r in coupe["resolutions"]] == [("dns-clean", 1), ("dns-clean", 1)]


def test_capture_entiere_une_reponse_sans_question_ne_ferme_pas_l_autre_type(tmp_path, capsys):
    # Capture entiere, client a identifiant fixe : la question A est partie
    # juste avant le debut de la capture, AAAA juste apres, avec le meme
    # identifiant. La reponse A n'a pas de question dans la capture : elle
    # reste orpheline. Le repli par socket ne s'ouvre qu'a une lecture sans
    # type ; deux types lus ne s'apparient jamais par ce chemin, sinon la
    # reponse A fermerait la question AAAA et son SERVFAIL serait perdu.
    nom = _nom(36)
    trames = [_udp(0.000, C4, R4, 40810, 53, _dns(0x8b01, nom, AAAA)),
              _udp(0.004, R4, C4, 53, 40810, _dns(0x8b01, nom, A, True)),
              _udp(0.006, R4, C4, 53, 40810, _servfail(0x8b01, nom, AAAA)),
              _udp(9.0, C4, AUTRE4, 47000, 47001, b"bruit")]
    entier = _lecture(capsys, _ecrit(tmp_path, "question_avant_la_capture", trames, ETHERNET))
    assert entier["code"] == 1
    assert [r[1] for r in entier["resolutions"]] == ["dns-servfail"]
    assert entier["orphelines"] == 1


# (variante, etiquette VLAN des questions, des reponses, longueur du nom,
# SERVFAIL ou rien pour AAAA, reponses orphelines de la lecture coupee)
QUESTION_ABSENTE = [("type_coupe_cote_reponses_servfail", None, 100, 36, True, 1),
                    ("type_coupe_cote_questions_servfail", 100, None, 36, True, 1),
                    ("type_coupe_cote_reponses_sans_reponse", None, 100, 36, False, 0),
                    ("type_coupe_des_deux_cotes_servfail", None, None, 40, True, 1)]


@pytest.mark.parametrize("variante,vlan_q,vlan_r,n,servfail,orphelines", QUESTION_ABSENTE,
                         ids=[q[0] for q in QUESTION_ABSENTE])
def test_limite_une_reponse_sans_sa_question_ferme_la_question_de_l_autre_type(
        tmp_path, capsys, variante, vlan_q, vlan_r, n, servfail, orphelines):
    # UNE LIMITE, dite au README, pas un comportement voulu (relecture du
    # 04/12/2026). A et AAAA posees du meme port avec le meme identifiant ;
    # la question A n'est pas dans la capture (paquet perdu par le noyau).
    # La reponse A arrive, puis AAAA recoit SERVFAIL, ou rien. Le type est
    # coupe d'un cote au moins : rien ne distingue la reponse A d'une
    # reponse a AAAA, elle ferme la question AAAA, et la panne de celle-ci
    # est perdue, code retour 0 la ou la capture entiere rend 1. Coupe des
    # deux cotes, c'est deja la lecture de main (l'appariement exact les
    # marie) ; d'un seul cote, main ne rattachait pas la reponse et gardait
    # l'alerte. Ce test tient le README a jour : s'il casse, la limite a
    # bouge.
    nom = _nom(n)
    trames = [_udp(0.000020, C4, R4, 40860, 53, _dns(0x8e01, nom, AAAA), vlan=vlan_q),
              _udp(0.004, R4, C4, 53, 40860, _dns(0x8e01, nom, A, True), vlan=vlan_r)]
    if servfail:
        trames.append(_udp(0.008, R4, C4, 53, 40860, _servfail(0x8e01, nom, AAAA), vlan=vlan_r))
    trames.append(_udp(9.0, C4, AUTRE4, 47000, 47001, b"bruit"))
    entier, coupe = _les_deux(capsys, tmp_path, variante, trames, ETHERNET)
    assert entier["code"] == 1
    assert [r[1] for r in entier["resolutions"]] == (
        ["dns-servfail"] if servfail else ["dns-no-answer"])
    assert coupe["code"] == 0
    assert [(r[1], r[2]) for r in coupe["resolutions"]] == [("dns-clean", 1)]
    assert coupe["orphelines"] == orphelines


AUTRE_NOM = [("question_absente", False), ("double_tardif", True)]


@pytest.mark.parametrize("variante,double", AUTRE_NOM, ids=[a[0] for a in AUTRE_NOM])
def test_limite_la_reponse_a_un_autre_nom_de_meme_debut_ferme_la_question(
        tmp_path, capsys, variante, double):
    # UNE LIMITE, dite au README, deja dans main, pas un comportement voulu.
    # Port et identifiant fixes, deux noms de 43 caracteres que la coupe
    # (-s 80, des deux cotes) ne distingue pas. La reponse au premier nom
    # arrive sans sa question (perdue par le noyau), ou en double apres la
    # question du second (port-miroir, le premier deja repondu) ; le second
    # recoit SERVFAIL. Meme cle, meme port, meme identifiant : l'appariement
    # exact donne la reponse au premier nom a la question du second, et son
    # SERVFAIL est perdu, code retour 0 la ou la capture entiere rend 1.
    n1 = _nom(43)
    n2 = n1[:-13] + "y" + n1[-12:]
    trames = []
    if double:
        trames += [_udp(0.000, C4, R4, 40880, 53, _dns(0x9001, n1, A)),
                   _udp(0.004, R4, C4, 53, 40880, _dns(0x9001, n1, A, True))]
    trames += [_udp(2.000, C4, R4, 40880, 53, _dns(0x9001, n2, A)),
               _udp(2.002, R4, C4, 53, 40880, _dns(0x9001, n1, A, True)),
               _udp(2.005, R4, C4, 53, 40880, _servfail(0x9001, n2, A)),
               _udp(12.0, C4, AUTRE4, 47000, 47001, b"bruit")]
    entier, coupe = _les_deux(capsys, tmp_path, variante, trames, ETHERNET, snaplen=80)
    avant = ["dns-clean"] if double else []
    assert entier["code"] == 1
    assert [r[1] for r in entier["resolutions"]] == avant + ["dns-servfail"]
    assert coupe["code"] == 0
    assert [(r[1], r[2]) for r in coupe["resolutions"]] == [("dns-clean", 1)] * (2 if double else 1)


@pytest.mark.parametrize("variante,vlan_q,vlan_r", REPOSEE, ids=[v[0] for v in REPOSEE])
def test_prix_connu_un_autre_nom_de_meme_debut_apres_la_reponse_du_premier(
        tmp_path, capsys, variante, vlan_q, vlan_r):
    # UNE LIMITE, dite au README, pas un comportement voulu (relecture du
    # 04/12/2026). Port et identifiant fixes : deux noms de 43 caracteres
    # qui ne different que par leur suffixe (example.net, example.org),
    # chacun repondu, deux secondes d'ecart. D'un cote la coupe tombe avant
    # la difference, de l'autre apres : la reponse au second nom est
    # compatible avec les deux resolutions de ce socket et de cet
    # identifiant, elle reste orpheline, et le second nom sort « pas de
    # reponse », RESEAU, code retour 1, sur du trafic sain. main la donnait
    # a la plus recente resolution ouverte. C'est le prix de la garde qui
    # retient une reponse ambigue (tests du double ci-dessus).
    n1 = _nom(43)
    n2 = n1[:-3] + "org"
    trames = [_udp(0.000, C4, R4, 40870, 53, _dns(0x8f01, n1, A), vlan=vlan_q),
              _udp(0.004, R4, C4, 53, 40870, _dns(0x8f01, n1, A, True), vlan=vlan_r),
              _udp(2.000, C4, R4, 40870, 53, _dns(0x8f01, n2, A), vlan=vlan_q),
              _udp(2.004, R4, C4, 53, 40870, _dns(0x8f01, n2, A, True), vlan=vlan_r),
              _udp(9.0, C4, AUTRE4, 47000, 47001, b"bruit")]
    entier, coupe = _les_deux(capsys, tmp_path, variante, trames, ETHERNET)
    assert entier["code"] == 0
    assert [(r[1], r[2]) for r in entier["resolutions"]] == [("dns-clean", 1), ("dns-clean", 1)]
    assert coupe["code"] == 1
    assert [(r[1], r[2]) for r in coupe["resolutions"]] == [("dns-clean", 1), ("dns-no-answer", 1)]
    assert coupe["orphelines"] == 1


# ------------------------------------------------------------------ chemin entier
class TestNomEtTypeLus:
    """Le chemin du nom et du type lus ne change pas : le socket OU
    l'identifiant suffit a lier deux questions, meme a moins de 0,5 s. C'est ce
    lien par socket que le type coupe n'utilise plus."""

    RAPIDES = [("meme_socket_nouvel_identifiant", 40000, 0x7102),
               ("autre_socket_meme_identifiant", 40001, 0x7101)]

    @pytest.mark.parametrize("variante,sport,txid", RAPIDES, ids=[r[0] for r in RAPIDES])
    def test_reemission_rapide_liee_par_un_seul_lien(self, tmp_path, capsys,
                                                     variante, sport, txid):
        nom = _nom(12)
        trames = [_udp(0.000, C4, R4, 40000, 53, _dns(0x7101, nom, A)),
                  _udp(0.200, C4, R4, sport, 53, _dns(txid, nom, A)),
                  _udp(0.250, R4, C4, 53, sport, _dns(txid, nom, A, True)),
                  _udp(9.0, C4, AUTRE4, 47000, 47001, b"bruit")]
        entier = _lecture(capsys, _ecrit(tmp_path, variante, trames, ETHERNET))
        assert entier["code"] == 1 and entier["orphelines"] == 0
        assert [(r[1], r[2], r[3]) for r in entier["resolutions"]] == [
            ("dns-answered-after-retry", 2, 250.0)]
