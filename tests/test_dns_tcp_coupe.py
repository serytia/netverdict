"""DNS porte par TCP coupe par la capture : le dire (revue du 04/12/2026).

Au snaplen par defaut de capture.sh (`-s 96`), la lecture d'un sens d'un flux
TCP/53 s'arrete au premier segment coupe : les echanges suivants d'une
connexion ne sont pas lus, leurs pannes non plus, et en IPv6 avec horodatages
TCP rien n'est lu du tout. C'est la forme 8 des limites du README ; la forme
7 (repli TCP dont le message garde moins de 12 octets) en est un cas. Rien ne
le disait : le rapport compte maintenant les connexions TCP/53 dont la coupe
cache au moins un message DNS entier, sans compter celles ou la coupe ne
tombe que dans le dernier message, son en-tete lu (le repli TCP ordinaire).
La reference est ce que lirait la capture entiere (relecture 8) : ce qu'elle
ne lit pas non plus (au-dela de la garde du lecteur, apres un retour a zero
des numeros) n'est pas compte. Les autres trous de la coupee sont franchis
(relecture 9) : elle ne distingue pas une perte de la capture d'un trou que
la coupe elle-meme a creuse.

Chaque capture est lue en entier puis coupee, comme tcpdump -s.
"""
import json
import socket
import struct

import dpkt
import pytest
from dpkt.tcp import TH_ACK, TH_FIN, TH_PUSH, TH_SYN

from make_fixtures import CLIENT, _tcp
from netverdict.cli import main
from netverdict.dns import messages_tcp_non_lus

PA = TH_PUSH | TH_ACK
RESOLVEUR = "10.0.0.53"
C6, S6 = "2001:db8::42", "2001:db8::53"
GARDE = 8192
LINKTYPE_ETHERNET, LINKTYPE_SLL2 = 1, 276


# ------------------------------------------------------------------ fabriques
def _nom(n):
    """Un nom DNS valide de n caracteres exactement (n >= 6)."""
    return "x" * (n - 5) + ".test"


def _dns(txid, nom, reponse=False, rcode=0, adresse=None, qtype=1):
    q = b"".join(bytes([len(x)]) + x.encode() for x in nom.split("."))
    q += b"\x00" + struct.pack(">HH", qtype, 1)
    drapeaux = (0x8180 | rcode) if reponse else 0x0100
    an = 1 if (reponse and adresse) else 0
    corps = struct.pack(">HHHHHH", txid, drapeaux, 1, an, 0, 0) + q
    if an:
        corps += (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4)
                  + socket.inet_aton(adresse))
    return corps


def _tcp_dns(*messages):
    """Charge TCP/53 : chaque message precede de sa longueur (RFC 1035 4.2.2)."""
    return b"".join(struct.pack(">H", len(m)) + m for m in messages)


def _connexion4(echanges, cport=55000, fin_a=None):
    """Une connexion TCP/53 IPv4 (Ethernet, sans option TCP) qui porte les
    `echanges` a la suite : (charge du client en un seul segment, [reponses]),
    en octets TCP deja prefixes. `fin_a` : fermeture a cet instant (s)."""
    c, s = 1000, 5000
    trames = [_tcp(0.000, CLIENT, RESOLVEUR, cport, 53, TH_SYN, seq=c),
              _tcp(0.001, RESOLVEUR, CLIENT, 53, cport, TH_SYN | TH_ACK, seq=s, ack=c + 1),
              _tcp(0.002, CLIENT, RESOLVEUR, cport, 53, TH_ACK, seq=c + 1, ack=s + 1)]
    c, s, t = c + 1, s + 1, 0.010
    for question, reponses in echanges:
        trames.append(_tcp(t, CLIENT, RESOLVEUR, cport, 53, PA, seq=c, ack=s,
                           payload=question))
        c += len(question)
        for i, reponse in enumerate(reponses):
            trames.append(_tcp(t + 0.004 + i * 0.0001, RESOLVEUR, CLIENT, 53, cport,
                               PA, seq=s, ack=c, payload=reponse))
            s += len(reponse)
        trames.append(_tcp(t + 0.005, CLIENT, RESOLVEUR, cport, 53, TH_ACK, seq=c, ack=s))
        t += 0.100
    if fin_a is not None:
        trames += [_tcp(fin_a, CLIENT, RESOLVEUR, cport, 53, TH_FIN | TH_ACK, seq=c, ack=s),
                   _tcp(fin_a + 0.001, RESOLVEUR, CLIENT, 53, cport, TH_FIN | TH_ACK,
                        seq=s, ack=c + 1),
                   _tcp(fin_a + 0.002, CLIENT, RESOLVEUR, cport, 53, TH_ACK,
                        seq=c + 1, ack=s + 1)]
    return trames


def _horodatages(val):
    return b"\x01\x01\x08\x0a" + struct.pack(">II", val, 1)


def _tcp6_sll2(ts, du_client, flags, seq, ack, charge=b"", cport=55600):
    """Segment IPv6 avec horodatages TCP, sous l'en-tete de `tcpdump -i any`
    (LINUX_SLL2) : 20 + 40 + 32 = 92 octets d'en-tetes, il reste 4 octets de
    charge a `-s 96`."""
    opts = _horodatages(int(ts * 1000) + 1)
    seg = dpkt.tcp.TCP(sport=cport if du_client else 53, dport=53 if du_client else cport,
                       flags=flags, seq=seq, ack=ack, win=65535)
    seg.opts = opts
    seg.off = (20 + len(opts)) // 4
    seg.data = charge
    src, dst = (C6, S6) if du_client else (S6, C6)
    ip = dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, src),
                      dst=socket.inet_pton(socket.AF_INET6, dst),
                      nxt=dpkt.ip.IP_PROTO_TCP, hlim=64,
                      plen=20 + len(opts) + len(charge))
    ip.data = seg
    sll2 = struct.pack(">HHIHBB8s", dpkt.ethernet.ETH_TYPE_IP6, 0, 2, 1, 0, 6,
                       b"\x02" * 6 + b"\x00\x00")
    return (ts, sll2 + bytes(ip))


def _ecrit(tmp_path, nom, trames, snaplen=None, linktype=LINKTYPE_ETHERNET):
    """pcap ecrit a la main : chaque trame coupee a `snaplen`, comme tcpdump -s."""
    chemin = tmp_path / f"{nom}.pcap"
    snaplen = snaplen or 262144
    with open(chemin, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype))
        for ts, buf in sorted(trames, key=lambda p: p[0]):
            sec = int(ts)
            pris = buf[:snaplen]
            f.write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)),
                                len(pris), len(buf)) + pris)
    return chemin


def _json(capsys, chemin):
    capsys.readouterr()
    code = main(["analyze", str(chemin), "--json"])
    return code, json.loads(capsys.readouterr().out)


def _regles(d):
    return sorted(m["rule"] for e in d["dns"] for m in e["matches"])


def _lue(capsys, tmp_path, nom, trames, linktype=LINKTYPE_ETHERNET):
    """(code, regles DNS, connexions TCP/53 dites coupees), en entier puis a 96."""
    vus = []
    for suffixe, snaplen in (("", None), ("96", 96)):
        code, d = _json(capsys, _ecrit(tmp_path, nom + suffixe, trames, snaplen, linktype))
        vus.append((code, _regles(d), d["stats"]["dns_tcp_cut"]))
    return vus


# ------------------------------------------------------------- la fonction
M1 = _tcp_dns(_dns(0x1001, _nom(30)))          # 50 octets : coupe a 42
M2 = _tcp_dns(_dns(0x1002, _nom(30)))
M3 = _tcp_dns(_dns(0x1003, _nom(30)))
GROS = _tcp_dns(_dns(0x1004, _nom(30)) + b"\x00" * 9950)   # 10 000 octets
MOYEN = _tcp_dns(_dns(0x1005, _nom(30)) + b"\x00" * 2858)   # 2 908 octets
PETITS = b"".join(_tcp_dns(_dns(0x1100 + i, _nom(30))) for i in range(300))   # 15 000 octets
BLOC = M1 * 29                                                 # 1 450 octets, 29 messages
GRAND = _tcp_dns(_dns(0x1006, _nom(30)) + b"\x00" * 8950)   # 9 000 octets
# Messages de longueur 11 (invalide) ou 12, puis 20, 30 et 31 ou 30 : 100 octets.
INVALIDE_11 = b"".join(struct.pack("!H", n) + b"\x01" * n for n in (11, 20, 30, 31))
VALIDE_12 = b"".join(struct.pack("!H", n) + b"\x01" * n for n in (12, 20, 30, 30))
# Debut d'un message de 8 300 octets, dans un segment de 100.
LONG_DEBUT = struct.pack("!H", 8298) + b"\x00" * 98


@pytest.mark.parametrize("nom, segments, attendu", [
    # Rien de coupe : la lecture est entiere.
    ("entier", [(1000, 50, M1), (1050, 50, M2)], False),
    # Coupe dans le seul message, en-tete lu : il est deja marque coupe, et
    # rien ne vient apres. C'est le repli TCP ordinaire : pas d'alerte de plus.
    ("dernier_message_en_tete_lu", [(1000, 50, M1[:42])], False),
    # Moins que la longueur et l'en-tete : le message n'est pas lu du tout.
    ("en_tete_coupe", [(1000, 50, M1[:4])], True),
    # Le premier segment coupe arrete la lecture : le second n'est pas lu.
    ("echange_suivant", [(1000, 50, M1[:42]), (1050, 50, M2[:42])], True),
    # Deux messages dans le meme segment, coupe apres le premier en-tete.
    ("deux_messages_un_segment", [(1000, 100, (M1 + M2)[:42])], True),
    # Le premier segment n'a laisse aucun octet : le debut du flux manque.
    ("debut_sans_octet", [(1000, 50, b""), (1050, 50, M2[:42])], True),
    # Un trou sans segment coupe : paquet perdu par la capture, pas le snaplen.
    ("trou_sans_coupe", [(1000, 50, M1), (1100, 50, M3)], False),
    # Copie entiere d'abord, copie coupee ensuite au meme numero : la lecture
    # garde la premiere, rien n'est cache.
    ("doublon_coupe_apres_l_entier", [(1000, 50, M1), (1000, 50, M1[:42])], False),
    # Segments sans charge (ACK seuls) : rien a lire.
    ("sans_charge", [(1000, 0, b""), (1000, 0, b"")], False),
    # Charge raccourcie par le lecteur lui-meme (GARDE), pas par la capture :
    # le second message du segment n'est pas lu, mais un snaplen plus grand
    # n'y changerait rien. Pas d'avertissement.
    ("garde_du_lecteur", [(1000, 9000, (struct.pack(">H", 8188) + b"\x00" * 8188
                                        + struct.pack(">H", 808) + b"\x00" * 808)[:GARDE])],
     False),
    # Un message qui annonce moins de 12 octets arrete la lecture meme sur la
    # capture entiere : les deux messages qui le suivent (le second coupe) ne
    # sont pas perdus par la coupe.
    ("message_invalide_avant_la_coupe", [(1000, 107, (struct.pack(">H", 5) + b"\x00" * 5
                                                      + M2 + M3)[:42])],
     False),
    # Debut du flux sans octet, et ce qui suit commence au milieu d'un
    # message : sa « longueur » ne veut rien dire, le debut manque quand meme.
    ("debut_sans_octet_longueur_absurde", [(1000, 50, b""),
                                           (1050, 50, b"\x7f\xff" + b"\x00" * 40)],
     True),
    # Retransmission listee en dernier : la fin du flux est le plus loin
    # annonce, pas le dernier segment de la liste.
    ("retransmission_en_fin", [(1000, 50, M1[:42]), (1050, 50, M2[:42]), (1000, 50, M1[:42])],
     True),
    # Segments dans le desordre, coupe dans le dernier message seulement : le
    # debut du flux est le plus petit numero, pas le premier segment liste.
    ("desordre_coupe_dans_le_dernier", [(1050, 50, M2), (1000, 50, M1), (1100, 50, M3[:42])],
     False),
    # Relecture 8 : la reference est ce que lirait la capture ENTIERE.
    # Un segment de plus de GARDE octets (transfert de zone, segments
    # regroupes par GRO), coupe par la capture, puis la suite : la capture
    # entiere ne lit pas non plus ce qui suit la garde. Pas d'avertissement.
    ("garde_puis_suite", [(1000, len(GROS), GROS[:42]), (1000 + len(GROS), 50, M2[:42])],
     False),
    # Le message suivant commence avant la garde : la capture entiere en
    # lirait l'en-tete, la coupee non.
    ("garde_message_suivant_dans_la_garde", [(1000, 9000, (M1 + GROS)[:42])], True),
    # Un trou dans la coupee, avant un segment coupe. Paquet que la coupe a
    # prive de son en-tete TCP (lui seul portait des en-tetes d'extension) :
    # la capture entiere lit la suite. Paquet perdu par la capture : elle ne
    # la lit pas. La coupee ne les distingue pas ; la connexion est comptee
    # (relecture 9 : se taire perdait les vrais, compter coute les faux).
    ("trou_avant_le_segment_coupe", [(1000, 50, M1), (1100, 50, M3[:42])], True),
    # Segment dont l'en-tete IP annonce une longueur nulle (capture prise
    # avant la segmentation TSO ou LSO) : sa charge annoncee devient les
    # octets gardes, et la coupee y voit un trou que l'entiere n'a pas. La
    # capture entiere lit la suite : comptee.
    ("longueur_ip_nulle_puis_suite", [(1000, 42, MOYEN[:42]), (1000 + len(MOYEN), 50, M2[:42])],
     True),
    # La garde atteinte par un segment qui n'est pas le premier : l'etendue
    # s'arrete au trou qui le suit, comme la capture entiere.
    ("garde_apres_un_premier_segment", [(1000, 50, M1), (1050, len(GROS), GROS[:42]),
                                        (1050 + len(GROS), 50, M2[:42])], False),
    # Longueur IP nulle sur un segment de plus de GARDE octets : la capture
    # entiere n'en lit que GARDE, ici le seul en-tete du premier message, que
    # la coupee lit aussi. Le trou qui suit est un trou de garde.
    ("longueur_ip_nulle_au_dela_de_la_garde", [(1000, 42, GROS[:42]),
                                               (1000 + len(GROS), 50, M2[:42])], False),
    # La meme, faite de petits messages : la capture entiere en lit jusqu'a
    # la garde, la coupee un seul.
    ("longueur_ip_nulle_petits_messages", [(1000, 42, PETITS[:42]),
                                           (1000 + len(PETITS), 50, M2[:42])], True),
    # Un long flux sans coupe (plus de GARDE octets en tout), puis un trou
    # etroit : la garde se mesure au dernier segment, pas au debut du flux.
    ("long_flux_puis_trou_etroit", [(1000 + 1450 * i, 1450, BLOC) for i in range(7)]
     + [(1000 + 1450 * 7 + 100, 50, M2[:42])], True),
    # Un segment que la coupe montre coupe annonce sa vraie longueur (7 000
    # octets, sous la garde) : la capture entiere le lit en entier. Le trou
    # qui le suit (2 000 octets d'un paquet prive de son en-tete TCP) n'est
    # pas un trou de garde, meme si les deux ensemble la depassent : franchi.
    ("segment_coupe_puis_paquet_sans_en_tete", [(1000, 50, M1), (1050, 7000, GRAND[:42]),
                                                (1050 + len(GRAND), 50, M2[:42])], True),
    # Le meme segment vu deux fois au meme numero, coupe puis entier (deux
    # interfaces) : la copie coupee dit la longueur de l'autre.
    ("copie_coupee_puis_copie_entiere", [(1000, 50, M1), (1050, 7000, GRAND[:42]),
                                         (1050, 7000, GRAND[:7000]),
                                         (1050 + len(GRAND), 50, M2[:42])], True),
    # TCP Fast Open refuse : les donnees du SYN sont placees au numero
    # initial, la question renvoyee un octet plus loin. Rien d'autre a lire.
    ("fast_open_refuse", [(999, 50, M1[:42]), (1000, 50, M1[:42])], False),
    # Retour a zero des numeros de sequence : la lecture part des plus petits
    # numeros, sur la capture entiere aussi, et ne franchit pas le saut.
    ("bouclage_des_numeros", [(2**32 - 20, 50, M1[:42]), (30, 50, M2[:42])], False),
    # L'en-tete du message suivant tient tout juste (longueur et 12 octets)
    # dans ce que lirait la capture entiere : perdu par la coupe.
    ("en_tete_suivant_tout_juste", [(1000, 64, (M1 + M2)[:42])], True),
    # Un octet de moins : la capture entiere ne le lirait pas non plus.
    ("en_tete_suivant_incomplet", [(1000, 63, (M1 + M2)[:42])], False),
    # Retransmission d'une partie interieure : l'etendue reste celle du
    # segment le plus long, et le second message n'est pas lu.
    ("retransmission_partielle_dedans", [(1000, 100, (M1 + M2)[:42]),
                                         (1020, 30, (M1 + M2)[20:50])], True),
    # Debut du flux sans octet, et moins d'un en-tete annonce en tout : la
    # capture entiere ne lirait aucun message non plus.
    ("debut_sans_octet_trop_court", [(1000, 13, b"")], False),
    # Relecture 12, bords. Treize octets du message suivant (longueur et 11
    # octets d'en-tete) : la coupee ne lit pas son en-tete, l'entiere si.
    ("en_tete_suivant_13_octets", [(1000, 100, (M1 + M2)[:63])], True),
    # Un message qui annonce 11 octets est invalide : la lecture s'arrete la,
    # coupee ou entiere. A 12, elle continue, et le message coupe compte.
    ("longueur_invalide_11", [(1000, 100, INVALIDE_11[:40])], False),
    ("longueur_valide_12", [(1000, 100, VALIDE_12[:40])], True),
    # Segment entier de 100 octets dont la longueur peut etre cachee, puis
    # le segment suivant a 8 192 octets de son debut : pas un trou de garde,
    # franchi. A 8 193, c'en est un : l'etendue s'arrete a la garde.
    ("garde_franchie_a_8192", [(1000, 100, LONG_DEBUT), (9192, 200, b"\x00" * 42)], True),
    ("garde_arretee_a_8193", [(1000, 100, LONG_DEBUT), (9193, 200, b"\x00" * 42)], False),
])
def test_messages_tcp_non_lus(nom, segments, attendu):
    assert len(INVALIDE_11) == len(VALIDE_12) == len(LONG_DEBUT) == 100
    assert messages_tcp_non_lus(segments, GARDE) is attendu, nom


def test_la_garde_est_celle_de_l_appelant():
    # Deux messages de 50 octets dans un segment dont 42 sont gardes : avec
    # une garde de 50, la capture entiere ne lirait que le premier, deja lu ;
    # avec 8 192, elle lirait aussi le second (relecture 12).
    segments = [(1000, 100, (M1 + M2)[:42])]
    assert messages_tcp_non_lus(segments, 50) is False
    assert messages_tcp_non_lus(segments, GARDE) is True


# ---------------------------------------------------------- de bout en bout
def test_deux_echanges_dont_le_second_en_panne(tmp_path, capsys):
    # Forme 8 : la question du premier echange est coupee, celle du second
    # n'est pas lue, et son SERVFAIL est perdu. Le code de retour reste faux
    # (0 la ou la capture entiere rend 1), mais le rapport le dit.
    n1, n2 = _nom(30), _nom(31)
    trames = _connexion4([
        (_tcp_dns(_dns(0x2001, n1)), [_tcp_dns(_dns(0x2001, n1, True, 0, "10.1.2.3"))]),
        (_tcp_dns(_dns(0x2002, n2)), [_tcp_dns(_dns(0x2002, n2, True, 2))]),
    ])
    entier, coupe = _lue(capsys, tmp_path, "deux_echanges", trames)
    assert entier == (1, ["dns-clean", "dns-servfail"], 0)
    assert coupe == (0, ["dns-clean"], 1)


def test_un_seul_echange_coupe_n_alerte_pas(tmp_path, capsys):
    # Le repli TCP ordinaire : une question, une reponse, toutes deux coupees
    # apres leur en-tete. Tout ce qui compte est lu : pas d'avertissement.
    n = _nom(30)
    trames = _connexion4([
        (_tcp_dns(_dns(0x3001, n)), [_tcp_dns(_dns(0x3001, n, True, 2))]),
    ])
    entier, coupe = _lue(capsys, tmp_path, "un_echange", trames)
    assert entier == coupe == (1, ["dns-servfail"], 0)


def test_noms_courts_rien_de_coupe(tmp_path, capsys):
    # Deux echanges dont aucun segment ne depasse les 42 octets gardes a
    # `-s 96` en Ethernet IPv4 : tout est lu, rien n'est dit.
    n1, n2 = _nom(6), "y.test"
    trames = _connexion4([
        (_tcp_dns(_dns(0x4001, n1)), [_tcp_dns(_dns(0x4001, n1, True, 0, "10.1.2.3"))]),
        (_tcp_dns(_dns(0x4002, n2)), [_tcp_dns(_dns(0x4002, n2, True, 2))]),
    ])
    entier, coupe = _lue(capsys, tmp_path, "noms_courts", trames)
    assert entier == coupe == (1, ["dns-clean", "dns-servfail"], 0)


def test_deux_connexions_comptees_une_a_une(tmp_path, capsys):
    # L'avertissement compte des connexions, pas un drapeau : deux connexions
    # coupees, deux.
    n1, n2 = _nom(30), _nom(31)
    echanges = [
        (_tcp_dns(_dns(0x9001, n1)), [_tcp_dns(_dns(0x9001, n1, True, 0, "10.1.2.3"))]),
        (_tcp_dns(_dns(0x9002, n2)), [_tcp_dns(_dns(0x9002, n2, True, 2))]),
    ]
    trames = _connexion4(echanges, cport=55001) + _connexion4(echanges, cport=55002)
    entier, coupe = _lue(capsys, tmp_path, "deux_connexions", trames)
    assert (entier[2], coupe[2]) == (0, 2)


def test_gros_segment_puis_suite_n_accuse_pas_le_snaplen(tmp_path, capsys):
    # Relecture 8 : une reponse de plus de 8 192 octets en un seul segment
    # (comme apres GRO), puis l'echange suivant. Le lecteur ne garde que 8 192
    # octets d'un segment : la capture entiere ne lit pas non plus la reponse
    # suivante. Coupee a 96 (questions entieres, reponse coupee apres son
    # en-tete), la lecture est la meme, et l'avertissement n'accuse pas le
    # snaplen : des trames entieres n'y changeraient rien.
    n1, n2 = _nom(20), _nom(21)
    gros = _tcp_dns(_dns(0x5001, n1, True, 0, "10.1.2.3") + b"\x00" * 9950)
    assert len(gros) > GARDE + 1000
    trames = _connexion4([
        (_tcp_dns(_dns(0x5001, n1)), [gros]),
        (_tcp_dns(_dns(0x5002, n2)), [_tcp_dns(_dns(0x5002, n2, True, 2))]),
    ], fin_a=6.0)
    entier, coupe = _lue(capsys, tmp_path, "gros_segment", trames)
    assert entier[2] == coupe[2] == 0
    assert entier[:2] == coupe[:2]


def test_longueur_ip_nulle_puis_suite_est_comptee(tmp_path, capsys):
    # Relecture 9 : la premiere reponse (2 908 octets) part en un segment dont
    # l'en-tete IP annonce une longueur totale nulle, comme une capture prise
    # sur l'emetteur avant la segmentation TSO ou LSO ; la troisieme est une
    # SERVFAIL. Coupee a 96, la lecture s'arrete apres les octets gardes de la
    # premiere, et deux questions sortent « pas de reponse » : l'avertissement
    # doit le dire, la capture entiere lisant tout.
    n1, n2, n3 = _nom(20), _nom(21), _nom(22)
    trames = _connexion4([
        (_tcp_dns(_dns(0x6001, n1)),
         [_tcp_dns(_dns(0x6001, n1, True, 0, "10.1.2.3") + b"\x00" * 2852)]),
        (_tcp_dns(_dns(0x6002, n2)), [_tcp_dns(_dns(0x6002, n2, True, 0, "10.1.2.4"))]),
        (_tcp_dns(_dns(0x6003, n3)), [_tcp_dns(_dns(0x6003, n3, True, 2))]),
    ], fin_a=6.0)
    ts, trame = trames[4]                     # la premiere reponse
    assert len(trame) > 2900 and trame[12:14] == b"\x08\x00"
    trames[4] = (ts, trame[:16] + b"\x00\x00" + trame[18:])   # longueur totale IPv4 nulle
    entier, coupe = _lue(capsys, tmp_path, "longueur_ip_nulle", trames)
    assert entier == (1, ["dns-clean", "dns-clean", "dns-servfail"], 0)
    assert coupe == (1, ["dns-clean", "dns-no-answer", "dns-no-answer"], 1)


def test_longueur_ip_nulle_au_dela_de_la_garde_n_accuse_pas_le_snaplen(tmp_path, capsys):
    # La meme, mais la premiere reponse fait 20 000 octets : la capture
    # entiere n'en garde que 8 192, et ne lit pas les reponses suivantes non
    # plus. Coupee a 96, la lecture est la meme : pas d'avertissement.
    n1, n2, n3 = _nom(20), _nom(21), _nom(22)
    trames = _connexion4([
        (_tcp_dns(_dns(0x7001, n1)),
         [_tcp_dns(_dns(0x7001, n1, True, 0, "10.1.2.3") + b"\x00" * 19944)]),
        (_tcp_dns(_dns(0x7002, n2)), [_tcp_dns(_dns(0x7002, n2, True, 0, "10.1.2.4"))]),
        (_tcp_dns(_dns(0x7003, n3)), [_tcp_dns(_dns(0x7003, n3, True, 2))]),
    ], fin_a=6.0)
    ts, trame = trames[4]
    assert len(trame) > 20000 and trame[12:14] == b"\x08\x00"
    trames[4] = (ts, trame[:16] + b"\x00\x00" + trame[18:])
    entier, coupe = _lue(capsys, tmp_path, "longueur_ip_nulle_garde", trames)
    assert entier == coupe == (1, ["dns-clean", "dns-no-answer", "dns-no-answer"], 0)


def test_seul_le_sens_serveur_est_coupe(tmp_path, capsys):
    # Questions courtes (30 octets, entieres a `-s 96`), premiere reponse
    # longue (46 octets, coupee apres son en-tete) : la seconde reponse n'est
    # pas lue : la connexion fermee 6 s plus tard, sa question sort « le
    # serveur DNS ne repond pas » au lieu du SERVFAIL (forme 8). Seul le sens
    # serveur cache un message : l'avertissement doit lire les deux sens.
    n1, n2 = _nom(10), "z" * 5 + ".test"
    trames = _connexion4([
        (_tcp_dns(_dns(0x8001, n1)), [_tcp_dns(_dns(0x8001, n1, True, 0, "10.1.2.3"))]),
        (_tcp_dns(_dns(0x8002, n2)), [_tcp_dns(_dns(0x8002, n2, True, 2))]),
    ], fin_a=6.0)
    entier, coupe = _lue(capsys, tmp_path, "sens_serveur", trames)
    assert entier == (1, ["dns-clean", "dns-servfail"], 0)
    assert coupe == (1, ["dns-clean", "dns-no-answer"], 1)


def test_seul_le_sens_client_cache_un_message(tmp_path, capsys):
    # A et AAAA dans un segment (60 octets, coupe a 42 : la seconde question
    # n'a que 10 octets d'en-tete) ; le serveur ne repond qu'a A, sa reponse
    # coupee apres son en-tete. Capture entiere : AAAA sans reponse. Coupee :
    # AAAA n'existe pas, la panne est perdue, et seul le sens client le sait.
    n = _nom(10)
    trames = _connexion4([
        (_tcp_dns(_dns(0xA001, n), _dns(0xA002, n, qtype=28)),
         [_tcp_dns(_dns(0xA001, n, True, 0, "10.1.2.3"))]),
    ], fin_a=6.0)
    entier, coupe = _lue(capsys, tmp_path, "sens_client", trames)
    assert entier[2] == 0 and coupe[2] == 1
    assert "dns-no-answer" in entier[1] and "dns-no-answer" not in coupe[1]


def test_a_et_aaaa_dans_le_meme_segment(tmp_path, capsys):
    # Les deux questions partent dans un seul segment ; la coupe passe apres
    # l'en-tete de la premiere : la seconde n'est pas lue.
    n = _nom(10)
    q = _tcp_dns(_dns(0x5001, n), _dns(0x5002, n, qtype=28))
    trames = _connexion4([
        (q, [_tcp_dns(_dns(0x5001, n, True, 0, "10.1.2.3")),
             _tcp_dns(_dns(0x5002, n, True, 2, qtype=28))]),
    ])
    entier, coupe = _lue(capsys, tmp_path, "a_aaaa_un_segment", trames)
    assert entier[2] == 0 and coupe[2] == 1
    assert "dns-servfail" in entier[1] and "dns-servfail" not in coupe[1]


def test_ipv6_avec_horodatages_rien_n_est_lu(tmp_path, capsys):
    # Sous `tcpdump -i any -s 96`, un segment IPv6 avec horodatages ne garde
    # que 4 octets de charge : ni la question ni la reponse ne sont lues, et
    # avant ce correctif le rapport n'en disait rien.
    n = _nom(10)
    q = _tcp_dns(_dns(0x6001, n))
    r = _tcp_dns(_dns(0x6001, n, True, 2))
    c, s = 1000, 5000
    trames = [_tcp6_sll2(0.000, True, TH_SYN, c, 0),
              _tcp6_sll2(0.001, False, TH_SYN | TH_ACK, s, c + 1),
              _tcp6_sll2(0.002, True, TH_ACK, c + 1, s + 1),
              _tcp6_sll2(0.010, True, PA, c + 1, s + 1, q),
              _tcp6_sll2(0.014, False, PA, s + 1, c + 1 + len(q), r),
              _tcp6_sll2(0.015, True, TH_ACK, c + 1 + len(q), s + 1 + len(r))]
    entier, coupe = _lue(capsys, tmp_path, "ipv6_ts", trames, LINKTYPE_SLL2)
    assert entier == (1, ["dns-servfail"], 0)
    assert coupe == (0, [], 1)


def _tcp6_hbh(ts, du_client, flags, seq, ack, charge=b"", cport=55700):
    """Segment IPv6 (Ethernet) derriere un hop-by-hop de 8 octets, horodatages TCP."""
    src, dst = (C6, S6) if du_client else (S6, C6)
    sport, dport = (cport, 53) if du_client else (53, cport)
    opts = _horodatages(int(ts * 1000) + 1)
    l4 = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, ((20 + len(opts)) // 4) << 4,
                     flags, 65535, 0, 0) + opts + charge
    hbh = struct.pack(">BB", 6, 0) + b"\x01\x04\x00\x00\x00\x00"
    ip = (struct.pack(">IHBB", 0x60000000, len(hbh) + len(l4), 0, 64)
          + socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
          + hbh + l4)
    return (ts, b"\x02\x00\x00\x00\x00\x53\x02\x00\x00\x00\x00\x42\x86\xdd" + ip)


def test_en_tete_hop_by_hop_n_est_pas_une_coupe(tmp_path, capsys):
    # `plen` compte l'en-tete d'extension : sans le retirer, chaque segment se
    # lisait 8 octets plus long que ses octets, et la capture ENTIERE sortait
    # l'avertissement des connexions TCP/53 coupees.
    n = _nom(10)
    q = _tcp_dns(_dns(0xB001, n))
    r = _tcp_dns(_dns(0xB001, n, True, 2))
    c, s = 1000, 5000
    trames = [_tcp6_hbh(0.000, True, TH_SYN, c, 0),
              _tcp6_hbh(0.001, False, TH_SYN | TH_ACK, s, c + 1),
              _tcp6_hbh(0.002, True, TH_ACK, c + 1, s + 1),
              _tcp6_hbh(0.010, True, PA, c + 1, s + 1, q),
              _tcp6_hbh(0.014, False, PA, s + 1, c + 1 + len(q), r),
              _tcp6_hbh(0.015, True, TH_ACK, c + 1 + len(q), s + 1 + len(r))]
    for suffixe, snaplen in (("", None), ("256", 256)):
        code, d = _json(capsys, _ecrit(tmp_path, "hbh" + suffixe, trames, snaplen))
        assert (code, _regles(d), d["stats"]["dns_tcp_cut"]) == (1, ["dns-servfail"], 0)


@pytest.mark.parametrize("lang, phrase, remede", [
    ("fr", "connexion(s) TCP/53, la capture a coupe un segment",
     "(capture.sh -s 65535, capture.ps1 -FullPackets), ou capture.sh -s 256 quand les segments TCP/53 sont courts"),
    ("en", "TCP/53 connection(s), the capture cut a segment",
     "(capture.sh -s 65535, capture.ps1 -FullPackets), or capture.sh -s 256 when the TCP/53 segments are short"),
])
def test_la_console_le_dit_dans_les_deux_langues(tmp_path, capsys, lang, phrase, remede):
    n1, n2 = _nom(30), _nom(31)
    trames = _connexion4([
        (_tcp_dns(_dns(0x7001, n1)), [_tcp_dns(_dns(0x7001, n1, True, 0, "10.1.2.3"))]),
        (_tcp_dns(_dns(0x7002, n2)), [_tcp_dns(_dns(0x7002, n2, True, 2))]),
    ])
    lus = []
    for suffixe, snaplen in (("", None), ("96", 96)):
        capsys.readouterr()
        main(["analyze", str(_ecrit(tmp_path, f"console_{lang}{suffixe}", trames, snaplen)),
              "--lang", lang])
        lus.append(" ".join(capsys.readouterr().out.split()))
    entier, coupe = lus
    assert phrase not in entier
    assert "1 " + phrase in coupe
    assert remede in coupe
