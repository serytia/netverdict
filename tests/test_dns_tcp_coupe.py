"""Estimation des en-tetes DNS que la lecture d'un sens TCP/53 a pu manquer.

Les essais comparent des trames synthetiques entieres aux memes trames
limitees en longueur. Un deficit dans un sens et une etendue estimee
suffisante pour un en-tete illisible peuvent faire compter la connexion.
Cela peut arriver aussi lorsque la lecture entiere ne donne rien de plus.
Les cas unitaires isolent la garde, les trous et l'ordre des sequences.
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
    """Nom DNS de n caracteres dont le premier label en a n - 5 (6 <= n <= 68)."""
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
    """Construit un flux Ethernet/IPv4 TCP/53 sans options.

    Chaque charge client ou serveur est placee dans un segment distinct.
    Les messages DNS dans ces charges sont deja prefixes. Si fin_a est
    renseigne, le premier FIN part a cet instant, en secondes.
    """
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
    """Segment IPv6 sous Linux SLL2 avec 12 octets d'options TCP.

    Les 92 octets d'en-tetes laissent au plus quatre octets de charge a 96.
    """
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
    """Ecrit un pcap au snaplen donne (262144 par defaut ou si la valeur vaut zero)."""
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
    """Rend le code, les regles DNS et le compteur TCP/53 aux limites de 262144 et 96."""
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
# Les deux octets de longueur annoncent 8 298 octets. On garde le debut du message.
LONG_DEBUT = struct.pack("!H", 8298) + b"\x00" * 98


@pytest.mark.parametrize("nom, segments, attendu", [
    # Les deux annonces de 50 octets sont entierement couvertes.
    ("entier", [(1000, 50, M1), (1050, 50, M2)], False),
    # Dans ce repli, les 42 octets gardes livrent l'en-tete du seul message.
    # Son corps est incomplet et aucun en-tete suivant ne tient dans 50 octets.
    ("dernier_message_en_tete_lu", [(1000, 50, M1[:42])], False),
    # Quatre octets gardes sur 50 ne suffisent pas au prefixe et a l'en-tete DNS.
    ("en_tete_coupe", [(1000, 50, M1[:4])], True),
    # Le trou de huit octets entre les donnees gardees masque le second message.
    ("echange_suivant", [(1000, 50, M1[:42]), (1050, 50, M2[:42])], True),
    # Deux messages dans le meme segment, coupe apres le premier en-tete.
    ("deux_messages_un_segment", [(1000, 100, (M1 + M2)[:42])], True),
    # Le premier segment n'a laisse aucun octet : le debut du flux manque.
    ("debut_sans_octet", [(1000, 50, b""), (1050, 50, M2[:42])], True),
    # Aucun deficit de segment parmi les deux observes, quelle que soit la cause du trou.
    ("trou_sans_coupe", [(1000, 50, M1), (1100, 50, M3)], False),
    # Copie entiere d'abord, copie coupee ensuite au meme numero : la lecture
    # garde la premiere, rien n'est cache.
    ("doublon_coupe_apres_l_entier", [(1000, 50, M1), (1000, 50, M1[:42])], False),
    # Les deux annonces valent zero. Les tuples ne portent aucun drapeau TCP.
    ("sans_charge", [(1000, 0, b""), (1000, 0, b"")], False),
    # Les 8 192 octets de la garde contiennent le premier message de 8 190
    # octets avec son prefixe, puis les deux octets de longueur du second.
    # Le lecteur n'atteint pas le second en-tete, meme sur la trame entiere.
    ("garde_du_lecteur", [(1000, 9000, (struct.pack(">H", 8188) + b"\x00" * 8188
                                        + struct.pack(">H", 808) + b"\x00" * 808)[:GARDE])],
     False),
    # La longueur 5 rend le premier message invalide des son prefixe.
    # Le parseur s'y arrete sur les deux lectures, meme si la suite est coupee.
    ("message_invalide_avant_la_coupe", [(1000, 107, (struct.pack(">H", 5) + b"\x00" * 5
                                                      + M2 + M3)[:42])],
     False),
    # Le premier segment n'a livre aucun octet. La longueur apparente du suivant
    # ne peut pas renseigner le debut manquant.
    ("debut_sans_octet_longueur_absurde", [(1000, 50, b""),
                                           (1050, 50, b"\x7f\xff" + b"\x00" * 40)],
     True),
    # La retransmission listee en dernier ne recule pas la fin deja atteinte
    # par le second segment.
    ("retransmission_en_fin", [(1000, 50, M1[:42]), (1050, 50, M2[:42]), (1000, 50, M1[:42])],
     True),
    # Segments dans le desordre, coupe dans le dernier message seulement : le
    # debut du flux est le plus petit numero, pas le premier segment liste.
    ("desordre_coupe_dans_le_dernier", [(1050, 50, M2), (1000, 50, M1), (1100, 50, M3[:42])],
     False),
    # Ce segment annonce 10 000 octets. Meme avec les trames entieres,
    # la garde ne laisse pas atteindre le prochain message dans cet exemple.
    ("garde_puis_suite", [(1000, len(GROS), GROS[:42]), (1000 + len(GROS), 50, M2[:42])],
     False),
    # Le second message commence a l'octet 50 (origine 0). La garde de 8 192
    # laisse la place a son en-tete, les 42 octets gardes ne l'atteignent pas.
    ("garde_message_suivant_dans_la_garde", [(1000, 9000, (M1 + GROS)[:42])], True),
    # Meme trou observable si le fichier a perdu un paquet ou si la coupe
    # a masque son en-tete TCP. Le deficit du dernier segment permet au
    # calcul de franchir ce trou et de signaler la connexion dans les deux cas.
    ("trou_avant_le_segment_coupe", [(1000, 50, M1), (1100, 50, M3[:42])], True),
    # Modele d'un premier segment dont seule la longueur gardee est connue.
    # Son trou apparent est sous la garde. Le segment suivant a un deficit
    # visible et l'etendue estimee atteint son en-tete.
    ("longueur_ip_nulle_puis_suite", [(1000, 42, MOYEN[:42]), (1000 + len(MOYEN), 50, M2[:42])],
     True),
    # Le second segment annonce 10 000 octets. Le suivant commence apres
    # la garde de ce segment. Le parcours s'arrete a cette garde.
    ("garde_apres_un_premier_segment", [(1000, 50, M1), (1050, len(GROS), GROS[:42]),
                                        (1050 + len(GROS), 50, M2[:42])], False),
    # La premiere annonce vaut ici les 42 octets gardes. Le segment suivant
    # commence au-dela de la garde de ce depart. Le seul en-tete qui tient
    # dans l'etendue estimee est deja lu.
    ("longueur_ip_nulle_au_dela_de_la_garde", [(1000, 42, GROS[:42]),
                                               (1000 + len(GROS), 50, M2[:42])], False),
    # Ici les 42 octets gardes donnent l'en-tete du premier petit message.
    # L'etendue estimee atteint aussi celui du message suivant.
    ("longueur_ip_nulle_petits_messages", [(1000, 42, PETITS[:42]),
                                           (1000 + len(PETITS), 50, M2[:42])], True),
    # Apres sept segments, le dernier qui prolonge l'etendue fournit le
    # depart dont on mesure la garde. Le trou de 100 octets reste franchissable.
    ("long_flux_puis_trou_etroit", [(1000 + 1450 * i, 1450, BLOC) for i in range(7)]
     + [(1000 + 1450 * 7 + 100, 50, M2[:42])], True),
    # Apres le premier message, le segment de 7 000 octets a un deficit
    # visible. Sa taille est sous la garde. Le calcul franchit les 2 000
    # octets absents jusqu'au segment suivant, quelle que soit leur cause.
    ("segment_coupe_puis_paquet_sans_en_tete", [(1000, 50, M1), (1050, 7000, GRAND[:42]),
                                                (1050 + len(GRAND), 50, M2[:42])], True),
    # Meme depart et meme fin pour deux annonces. Le tri donne la priorite
    # a celle dont le deficit visible exclut la butee de garde.
    ("copie_coupee_puis_copie_entiere", [(1000, 50, M1), (1050, 7000, GRAND[:42]),
                                         (1050, 7000, GRAND[:7000]),
                                         (1050 + len(GRAND), 50, M2[:42])], True),
    # Deux copies du debut de M1 simulent un renvoi un octet apres la
    # sequence initiale. Ces tuples ne portent aucun drapeau SYN.
    ("fast_open_refuse", [(999, 50, M1[:42]), (1000, 50, M1[:42])], False),
    # Les sequences sont triees numeriquement. Ici, le trou entre les deux
    # intervalles atteint le seuil de demi-espace et arrete l'estimation.
    ("bouclage_des_numeros", [(2**32 - 20, 50, M1[:42]), (30, 50, M2[:42])], False),
    # Dans l'etendue annoncee de 64 octets, il reste juste 14 octets
    # apres M1. Les 42 octets gardes ne contiennent pas le second en-tete.
    ("en_tete_suivant_tout_juste", [(1000, 64, (M1 + M2)[:42])], True),
    # Sur 63 octets annonces, il n'y a place que pour 13 octets apres M1.
    ("en_tete_suivant_incomplet", [(1000, 63, (M1 + M2)[:42])], False),
    # Retransmission d'une partie interieure : l'etendue reste celle du
    # segment le plus long, et le second message n'est pas lu.
    ("retransmission_partielle_dedans", [(1000, 100, (M1 + M2)[:42]),
                                         (1020, 30, (M1 + M2)[20:50])], True),
    # Le segment sans octet garde annonce 13 octets au total.
    # Son etendue est trop courte pour un prefixe et un en-tete DNS.
    ("debut_sans_octet_trop_court", [(1000, 13, b"")], False),
    # Treize octets du message suivant (prefixe et 11 octets d'en-tete)
    # restent dans les donnees gardees. M1 + M2 contient les deux messages.
    ("en_tete_suivant_13_octets", [(1000, 100, (M1 + M2)[:63])], True),
    # Le prefixe 11 arrete la lecture. Le prefixe 12 laisse atteindre
    # les messages suivants. A 40 octets, il manque l'en-tete du troisieme.
    ("longueur_invalide_11", [(1000, 100, INVALIDE_11[:40])], False),
    ("longueur_valide_12", [(1000, 100, VALIDE_12[:40])], True),
    # Le premier segment donne autant d'octets qu'il en annonce. Au depart
    # suivant, un ecart de 8 192 depuis son debut est franchi. A 8 193,
    # l'estimation borne l'etendue a la garde de ce premier segment.
    ("garde_franchie_a_8192", [(1000, 100, LONG_DEBUT), (9192, 200, b"\x00" * 42)], True),
    ("garde_arretee_a_8193", [(1000, 100, LONG_DEBUT), (9193, 200, b"\x00" * 42)], False),
    ("en_tete_suivant_14_octets", [(1000, 100, (M1 + M2)[:64])], False),
    ("annonce_egale_a_la_garde",
     [(1000, GARDE, LONG_DEBUT[:42]), (9300, 100, M2[:42])], True),
    ("trou_avant_demi_espace", [(1000, 50, M1[:42]), (1050 + 2**31 - 1, 50, M2)], True),
    ("trou_au_demi_espace", [(1000, 50, M1[:42]), (1050 + 2**31, 50, M2)], False),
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


@pytest.mark.parametrize("longueur, attendu", [(63, True), (64, False)])
def test_segments_en_un_seul_passage(longueur, attendu):
    segments = ((1000, 100, (M1 + M2)[:n]) for n in [longueur])
    assert messages_tcp_non_lus(segments, GARDE) is attendu


# ---------------------------------------------------------- de bout en bout
def test_deux_echanges_dont_le_second_en_panne(tmp_path, capsys):
    # A 96, le second echange disparait des regles DNS. Le code passe de
    # 1 a 0 et le compteur de 0 a 1. Le compteur ne retablit pas le SERVFAIL.
    n1, n2 = _nom(30), _nom(31)
    trames = _connexion4([
        (_tcp_dns(_dns(0x2001, n1)), [_tcp_dns(_dns(0x2001, n1, True, 0, "10.1.2.3"))]),
        (_tcp_dns(_dns(0x2002, n2)), [_tcp_dns(_dns(0x2002, n2, True, 2))]),
    ])
    entier, coupe = _lue(capsys, tmp_path, "deux_echanges", trames)
    assert entier == (1, ["dns-clean", "dns-servfail"], 0)
    assert coupe == (0, ["dns-clean"], 1)


def test_un_seul_echange_coupe_n_alerte_pas(tmp_path, capsys):
    # Les deux en-tetes DNS et le RCODE SERVFAIL sont encore lisibles.
    # Dans cet echange, le code, la regle et le compteur sont les memes.
    n = _nom(30)
    trames = _connexion4([
        (_tcp_dns(_dns(0x3001, n)), [_tcp_dns(_dns(0x3001, n, True, 2))]),
    ])
    entier, coupe = _lue(capsys, tmp_path, "un_echange", trames)
    assert entier == coupe == (1, ["dns-servfail"], 0)


def test_noms_courts_rien_de_coupe(tmp_path, capsys):
    # Dans cet echange Ethernet/IPv4 sans options, au plus 42 octets de
    # charge suffisent par segment. Les deux regles restent lisibles a 96.
    n1, n2 = _nom(6), "y.test"
    trames = _connexion4([
        (_tcp_dns(_dns(0x4001, n1)), [_tcp_dns(_dns(0x4001, n1, True, 0, "10.1.2.3"))]),
        (_tcp_dns(_dns(0x4002, n2)), [_tcp_dns(_dns(0x4002, n2, True, 2))]),
    ])
    entier, coupe = _lue(capsys, tmp_path, "noms_courts", trames)
    assert entier == coupe == (1, ["dns-clean", "dns-servfail"], 0)


def test_deux_connexions_comptees_une_a_une(tmp_path, capsys):
    # Les deux ports client distincts donnent deux connexions.
    # A 96, chacune contribue une unite au compteur.
    n1, n2 = _nom(30), _nom(31)
    echanges = [
        (_tcp_dns(_dns(0x9001, n1)), [_tcp_dns(_dns(0x9001, n1, True, 0, "10.1.2.3"))]),
        (_tcp_dns(_dns(0x9002, n2)), [_tcp_dns(_dns(0x9002, n2, True, 2))]),
    ]
    trames = _connexion4(echanges, cport=55001) + _connexion4(echanges, cport=55002)
    entier, coupe = _lue(capsys, tmp_path, "deux_connexions", trames)
    assert (entier[2], coupe[2]) == (0, 2)


def test_gros_segment_puis_suite_n_accuse_pas_le_snaplen(tmp_path, capsys):
    # La premiere reponse depasse la garde de 8 192 octets. En entier comme
    # a 96, le lecteur atteint son en-tete mais pas la reponse suivante.
    # Le code, les regles et le compteur concordent sur les deux lectures.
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
    # La premiere reponse porte 2 908 octets de charge TCP et un champ de
    # longueur IPv4 nul. Le pcap enregistre sa longueur de trame complete.
    # A 96, les deux derniers en-tetes de reponse deviennent illisibles.
    # Le compteur vaut 1 et deux regles dns-no-answer apparaissent. La
    # lecture entiere trouve notamment le SERVFAIL de la troisieme reponse.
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
    # La premiere reponse porte 20 000 octets. La lecture entiere en garde
    # 8 192 et la lecture a 96 en garde 42. Aucune n'atteint les reponses
    # suivantes. Le code, les regles DNS et le compteur sont identiques.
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
    # Les questions de 30 octets tiennent a 96, la premiere reponse de
    # 46 octets y perd ses quatre derniers octets. La seconde reponse devient
    # illisible. Le premier FIN est a 6 s du debut de capture. dns-no-answer
    # remplace dns-servfail et la connexion est comptee.
    n1, n2 = _nom(10), "z" * 5 + ".test"
    trames = _connexion4([
        (_tcp_dns(_dns(0x8001, n1)), [_tcp_dns(_dns(0x8001, n1, True, 0, "10.1.2.3"))]),
        (_tcp_dns(_dns(0x8002, n2)), [_tcp_dns(_dns(0x8002, n2, True, 2))]),
    ], fin_a=6.0)
    entier, coupe = _lue(capsys, tmp_path, "sens_serveur", trames)
    assert entier == (1, ["dns-clean", "dns-servfail"], 0)
    assert coupe == (1, ["dns-clean", "dns-no-answer"], 1)


def test_seul_le_sens_client_cache_un_message(tmp_path, capsys):
    # Les deux questions tiennent dans 60 octets. A 96, les 42 octets
    # gardes livrent le prefixe et dix octets du second en-tete. La reponse
    # A perd quatre octets mais garde son en-tete. Seule la question AAAA
    # disparait du rapport et sa regle dns-no-answer avec elle.
    n = _nom(10)
    trames = _connexion4([
        (_tcp_dns(_dns(0xA001, n), _dns(0xA002, n, qtype=28)),
         [_tcp_dns(_dns(0xA001, n, True, 0, "10.1.2.3"))]),
    ], fin_a=6.0)
    entier, coupe = _lue(capsys, tmp_path, "sens_client", trames)
    assert entier[2] == 0 and coupe[2] == 1
    assert "dns-no-answer" in entier[1] and "dns-no-answer" not in coupe[1]


def test_seul_le_client_a_un_segment_coupe(tmp_path, capsys):
    nom = _nom(10)
    questions = _tcp_dns(_dns(0xA101, nom), _dns(0xA102, nom, qtype=28))
    reponse = _tcp_dns(_dns(0xA101, nom, True))
    assert (len(questions), len(reponse)) == (60, 30)
    trames = _connexion4([(questions, [reponse])], fin_a=6.0)
    entier, coupe = _lue(capsys, tmp_path, "client_seul_coupe", trames)
    assert (entier[2], coupe[2]) == (0, 1)
    assert "dns-no-answer" in entier[1] and "dns-no-answer" not in coupe[1]


def test_a_et_aaaa_dans_le_meme_segment(tmp_path, capsys):
    # Apres les 30 octets de la premiere question, il reste 12 octets de la
    # seconde a 96. La reponse A perd aussi quatre octets, ce qui masque
    # le SERVFAIL suivant dans le sens serveur.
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
    # Sous SLL2 avec les en-tetes IPv6 et TCP de cet essai, la limite de
    # 96 garde quatre octets de chaque charge. Aucun des deux en-tetes DNS
    # n'est lu, le compteur passe de 0 a 1.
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


@pytest.mark.parametrize("client, serveur, attendu", [(55000, 53, 1), (53, 8053, 0)])
def test_le_port_53_est_celui_du_serveur(tmp_path, capsys, client, serveur, attendu):
    trames = [_tcp(0.0, CLIENT, RESOLVEUR, client, serveur, TH_SYN, seq=1000),
              _tcp(0.001, RESOLVEUR, CLIENT, serveur, client, TH_SYN | TH_ACK,
                   seq=5000, ack=1001),
              _tcp(0.002, CLIENT, RESOLVEUR, client, serveur, TH_ACK, seq=1001, ack=5001),
              _tcp(0.01, CLIENT, RESOLVEUR, client, serveur, PA,
                   seq=1001, ack=5001, payload=M1 + M2)]
    _, bilan = _json(capsys, _ecrit(tmp_path, "ports", trames, 96))
    assert bilan["stats"]["dns_tcp_cut"] == attendu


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


@pytest.mark.parametrize("chaine", ["ah", "destination_routage_ah_destination"])
def test_somme_des_extensions_ipv6_decodees(tmp_path, capsys, chaine):
    from netverdict.pcap import read_capture

    charge = _tcp_dns(_dns(0x7301, _nom(10), True))
    ts, trame = _tcp6_sll2(0.0, False, PA, 5000, 1001, charge)
    tcp = trame[60:]
    suivant = 6 if chaine == "ah" else 60
    ah = struct.pack(">BBHII", suivant, 4, 0, 256, 1) + bytes(12)
    if chaine == "ah":
        premiere, extensions = 51, ah
    else:
        pad = b"\x00\x01\x04\x00\x00\x00\x00"
        routage = struct.pack(">BBBBI", 51, 2, 2, 0, 0) + socket.inet_pton(socket.AF_INET6, S6)
        premiere, extensions = 60, b"\x2b" + pad + routage + ah + b"\x06" + pad
    entete = struct.pack(">HB", len(extensions) + len(tcp), premiere)
    trame = trame[:24] + entete + trame[27:60] + extensions + tcp
    chemin = _ecrit(tmp_path, chaine, [(ts, trame)], None, LINKTYPE_SLL2)
    paquet, = read_capture(chemin).tcp_packets
    assert paquet.payload_len == len(charge)
    _, bilan = _json(capsys, chemin)
    assert bilan["stats"]["dns_tcp_cut"] == 0


def test_en_tete_hop_by_hop_n_est_pas_une_coupe(tmp_path, capsys):
    # Ici plen inclut huit octets de hop-by-hop. Les attribuer a TCP
    # creerait un deficit artificiel meme sur le fichier entier. La limite
    # de 256 garde egalement toutes les trames de cet essai.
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


@pytest.mark.parametrize("lang", ["fr", "en"])
def test_avertissement_tcp_juste_apres_les_orphelins(tmp_path, capsys, lang, monkeypatch):
    from rich.console import Console
    from netverdict.i18n import t

    n1, n2 = _nom(12), _nom(6)
    requetes = _tcp_dns(_dns(0x7101, n1), _dns(0x7102, n2))
    reponses = [_tcp_dns(_dns(0x7101, n1, True)), _tcp_dns(_dns(0x7102, n2, True))]
    trames = _connexion4([(requetes, reponses)])
    autres = _tcp_dns(_dns(0x7201, _nom(13)), _dns(0x7202, _nom(7)))
    trames.extend(_connexion4([(autres, [])], cport=55001))
    chemin = _ecrit(tmp_path, "ordre", trames, 96)
    _, bilan = _json(capsys, chemin)
    assert (bilan["stats"]["dns_orphelins"], bilan["stats"]["dns_tcp_cut"]) == (1, 2)

    monkeypatch.setattr("netverdict.report.Console", lambda: Console(width=512, color_system=None))
    main(["analyze", str(chemin), "--lang", lang])
    lignes = capsys.readouterr().out.splitlines()
    orphelins = t("report.warn_dns_orphelins", lang, n=1)
    coupe = t("report.warn_dns_tcp_coupe", lang, n=2)
    assert lignes.count(orphelins) == lignes.count(coupe) == 1
    assert lignes.index(coupe) == lignes.index(orphelins) + 1


@pytest.mark.parametrize("lang, attendu", [
    ("fr",
     "attention : sur 1 connexion(s) TCP/53, des messages DNS peuvent "
     "manquer au rapport. Une panne peut passer inapercue ou une question "
     "repondue etre signalee « le serveur DNS ne repond pas » ou "
     "« aucun repli TCP/53 observe ». Si la taille enregistree etait "
     "limitee, une nouvelle capture peut garder plus d'octets avec "
     "capture.sh -s 262144 (Linux) ou capture.ps1 -FullPackets (Windows)."),
    ("en",
     "warning: on 1 TCP/53 connection(s), DNS messages may be missing "
     "from the report. A failure may go unnoticed or an answered query "
     "may be reported as « the DNS server is not answering » or "
     "« no TCP/53 retry observed ». If recorded packet size was limited, "
     "a new capture may retain more bytes with capture.sh -s 262144 "
     "(Linux) or capture.ps1 -FullPackets (Windows)."),
])
def test_la_console_le_dit_dans_les_deux_langues(tmp_path, capsys, lang, attendu):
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
    from netverdict.i18n import t

    entier, coupe = lus
    assert t("report.warn_dns_tcp_coupe", lang, n=1) == attendu
    assert t("report.warn_dns_tcp_coupe", lang, n=2) == attendu.replace("1 ", "2 ", 1)
    assert t("report.warn_dns_tcp_coupe", lang, n=0) not in entier
    assert attendu not in entier
    assert coupe.count(attendu) == 1
