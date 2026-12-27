"""Lecture d'une capture (pcap ou pcapng) -> flux de paquets normalises.

Etage "decoder" au sens Wazuh : ce module PARSE, il ne juge rien.
Tout ce qui ressemble a une interpretation (retransmission, RTT, verdict)
vit plus haut (flows.py, signals.py, rules/).

Choix assumes v1 :
- dpkt plutot que tshark : aucune dependance systeme, l'outil doit tourner
  sur un poste d'admin nu (pip install et c'est tout).
- Les paquets non parsables sont COMPTES puis ignores, jamais fatals :
  une capture reelle contient toujours du bruit (trames tronquees par le
  snaplen, protocoles exotiques, padding).
- Fragments IP non-premiers ignores : le premier fragment porte l'en-tete
  TCP, c'est lui qui nous interesse ; reassembler serait du travail pour
  un gain nul en triage.
"""

from __future__ import annotations

import struct
import zlib
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable, Iterator, Optional

import dpkt

from .dns import DNS_PORTS, DnsMsg, parse_dns_datagram
from .i18n import DEFAULT_LANG, t

# Plafond des octets conserves par segment TCP/53. Une reponse DNS sur TCP
# peut atteindre 64 Ko, mais celles qui comptent en diagnostic (une zone qui a
# grossi, un AXFR refuse) tiennent tres en dessous : 8 Ko bornent la memoire
# sans rien perdre d'utile.
MAX_TCP_PAYLOAD_KEPT = 8192

# Au-dela de cet ecart entre les DEUX derniers horodatages, le dernier paquet
# est un aberrant, pas la fin de la capture : une heure separe deja largement
# deux paquets d'une meme session, meme tres calme. Partage entre
# l'avertissement du rapport et la propriete Capture.t_fin_fiable.
HORODATAGE_ABERRANT_S = 3600.0

# Types ICMP qui EMBARQUENT le paquet fautif, donc rattachables a une
# conversation. Les types purement informatifs (echo/reply, decouverte de
# voisins IPv6, annonces de routeur) en sont exclus : ils ne portent aucun
# quadruplet et n'ont rien a dire d'un flux.
#   v4 : 3 unreachable, 4 source quench, 11 time exceeded, 12 parameter problem
#   v6 : 1 unreachable, 2 PACKET TOO BIG, 3 time exceeded, 4 parameter problem
ICMP4_ERREURS = frozenset({3, 4, 11, 12})
ICMP6_ERREURS = frozenset({1, 2, 3, 4})

# Linktypes rencontres en pratique sur les captures d'admins.
# (tcpdump Linux = EN10MB ou LINUX_SLL selon -i any ; pktmon Windows = EN10MB ;
#  loopback Windows/Npcap et BSD = NULL ; certains equipements exportent du RAW.)
LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW_OLD = 12
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276


# En dessous de ce delta, deux paquets identiques sont un doublon de capture
# (le sniffer a vu la meme trame deux fois, classique avec 'tcpdump -i any'
# sur un bridge), PAS une retransmission ni une reemission. Les confondre
# fabriquerait de fausses pertes reseau : le pire faux positif possible ici.
# La constante vit ICI parce que les trois etages s'en servent : TCP
# (flows.py), et UDP et DNS des la lecture (read_capture).
DUP_CAPTURE_WINDOW_S = 0.0001


@dataclass
class TcpPkt:
    """Vue plate d'un segment TCP : uniquement des faits bruts du fil."""

    ts: float                     # epoch en secondes (float, precision de la capture)
    src: str
    dst: str
    sport: int
    dport: int
    flags: int                    # bitmask dpkt.tcp.TH_*
    seq: int
    ack: int
    win: int                      # fenetre BRUTE (avant window scale)
    payload_len: int
    ip_id: int                    # utile pour reperer les doublons de capture
    ws_opt: Optional[int] = None  # option window-scale si presente (SYN/SYNACK)
    # Empreinte des blocs SACK (voir _empreinte_sack). Elle ne sert qu'a une
    # chose : separer un doublon de capture de deux ACK dupliques reels, qui
    # ont meme seq, meme ack, meme fenetre et meme longueur, mais des blocs
    # SACK differents. 0 = aucun bloc, -1 = options coupees par le snaplen.
    sack: int = 0
    # Octets que l'emetteur de ce segment declare avoir recus EN DOUBLE
    # (DSACK, RFC 2883), sous la forme (debut, fin) en numeros de sequence du
    # pair ; None quand il n'en declare pas, ou quand le snaplen a coupe le
    # bloc. C'est le seul temoignage du recepteur sur une retransmission : ces
    # octets lui sont parvenus deux fois (voir FlowSignals.retrans_inutiles).
    dsack: Optional[tuple[int, int]] = None
    # Octets applicatifs, conserves UNIQUEMENT pour le port 53. Les garder
    # partout multiplierait par mille l'empreinte memoire d'une grosse capture
    # (un million de segments a 1400 octets), pour un outil qui ne lit
    # deliberement aucun contenu applicatif ailleurs. Le DNS sur TCP fait
    # exception parce que c'est le repli obligatoire d'une reponse tronquee :
    # sans ces octets, on sait qu'un repli a eu lieu mais pas ce qu'il a donne.
    payload: bytes = b""
    # Estimation reservee a l'avertissement DNS/TCP. Pour un champ de longueur
    # IP nul sur le port 53, le record peut indiquer des octets manquants.
    # Le calcul retire les options TCP manquantes et suppose que la fin de la
    # trame correspond a celle de TCP. Un suffixe de lien fausse l'estimation.
    # None indique qu'aucune longueur exploitable n'a ete deduite.
    payload_len_trame: Optional[int] = None

    @property
    def syn(self) -> bool: return bool(self.flags & dpkt.tcp.TH_SYN)
    @property
    def ack_flag(self) -> bool: return bool(self.flags & dpkt.tcp.TH_ACK)
    @property
    def rst(self) -> bool: return bool(self.flags & dpkt.tcp.TH_RST)
    @property
    def fin(self) -> bool: return bool(self.flags & dpkt.tcp.TH_FIN)
    @property
    def psh(self) -> bool: return bool(self.flags & dpkt.tcp.TH_PUSH)


@dataclass
class IcmpEvent:
    """Erreur ICMP rattachable a un flux : c'est le reseau qui PARLE.

    Un "destination unreachable" contient l'en-tete IP+TCP du paquet fautif ;
    on extrait ce quintuplet pour rattacher l'erreur a sa conversation.
    Distinction qui compte pour le verdict : un firewall en DROP se tait,
    un firewall en REJECT emet admin-prohibited (code 9/10/13) ou un RST.
    """

    ts: float
    icmp_src: str                 # qui emet l'erreur (souvent un routeur/firewall)
    orig_src: str                 # quintuplet du paquet qui a declenche l'erreur
    orig_dst: str
    orig_sport: int
    orig_dport: int
    type: int
    code: int
    # Protocole du paquet FAUTIF (6 = TCP, 17 = UDP). Sans lui, le rattachement
    # ne se fait que sur le quadruplet : une erreur concernant un datagramme
    # UDP pourrait etre collee a une conversation TCP portant par hasard les
    # memes ports, et surtout les erreurs UDP n'avaient nulle part ou aller.
    orig_proto: int = 0

    # True quand l'erreur a ete lue dans un paquet ICMPv6. Les deux familles
    # numerotent leurs types independamment : le type 3 vaut « destination
    # unreachable » en v4 et « time exceeded » en v6. Sans cette distinction,
    # toute lecture de type/code est ambigue (revue du 16/08/2026).
    v6: bool = False

    # Codes ICMPv4 type 3 qui signent un refus administratif (REJECT).
    ADMIN_PROHIBITED = {9, 10, 13}
    FRAG_NEEDED = 4
    PORT_UNREACHABLE = 3

    @property
    def is_admin_prohibited(self) -> bool:
        """REJECT explicite. ICMPv6 le signale par type 1 code 1
        (« communication with destination administratively prohibited »),
        que la version precedente ne reconnaissait pas - un pare-feu IPv6 qui
        REJETTE passait donc pour un DROP silencieux."""
        if self.v6:
            return self.type == 1 and self.code == 1
        return self.type == 3 and self.code in self.ADMIN_PROHIBITED

    @property
    def is_frag_needed(self) -> bool:
        """MTU du chemin. En IPv6 il n'y a pas de fragmentation par les
        routeurs : c'est le type 2 « Packet Too Big » qui porte l'information,
        et il EST le mecanisme de PMTUD. Ne pas le lire rendait le trou noir
        MTU indetectable sur tout un protocole (revue du 16/08/2026)."""
        if self.v6:
            return self.type == 2
        return self.type == 3 and self.code == self.FRAG_NEEDED

    @property
    def is_port_unreachable(self) -> bool:
        """« Rien n'ecoute sur ce port » — l'equivalent UDP du RST au SYN.
        En ICMPv6 c'est le type 1 code 4."""
        if self.v6:
            return self.type == 1 and self.code == 4
        return self.type == 3 and self.code == self.PORT_UNREACHABLE

    @property
    def is_unreachable(self) -> bool:
        """Famille « destination unreachable » : v4 type 3, v6 type 1. Les
        autres erreurs (TTL exceeded, Packet Too Big, parameter problem) sont
        rattachees elles aussi, mais ne sont PAS des unreachable - les
        confondre ferait ecrire « N ICMP unreachable » sous une preuve qui
        n'en contient aucun."""
        return self.type == (1 if self.v6 else 3)

    @property
    def label(self) -> str:
        """Designation courte pour le rapport, sans interpretation."""
        return f"{'ICMPv6' if self.v6 else 'ICMP'} type {self.type} code {self.code}"


def _detect_mixed_linktypes(path) -> bool:
    """Le pcapng declare-t-il plusieurs linktypes distincts ?

    Lecture directe des blocs IDB (type 0x00000001) : dpkt n'expose pas cette
    information. Toute anomalie de structure retourne False — cette fonction
    est un DETECTEUR D'AVERTISSEMENT, elle ne doit jamais empecher une lecture
    par ailleurs valide.
    """
    import struct

    try:
        data = open(path, "rb").read(1 << 20)      # les IDB sont en tete
    except OSError:
        return False
    if not data.startswith(PCAPNG_MAGIC):
        return False                               # pcap classique : 1 seul linktype
    endian = "<"
    if len(data) >= 12 and struct.unpack_from("<I", data, 8)[0] == 0x4D3C2B1A:
        endian = ">"
    linktypes: set[int] = set()
    pos = 0
    while pos + 12 <= len(data):
        try:
            btype, blen = struct.unpack_from(endian + "II", data, pos)
        except struct.error:
            break
        if blen < 12 or pos + blen > len(data):
            break
        if btype == 0x00000001:                    # IDB
            try:
                linktypes.add(struct.unpack_from(endian + "H", data, pos + 8)[0])
            except struct.error:
                break
        pos += blen
    return len(linktypes) > 1


@dataclass
class ParseStats:
    """Comptabilite de lecture — publiee dans le rapport pour l'honnetete :
    un verdict rendu sur une capture illisible a 40 % ne vaut rien."""

    total: int = 0
    tcp: int = 0
    udp: int = 0
    icmp: int = 0
    # Tout paquet IP dont le transport n'est ni TCP, ni UDP, ni ICMP (GRE,
    # ESP, IGMP, ou un transport que dpkt a laisse en octets bruts). Existe
    # pour que la ligne de comptes BOUCLE : avant, un paquet UDP etait lu,
    # compte dans total, et n'apparaissait dans AUCUNE colonne du rapport.
    other_ip: int = 0
    non_ip: int = 0
    fragments_skipped: int = 0
    parse_errors: int = 0
    # Paquets UDP vers ou depuis le port 53, comptes SANS etre decodes :
    # cette version n'analyse pas le DNS, et une capture qui en contient
    # merite de l'apprendre. Une resolution lente ou en echec se produit
    # AVANT le SYN et n'apparait donc dans aucun verdict TCP : sans cette
    # ligne, le rapport rend un "transport sain" qui se lit "tout va bien".
    udp_dns: int = 0
    # Datagrammes UDP/53 dont il ne reste meme pas les douze octets d'en-tete :
    # comptes a part pour ne pas les faire passer pour du DNS analyse.
    dns_unreadable: int = 0
    # Datagrammes UDP ecartes comme doublons de capture (voir read_capture).
    udp_dup_capture: int = 0
    linktype: int = -1
    unsupported_linktype: bool = False
    # Le pcapng declare plusieurs interfaces de linktypes differents : les
    # paquets de la ou des autres interfaces sont decodes avec le mauvais
    # format et finissent en non_ip. Le rapport DOIT le dire (voir report.py).
    mixed_linktypes: bool = False


@dataclass
class UdpPkt:
    """Un datagramme UDP. Volontairement pauvre : hors du DNS, tout ce qu'on
    peut dire honnetement tient dans le quadruplet, l'instant et la taille."""

    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    payload_len: int


@dataclass
class Capture:
    tcp_packets: list[TcpPkt] = field(default_factory=list)
    udp_packets: list[UdpPkt] = field(default_factory=list)
    icmp_events: list[IcmpEvent] = field(default_factory=list)
    dns_msgs: list["DnsMsg"] = field(default_factory=list)
    stats: ParseStats = field(default_factory=ParseStats)
    # Horodatage du dernier paquet lu, TOUS protocoles confondus, et pas du
    # dernier paquet TCP : une resolution DNS restee sans reponse
    # doit etre bornee par la fin REELLE de la capture, sinon on la declarerait
    # « sans reponse » alors que la capture s'est simplement arretee avant.
    t_last_seen: Optional[float] = None
    # Deuxieme plus grand horodatage. Sert a reperer un t_last_seen ABERRANT :
    # un seul paquet date dans le futur (horloge d'equipement folle, capture
    # concatenee, epoch mal converti) etirait la fin de capture de plusieurs
    # annees, et toute duree calculee contre elle devenait absurde - « aucune
    # reponse en 31536000000 ms » (revue du 16/08/2026).
    t_avant_dernier: Optional[float] = None
    # Minimum tous protocoles, y compris si les trames sont desordonnees.
    t_first_seen: Optional[float] = None

    @property
    def t_fin_fiable(self) -> Optional[float]:
        """Fin de capture UTILISABLE dans un calcul de duree.

        t_last_seen, mais juge au meme seuil que l'avertissement du rapport :
        quand le dernier paquet est seul a plus d'une heure de tout le reste,
        c'est un aberrant, pas la fin de la capture. Le rapport AVERTISSAIT
        deja ; l'etage DNS, lui, continuait de mesurer « aucune reponse en
        31536000000 ms » contre la valeur folle (backlog 0.8.1). Un seul
        aberrant est ecarte - exactement ce que la detection sait voir."""
        if (self.t_last_seen is not None and self.t_avant_dernier is not None
                and self.t_last_seen - self.t_avant_dernier
                > HORODATAGE_ABERRANT_S):
            return self.t_avant_dernier
        return self.t_last_seen

    @property
    def t_fin_journaux(self) -> Optional[float]:
        """Fin de capture pour les JOURNAUX : t_fin_fiable, ou le dernier
        paquet TCP s'il est plus tardif. Seul apres une heure de silence, il
        n'est pas aberrant pour autant : c'est la session muette qu'un pare-feu
        a oubliee, et le changement qui l'explique le precede de peu."""
        if self.tcp_packets:
            return max(self.t_fin_fiable, self.tcp_packets[-1].ts)
        return self.t_fin_fiable


PCAP_MAGICS = {b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1",   # pcap classique (big/little)
               b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1"}   # pcap nanoseconde
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def _open_reader(f: BinaryIO, lang: str = DEFAULT_LANG):
    """Choisit le lecteur d'apres le magic, pas d'apres l'extension :
    les admins renomment les fichiers, le magic ne ment pas."""
    head = f.read(4)
    f.seek(0)
    if head == PCAPNG_MAGIC:
        return dpkt.pcapng.Reader(f)
    if head in PCAP_MAGICS:
        return dpkt.pcap.Reader(f)
    raise ValueError(t("err.pcap_format", lang))


def _lecteur_longueur_d_origine(f: BinaryIO) -> Optional[Callable[[int], Optional[int]]]:
    """Construit le rappel de lecture d'orig_len, ou rend None.

    Le rappel part de la position laissee par dpkt 1.9.8 apres sa lecture.
    En pcap, on recule de la taille effectivement rendue et des 16 octets
    d'en-tete. En pcapng,
    la longueur finale du bloc permet de retrouver son en-tete EPB ou PB.
    Le rappel retablit la position du fichier apres cette relecture.
    Il ne rend orig_len d'un en-tete reconnu que si le caplen relu
    correspond au nombre d'octets rendus.
    Cette verification de taille ne compare pas le contenu du paquet.
    """
    try:
        ici = f.tell()
        f.seek(0)
        tete = f.read(12)
        f.seek(ici)
    except (OSError, ValueError):
        return None

    if tete[:4] in PCAP_MAGICS:
        e = "<" if tete[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"

        def en_tete(fin: int, gardes: int) -> Optional[tuple[int, int]]:
            f.seek(fin - gardes - 16)
            _sec, _frac, caplen, orig = struct.unpack(e + "IIII", f.read(16))
            return caplen, orig
    elif tete[:4] == PCAPNG_MAGIC:
        if tete[8:12] == b"\x4d\x3c\x2b\x1a":
            e = "<"
        elif tete[8:12] == b"\x1a\x2b\x3c\x4d":
            e = ">"
        else:
            return None

        def en_tete(fin: int, gardes: int) -> Optional[tuple[int, int]]:
            f.seek(fin - 4)
            n = struct.unpack(e + "I", f.read(4))[0]
            f.seek(fin - n)
            # Bloc de paquet etendu (6) ou ancien bloc de paquet (2) : les
            # deux ont les octets gardes a +20 et la longueur d'origine a +24.
            typ, n2, _if, _th, _tl, caplen, orig = struct.unpack(e + "7I", f.read(28))
            if typ not in (2, 6) or n2 != n:
                return None
            return caplen, orig
    else:
        return None

    def lire(gardes: int) -> Optional[int]:
        try:
            fin = f.tell()
        except (OSError, ValueError):
            return None
        try:
            lu = en_tete(fin, gardes)
        except (OSError, ValueError, struct.error):
            lu = None
        finally:
            f.seek(fin)
        if lu is None or lu[0] != gardes:
            return None
        return lu[1]

    return lire


def _ip_from_frame(buf: bytes, linktype: int):
    """Extrait le paquet IP (dpkt.ip.IP ou ip6.IP6) de la trame, selon linktype.

    Retourne None si la trame ne transporte pas d'IP (ARP, LLDP, STP...).
    Leve dpkt.Error / struct.error sur trame corrompue (gere par l'appelant).
    """
    if linktype == LINKTYPE_ETHERNET:
        eth = dpkt.ethernet.Ethernet(buf)
        ip = eth.data
        # dpkt deballe le VLAN 802.1Q tout seul (eth.data traverse le tag),
        # mais un QinQ ou un ethertype inconnu laisse des bytes bruts.
        if isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
            return ip
        # pktmon etl2pcap declare "Ethernet" mais ecrit du RAW IP pour les
        # paquets captes aux couches NDIS sans en-tete Ethernet (loopback,
        # composants IP) — constate sur capture reelle : trames commencant
        # par 0x45. Si l'interpretation Ethernet ne donne pas d'IP et que le
        # premier nibble est une version IP plausible, on retente en brut.
        if buf and (buf[0] >> 4) in (4, 6):
            try:
                return (dpkt.ip.IP(buf) if buf[0] >> 4 == 4
                        else dpkt.ip6.IP6(buf))
            except Exception:
                return None
        return None
    if linktype in (LINKTYPE_LINUX_SLL,):
        sll = dpkt.sll.SLL(buf)
        return sll.data if isinstance(sll.data, (dpkt.ip.IP, dpkt.ip6.IP6)) else None
    if linktype in (LINKTYPE_LINUX_SLL2,):
        sll = dpkt.sll2.SLL2(buf)
        return sll.data if isinstance(sll.data, (dpkt.ip.IP, dpkt.ip6.IP6)) else None
    if linktype == LINKTYPE_NULL:
        lo = dpkt.loopback.Loopback(buf)
        return lo.data if isinstance(lo.data, (dpkt.ip.IP, dpkt.ip6.IP6)) else None
    if linktype in (LINKTYPE_RAW, LINKTYPE_RAW_OLD):
        version = buf[0] >> 4
        if version == 4:
            return dpkt.ip.IP(buf)
        if version == 6:
            return dpkt.ip6.IP6(buf)
        return None
    return None


def _ip_str(raw: bytes) -> str:
    import socket
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, raw)
    return socket.inet_ntop(socket.AF_INET6, raw)


def _empreinte_sack(opts: bytes, annonce: int) -> int:
    """Empreinte des blocs SACK d'un segment, pour le filtre des doublons.

    0 : le segment n'en porte pas. -1 : le snaplen a coupe les options avant
    qu'on puisse le dire (ou au milieu des blocs). Sinon, le CRC de l'option
    SACK lue en entier.

    Seuls les blocs SACK comptent, pas les options entieres : un equipement
    qui reecrit les horodatages TCP montre la meme trame avec des options
    differentes sur ses deux interfaces, et une sous-interface VLAN capturee
    avec `-i any -s 96` coupe les deux copies a quatre octets d'ecart.
    `annonce` est la longueur d'options declaree par l'en-tete TCP."""
    pos, n, crc = 0, len(opts), 0
    while pos < n:
        kind = opts[pos]
        if kind == 0:                     # fin de liste
            return crc
        if kind == 1:                     # NOP
            pos += 1
            continue
        if pos + 1 >= n:
            return crc or -1              # longueur d'option coupee
        taille = opts[pos + 1]
        if taille < 2:
            return crc                    # option malformee : on s'arrete la
        if pos + taille > n:
            return -1 if (kind == 5 or not crc) else crc
        if kind == 5:
            crc = zlib.crc32(opts[pos:pos + taille], crc) or 1
        pos += taille
    if n < annonce and not crc:
        return -1                         # coupe nette entre deux options
    return crc


def _avant_ou_egal(a: int, b: int) -> bool:
    """a <= b en arithmetique de numeros de sequence (modulo 2^32)."""
    return ((b - a) & 0xFFFFFFFF) < 0x80000000


def _bloc_dsack(opts: bytes, ack: int,
                complet: bool = True) -> Optional[tuple[int, int]]:
    """Le bloc DSACK d'un segment, ou None.

    RFC 2883 : quand le recepteur recoit des octets qu'il avait deja, il le dit
    dans le PREMIER bloc de son option SACK. Ce bloc se reconnait de deux
    facons : il se trouve sous l'acquittement cumule du segment (les octets
    etaient deja acquittes), ou il est contenu dans le deuxieme bloc (les
    octets etaient deja signales recus au-dessus d'un trou).

    On ne rend le bloc que s'il a ete lu EN ENTIER. A 96 octets de capture,
    le bloc d'un segment IPv6 qui porte aussi l'horodatage est coupe : la
    fonction rend alors None, et ce DSACK n'est pas vu.

    `complet` : l'en-tete TCP est-il entier dans la capture ? Si oui, une
    option SACK qui deborde de l'en-tete est MALFORMEE et ne dit rien. Si
    non, c'est la capture qui l'a coupee : le premier bloc se lit s'il est
    entier. Dans les deux cas l'option doit annoncer un a quatre blocs de
    huit octets, et le bloc doit etre un intervalle a l'endroit."""
    pos, n = 0, len(opts)
    while pos < n:
        kind = opts[pos]
        if kind == 0:
            return None
        if kind == 1:
            pos += 1
            continue
        if pos + 1 >= n:
            return None
        taille = opts[pos + 1]
        if taille < 2:
            return None
        if kind == 5:
            if taille not in (10, 18, 26, 34):
                return None
            if complet and pos + taille > n:
                return None
            corps = opts[pos + 2:pos + taille]
            if len(corps) < 8:
                return None
            debut, fin = struct.unpack(">II", corps[:8])
            if debut == fin or not _avant_ou_egal(debut, fin):
                return None
            if _avant_ou_egal(fin, ack):
                return (debut, fin)
            if len(corps) >= 16:
                debut2, fin2 = struct.unpack(">II", corps[8:16])
                # Le second bloc doit lui-meme etre a l'endroit : sur 32 bits
                # qui rebouclent, un bloc a l'envers « contient » n'importe
                # quoi (relecture du 04/12/2026).
                if (debut2 != fin2 and _avant_ou_egal(debut2, fin2)
                        and _avant_ou_egal(debut2, debut)
                        and _avant_ou_egal(fin, fin2)):
                    return (debut, fin)
            return None
        pos += taille
    return None


def _parse_ws_option(tcp: dpkt.tcp.TCP) -> Optional[int]:
    """Option window-scale (kind 3), presente uniquement sur SYN/SYNACK.

    On la garde pour information ; la detection zero-window n'en depend pas
    (une fenetre annoncee a 0 est 0 quel que soit le scale)."""
    try:
        for kind, data in dpkt.tcp.parse_opts(tcp.opts):
            if kind == 3 and len(data) == 1:
                return data[0]
    except Exception:
        # Options malformees : frequentes sur captures tronquees, non fatal.
        pass
    return None


def _fragment_non_premier(ip) -> bool:
    """dpkt ne s'arrete aux fragments IPv6 que si l'en-tete de fragment suit
    immediatement l'en-tete IPv6. Derriere un Hop-by-Hop ou un routage, il
    decode les octets du milieu d'un datagramme comme un en-tete UDP ou TCP :
    une conversation NTP qui n'existe pas sortait AMBIGU, code 1."""
    if isinstance(ip, dpkt.ip.IP):
        return ip.offset > 0
    return any(isinstance(h, dpkt.ip6.IP6FragmentHeader) and h.frag_off > 0
               for h in getattr(ip, "all_extension_headers", ()))


def _paquet_cite(corps, v6: bool) -> bytes:
    """Les octets du paquet fautif, tel que l'erreur ICMP le cite."""
    if v6:
        return bytes(corps)[4:]
    if hasattr(corps, "data"):
        return bytes(corps.data)
    # dpkt n'a pas de classe pour TOUS les types d'erreur (le 12, parameter
    # problem, notamment) : le corps reste alors en octets bruts - 4 octets
    # d'en-tete propre au type (pointer + unused) puis le paquet fautif. Sans
    # cette branche, un type 12 etait compte dans l'en-tete puis oublie :
    # « 1 ICMP » en haut, « aucune erreur ICMP » deux lignes plus bas
    # (backlog 0.8.1).
    return bytes(corps)[4:] if corps else b""


def _extract_icmp_event(ts: float, ip, corps, icmp_type: int,
                        icmp_code: int, v6: bool = False) -> Optional[IcmpEvent]:
    """Le payload d'un ICMP d'erreur = en-tete IP + >=8 octets du transport
    du paquet fautif. Assez pour retrouver (src, dst, sport, dport)."""
    try:
        # SOUS le filet, comme le reste : dpkt reecrit le paquet cite pour en
        # rendre les octets, et leve AttributeError sur un paquet IPv6 chiffre
        # (ESP). Hors du filet, cette seule erreur faisait dire « capture
        # corrompue » de tout le fichier, code 2. Un tunnel IPsec coupe suffit
        # a la produire. Rien a rattacher de toute facon : sous ESP, les ports
        # ne se voient pas.
        icmp_payload = _paquet_cite(corps, v6)
        version = icmp_payload[0] >> 4
        if version == 4:
            orig = dpkt.ip.IP(icmp_payload)
        elif version == 6:
            orig = dpkt.ip6.IP6(icmp_payload)
        else:
            return None
        # Le transport embarque est souvent tronque a 8 octets : dpkt peut ne
        # pas produire un objet TCP complet, on lit les ports a la main.
        transport = bytes(orig.data) if not isinstance(orig.data, bytes) else orig.data
        # La suite d'un datagramme fragmente n'a pas de ports : lus dans ses
        # donnees, ils designeraient une autre conversation.
        if len(transport) < 4 or _fragment_non_premier(orig):
            return None
        sport, dport = struct.unpack("!HH", transport[:4])
        # IPv4 porte le protocole dans `p`, IPv6 dans `nxt`. Une extension
        # IPv6 rendrait `nxt` non transport, mais un ICMP d'erreur n'embarque
        # que le debut du paquet : le cas est marginal et se solde par un
        # rattachement inerte, jamais par une erreur.
        proto = getattr(orig, "p", None)
        if proto is None:
            proto = getattr(orig, "nxt", 0)
        return IcmpEvent(
            ts=ts,
            icmp_src=_ip_str(ip.src),
            orig_src=_ip_str(orig.src),
            orig_dst=_ip_str(orig.dst),
            orig_sport=sport,
            orig_dport=dport,
            type=icmp_type,
            code=icmp_code,
            orig_proto=int(proto or 0),
            v6=v6,
        )
    except Exception:
        return None


def read_capture(path: str | Path, lang: str = DEFAULT_LANG) -> Capture:
    """Lit toute la capture en memoire.

    v1 assume le chargement complet : un pcap de triage fait quelques Mo a
    quelques centaines de Mo, et TcpPkt ne garde PAS le payload (on stocke
    sa longueur, pas ses octets) — l'empreinte memoire reste ~100 octets/pkt.
    Si un jour il faut du multi-Go, ce module est le seul a changer (streaming).
    """
    cap = Capture()
    st = cap.stats
    # Un pcapng peut declarer PLUSIEURS interfaces (un bloc IDB chacune), aux
    # linktypes differents — c'est exactement ce que produit un `mergecap`
    # d'une capture client et d'une capture serveur, geste que la remediation
    # AMBIGU de cet outil recommande elle-meme. Or dpkt.pcapng ne retient que
    # le PREMIER IDB et n'expose pas l'interface de chaque paquet : tout
    # serait decode avec le mauvais linktype pour l'une des deux moities, qui
    # tomberait silencieusement en « non-IP » (audit du 26/07). On ne peut pas
    # decoder correctement sans sortir de dpkt, mais on peut REFUSER DE MENTIR.
    st.mixed_linktypes = _detect_mixed_linktypes(path)
    with open(path, "rb") as f:
        reader = _open_reader(f, lang)
        longueur_d_origine = _lecteur_longueur_d_origine(f)
        st.linktype = getattr(reader, "datalink", lambda: -1)()
        # Datagrammes UDP des 100 dernieres microsecondes, pour le filtre des
        # doublons de capture : [heure, cle, octets captures], dans l'ordre de
        # lecture. La cle porte tout ce que deux copies ont en commun
        # (quadruplet, identifiant IP, somme de controle, longueur annoncee),
        # et `par_cle` y mene directement : se comparer a TOUS les recents
        # prenait des minutes sur une capture qui date 300 000 datagrammes du
        # meme instant.
        recents_udp: deque = deque()
        par_cle: dict[tuple, deque] = {}

        for ts, buf in reader:
            st.total += 1
            # Un pcap issu d'un mergecap peut etre desordonne. Conserver ses
            # bornes temporelles quel que soit l'ordre de lecture.
            if cap.t_first_seen is None or ts < cap.t_first_seen:
                cap.t_first_seen = float(ts)
            if cap.t_last_seen is None or ts > cap.t_last_seen:
                cap.t_avant_dernier = cap.t_last_seen
                cap.t_last_seen = float(ts)
            elif cap.t_avant_dernier is None or ts > cap.t_avant_dernier:
                cap.t_avant_dernier = float(ts)
            try:
                ip = _ip_from_frame(buf, st.linktype)
            except Exception:
                st.parse_errors += 1
                continue
            if ip is None:
                if st.linktype not in (LINKTYPE_ETHERNET, LINKTYPE_NULL,
                                       LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2,
                                       LINKTYPE_RAW, LINKTYPE_RAW_OLD):
                    st.unsupported_linktype = True
                st.non_ip += 1
                continue

            # Fragment non-premier : pas d'en-tete de transport dedans, on saute.
            if _fragment_non_premier(ip):
                st.fragments_skipped += 1
                continue

            data = ip.data

            if isinstance(data, dpkt.tcp.TCP):
                st.tcp += 1
                tcp = data
                # Charge historique utilisee par la lecture TCP. Le calcul part
                # des longueurs IP et TCP, puis se replie sur les donnees de
                # dpkt si ces longueurs ne fournissent pas de valeur valide.
                longueur_ip_nulle = False
                try:
                    if isinstance(ip, dpkt.ip.IP):
                        payload_len = ip.len - (ip.hl * 4) - (tcp.off * 4)
                    else:
                        # plen compte aussi les extensions IPv6 decodees avant
                        # TCP (dont AH). Les inclure dans la charge peut faire
                        # passer les segments suivants pour des retransmissions.
                        payload_len = ip.plen - (tcp.off * 4) - sum(
                            h.length for h in getattr(ip, "all_extension_headers", ()))
                    if payload_len < 0:
                        raise ValueError
                except Exception:
                    payload_len = len(tcp.data) if isinstance(tcp.data, bytes) \
                        else len(bytes(tcp.data))
                    # Garder le repli historique. Seul un champ IP nul permet
                    # ici de consulter la longueur d'origine de la trame pour l'alerte.
                    # Une longueur positive incoherente ne suffit pas.
                    longueur_ip_nulle = getattr(
                        ip, "len" if isinstance(ip, dpkt.ip.IP) else "plen", None) == 0
                opts = bytes(tcp.opts)
                pkt = TcpPkt(
                    ts=float(ts),
                    src=_ip_str(ip.src),
                    dst=_ip_str(ip.dst),
                    sport=tcp.sport,
                    dport=tcp.dport,
                    flags=tcp.flags,
                    seq=tcp.seq,
                    ack=tcp.ack,
                    win=tcp.win,
                    payload_len=payload_len,
                    ip_id=getattr(ip, "id", 0),
                    sack=_empreinte_sack(opts, tcp.off * 4 - 20),
                    dsack=(_bloc_dsack(opts, tcp.ack,
                                       len(opts) >= tcp.off * 4 - 20)
                           if (tcp.flags & dpkt.tcp.TH_ACK) and opts else None),
                    ws_opt=_parse_ws_option(tcp) if (tcp.flags & dpkt.tcp.TH_SYN) else None,
                    payload=(bytes(tcp.data)[:MAX_TCP_PAYLOAD_KEPT]
                             if (tcp.sport == 53 or tcp.dport == 53)
                                and tcp.data else b""),
                )
                # Si le record annonce plus d'octets que ceux disponibles,
                # retirer de la difference la fin des options TCP manquantes.
                # Le reste est attribue aux donnees. Un bourrage, un FCS ou
                # un autre suffixe inclus dans la longueur de trame fausse ce calcul.
                if longueur_ip_nulle and longueur_d_origine is not None \
                        and (tcp.sport == 53 or tcp.dport == 53):
                    origine = longueur_d_origine(len(buf))
                    if origine is not None and origine > len(buf):
                        options_coupees = max(0, tcp.off * 4 - 20 - len(opts))
                        charge = payload_len + origine - len(buf) - options_coupees
                        if charge >= payload_len:
                            pkt.payload_len_trame = charge
                cap.tcp_packets.append(pkt)
            elif isinstance(data, dpkt.icmp.ICMP):
                st.icmp += 1
                # TOUS les types d'ERREUR, pas seulement le type 3. Un ICMP
                # d'erreur embarque le paquet fautif, donc il se rattache a une
                # conversation - et une erreur rattachee mais non interpretee
                # vaut mieux qu'une erreur invisible. Avant, un type 11 (TTL
                # exceeded, boucle de routage) etait compte dans l'en-tete puis
                # oublie : le rapport annoncait « 1 ICMP » et une regle
                # affirmait deux lignes plus bas « aucune erreur ICMP »
                # (revue du 16/08/2026).
                if data.type in ICMP4_ERREURS:
                    ev = _extract_icmp_event(float(ts), ip, data.data,
                                             data.type, data.code)
                    if ev:
                        cap.icmp_events.append(ev)
            elif isinstance(data, dpkt.icmp6.ICMP6):
                st.icmp += 1
                # Idem cote v6, ou la numerotation est DIFFERENTE : 1 =
                # destination unreachable, 2 = PACKET TOO BIG (c'est LE
                # mecanisme de decouverte de MTU en IPv6, il n'y a pas de
                # fragmentation par les routeurs), 3 = time exceeded,
                # 4 = parameter problem.
                if data.type in ICMP6_ERREURS:
                    ev = _extract_icmp_event(float(ts), ip, data.data,
                                             data.type, data.code, v6=True)
                    if ev:
                        cap.icmp_events.append(ev)
            elif isinstance(data, dpkt.udp.UDP):
                st.udp += 1
                # Longueur prise dans l'EN-TETE (ulen - 8) et non dans les
                # octets captures : sous snaplen, len(data.data) mentirait sur
                # toutes les tailles - meme raisonnement que pour le TCP.
                #
                # Mais BORNEE par ce que l'en-tete IP autorise : un datagramme
                # peut annoncer 65535 octets dans un paquet IP qui en fait 48,
                # et ce mensonge ressortait tel quel dans bytes_c2s - donc dans
                # la preuve de udp-mtu-blackhole (« {bytes_c2s} octets envoyes
                # par le client »), c'est-a-dire precisement la ou la taille
                # EST l'argument du verdict. Le chemin TCP, lui, derivait deja
                # sa longueur de ip.len (revue du 15/08/2026).
                charge_len = (data.ulen - 8) if data.ulen >= 8 \
                    else len(data.data or b"")
                dispo = None
                if isinstance(ip, dpkt.ip.IP):
                    dispo = ip.len - (ip.hl * 4) - 8
                elif hasattr(ip, "plen"):
                    dispo = ip.plen - 8
                if dispo is not None:
                    # `max(dispo, 0)` et non `if dispo >= 0` : un ip.len
                    # aberrant (0, artefact d'offload ou de troncature) rendait
                    # dispo negatif, le bornage etait saute, et l'ulen menteur
                    # repassait entier - le trou etait dans le garde-fou.
                    charge_len = min(charge_len, max(dispo, 0))
                # Doublon de capture. TCP avait son filtre (flows.py), UDP et
                # DNS n'en avaient aucun : sur un hote a pont (Docker, KVM),
                # 'tcpdump -i any' voit chaque datagramme deux fois a quelques
                # dizaines de microsecondes, et la copie de la question DNS
                # etait comptee comme une REEMISSION - une resolution saine
                # sortait « reponse apres reemission », RESEAU (revue du
                # 03/12/2026). Un doublon est le meme datagramme : meme
                # quadruplet, meme identifiant IP (absent en IPv6), meme
                # longueur annoncee, meme somme de controle UDP, memes octets.
                # Une vraie reemission arrive bien apres la fenetre et porte
                # un nouvel identifiant IP. La somme de controle, toujours
                # capturee, separe deux datagrammes distincts que le snaplen
                # a coupes avant leur premiere difference (deux requetes SNMP
                # a 40 us). Elle ne dit rien quand la carte la calcule a la
                # place de l'emetteur, sur l'hote meme qui capture.
                #
                # Deux pieges du terrain, d'ou la comparaison a TOUS les
                # datagrammes recents et sur les octets COMMUNS :
                # - glibc envoie A et AAAA dans le meme sendmmsg : les copies
                #   arrivent entrelacees (A, AAAA, A', AAAA'), la copie n'est
                #   pas voisine de son original ;
                # - une sous-interface VLAN montre la trame sans tag puis avec
                #   tag : a `-s 96`, les deux copies sont coupees a quatre
                #   octets d'ecart.
                cle_dup = (bytes(ip.src), bytes(ip.dst), data.sport, data.dport,
                           getattr(ip, "id", None), data.sum, charge_len)
                octets = bytes(data.data or b"")
                t_dgram = float(ts)
                if recents_udp and t_dgram < recents_udp[-1][0] - DUP_CAPTURE_WINDOW_S:
                    recents_udp.clear()   # capture non triee : on repart de la
                    par_cle.clear()
                while recents_udp and t_dgram - recents_udp[0][0] >= DUP_CAPTURE_WINDOW_S:
                    # Le plus ancien de tous est aussi le plus ancien de sa cle.
                    cle0 = recents_udp.popleft()[1]
                    par_cle[cle0].popleft()
                    if not par_cle[cle0]:
                        del par_cle[cle0]
                vu = None
                for recent in par_cle.get(cle_dup, ()):
                    if abs(t_dgram - recent[0]) < DUP_CAPTURE_WINDOW_S:
                        commun = min(len(recent[2]), len(octets))
                        if recent[2][:commun] == octets[:commun]:
                            vu = recent
                            break
                if vu is not None:
                    # La copie en montre plus que la premiere vue (elle est
                    # coupee quatre octets plus loin) : on garde ses octets.
                    # Un autre datagramme, identique sur la seule partie
                    # courte, ne passera plus pour une troisieme copie.
                    if len(octets) > len(vu[2]):
                        vu[2] = octets
                    st.udp_dup_capture += 1
                    continue
                recent = [t_dgram, cle_dup, octets]
                recents_udp.append(recent)
                par_cle.setdefault(cle_dup, deque()).append(recent)
                cap.udp_packets.append(UdpPkt(
                    ts=float(ts), src=_ip_str(ip.src), dst=_ip_str(ip.dst),
                    sport=data.sport, dport=data.dport,
                    payload_len=max(0, charge_len)))
                # Le port suffit a reconnaitre le DNS. Les deux sens comptent :
                # la query part vers 53, la reponse en vient.
                if data.sport in DNS_PORTS or data.dport in DNS_PORTS:
                    st.udp_dns += 1
                    charge = data.data if isinstance(data.data, bytes) \
                        else bytes(data.data)
                    # ulen compte l'en-tete UDP (8 octets). L'ecart avec ce qui
                    # a ete capture EST la troncature du snaplen : c'est la
                    # seule occasion de la mesurer, l'information n'existe plus
                    # une fois le paquet oublie.
                    annonce = (data.ulen - 8) if data.ulen >= 8 else None
                    msg = parse_dns_datagram(
                        float(ts), _ip_str(ip.src), _ip_str(ip.dst),
                        data.sport, data.dport, charge, annonce)
                    if msg is not None:
                        cap.dns_msgs.append(msg)
                    else:
                        st.dns_unreadable += 1
            else:
                st.other_ip += 1

    # Les lecteurs livrent normalement dans l'ordre du fichier = ordre de
    # capture, mais un merge de captures (mergecap) peut desordonner :
    # tout l'etage signaux suppose le temps croissant, on garantit ici.
    cap.tcp_packets.sort(key=lambda p: p.ts)
    cap.udp_packets.sort(key=lambda p: p.ts)
    cap.icmp_events.sort(key=lambda e: e.ts)
    return cap
