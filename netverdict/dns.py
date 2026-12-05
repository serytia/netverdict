"""Resolutions DNS : le temps que le TCP ne peut pas montrer.

Une resolution lente se produit AVANT le SYN. Elle est donc hors de tout ce
que l'etage TCP sait mesurer : sur une capture ou l'utilisateur a attendu
2,4 s, netverdict 0.7.0 rendait « transport sain », code retour 0. Le verdict
TCP etait juste - c'est le silence qui mentait.

Trois choix de conception, tous imposes par une mesure, pas par une intuition :

1. **L'en-tete DNS est lu a la main.** `dpkt.dns` leve (`NeedData`,
   `UnpackError`) des que le message est coupe, MEME quand les douze octets
   d'en-tete sont intacts. Or les scripts de capture tronquent
   (`tcpdump -s 96` laisse 54 octets de payload, `pktmon --pkt-size 128` en
   laisse 86) : s'appuyer sur dpkt seul perdrait tout le DNS d'une capture de
   production, en silence. Les douze premiers octets portent txid, QR, TC et
   RCODE - donc la latence, les tentatives et les echecs restent mesurables
   meme tronques. Seules les REPONSES (nom -> adresse) demandent le message
   entier ; quand elles manquent, on le dit au lieu de deviner.

2. **Une resolution regroupe les tentatives par (client, nom, type)**, pas
   par identifiant de transaction. Les resolveurs se partagent en deux
   familles : ceux qui reemettent avec le meme txid (glibc) et ceux qui en
   tirent un nouveau a chaque essai. Grouper par txid ne verrait qu'une
   moitie du monde, et compterait les retries de l'autre comme autant de
   resolutions distinctes - donc « trois resolutions rapides » la ou il faut
   lire « une resolution de 2,4 s ».

3. **Un nom DNS vient d'un paquet brut** : n'importe qui sur le chemin le
   fabrique. Il est neutralise (`timeline._clean`) avant d'entrer dans le
   rapport, controles bidi compris.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import asdict, dataclass, field
from typing import Iterable, Optional

import dpkt

from .timeline import _clean

# En-tete DNS (RFC 1035 §4.1.1) : id, flags, qdcount, ancount, nscount, arcount.
_HDR = struct.Struct("!HHHHHH")
_HDR_LEN = 12

# 5353 = mDNS, meme format de message, donc meme parseur. Il est DECODE (pour
# etre compte, nomme et lisible dans le rapport) mais les regles qui ACCUSENT
# s'en abstiennent : une question mDNS multicast sans reponse est le
# fonctionnement normal du protocole - le nom demande n'existe simplement pas
# sur ce segment. Les traiter comme du DNS unicast fabriquerait des « le
# serveur ne repond pas » en serie sur n'importe quelle capture de LAN.
MDNS_PORT = 5353
DNS_PORTS = frozenset({53, MDNS_PORT})

# Au-dela de ce delai depuis la derniere tentative, une nouvelle question pour
# le meme nom n'est plus une reemission : c'est une nouvelle resolution (TTL
# expire, nouvelle requete applicative). Les resolveurs de la vraie vie
# reemettent entre 1 et 5 s (glibc : RES_TIMEOUT = 5 s, deux essais par
# serveur) ; aucun n'attend une demi-minute. Le seuil est donc large sans
# risquer de fusionner deux resolutions reellement distinctes.
NEW_RESOLUTION_GAP_S = 30.0

# En dessous de cet ecart, une question qui arrive d'un AUTRE socket avec un
# AUTRE txid n'est pas une reemission : aucun resolveur ne rejoue aussi vite
# (glibc attend 5 s, musl 2,5 s, systemd-resolved environ 0,8 s au plus
# court). C'est une seconde resolution CONCURRENTE - deux process, deux
# onglets qui veulent le meme nom au meme moment. Les fusionner fabriquait
# une fausse « preuve de reemission », et pretait la reponse de l'une a la
# latence de l'autre (backlog 0.8.1). Une question qui partage le socket OU
# le txid d'une tentative existante reste une reemission quel que soit
# l'ecart : ces deux liens-la ne mentent pas.
CONCURRENT_GAP_S = 0.5

# Au-dela de ce delai apres la derniere tentative, la capture ne s'est PAS
# arretee trop tot : le silence a eu le temps de se manifester. Cale sur le
# timeout de reemission des resolveurs (1 a 5 s ; glibc RES_TIMEOUT = 5 s) -
# passe ce delai, un client normal aurait deja rejoue sa question.
#
# Sans ce seuil, `capture_ends_first` etait vrai des qu'une fin de capture
# etait connue, c'est-a-dire TOUJOURS depuis la CLI : une question restee sans
# reponse au debut d'une capture de cinq minutes sortait « la capture s'arrete
# trop tot », avec la preuve « capture terminee 300010 ms plus tard » juste en
# dessous - le titre et sa preuve se contredisaient (revue du 15/08/2026).
CAPTURE_TAIL_S = 5.0

RCODES = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP",
    5: "REFUSED", 6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH",
    10: "NOTZONE", 16: "BADVERS",
}

QTYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 35: "NAPTR", 43: "DS", 48: "DNSKEY", 64: "SVCB",
    65: "HTTPS", 255: "ANY",
}


def qtype_name(qtype: Optional[int]) -> str:
    if qtype is None:
        return ""
    return QTYPES.get(qtype, f"TYPE{qtype}")


def rcode_name(rcode: Optional[int]) -> str:
    if rcode is None:
        return ""
    return RCODES.get(rcode, f"RCODE{rcode}")


@dataclass
class DnsMsg:
    """Un datagramme DNS observe. Les champs issus des douze premiers octets
    sont toujours fiables ; ceux qui suivent peuvent manquer (troncature)."""

    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    txid: int
    is_response: bool
    opcode: int
    rcode: int
    dns_truncated: bool          # TC=1 : le SERVEUR annonce sa reponse coupee
    qdcount: int
    ancount: int
    qname: Optional[str] = None
    qtype: Optional[int] = None
    # Debut du nom quand le snaplen l'a coupe (qname reste None : un nom
    # tronque n'est PAS le nom). Sert a l'affichage seulement, jamais a
    # l'appariement.
    qname_partial: Optional[str] = None
    answers: list[str] = field(default_factory=list)
    # Distinct de dns_truncated : ici c'est NOTRE capture qui a coupe (snaplen),
    # pas le serveur qui annonce une reponse trop grande pour UDP. Confondre
    # les deux ferait recommander un repli TCP/53 a cause d'un snaplen.
    capture_truncated: bool = False
    answers_readable: bool = False
    # Message lu sur TCP/53 et non en datagramme : c'est le repli obligatoire
    # apres une reponse tronquee, et son ABOUTISSEMENT devient alors visible.
    over_tcp: bool = False


def _read_question(buf: bytes) -> tuple[Optional[str], Optional[int]]:
    """Lit la section question a la main, en s'arretant proprement des que le
    buffer est epuise. Rend (None, None) plutot qu'un nom partiel : un nom
    tronque a « api.corp » designerait un autre hote que « api.corp.local »."""
    pos = _HDR_LEN
    labels: list[str] = []
    complet = False
    while pos < len(buf):
        n = buf[pos]
        if n == 0:
            pos += 1
            complet = True
            break
        if n & 0xC0:
            # Pointeur de compression : interdit dans la question (RFC 1035
            # §4.1.2). Le suivre demanderait le message entier, que la
            # troncature ne garantit pas - on renonce sans inventer.
            return None, None
        pos += 1
        if pos + n > len(buf):
            return None, None
        labels.append(buf[pos:pos + n].decode("ascii", "replace"))
        pos += n
    if not complet:
        return None, None
    nom = _clean(".".join(labels)) if labels else "."
    qtype = None
    if pos + 2 <= len(buf):
        qtype = struct.unpack_from("!H", buf, pos)[0]
    return nom, qtype


def _read_answers(buf: bytes) -> tuple[list[str], bool]:
    """Adresses des enregistrements A/AAAA. Necessite le message ENTIER : les
    enregistrements utilisent la compression de noms, qui pointe en arriere
    dans le message. Rend ([], False) des que dpkt refuse - jamais une liste
    partielle presentee comme complete."""
    try:
        d = dpkt.dns.DNS(buf)
    except Exception:
        return [], False
    out: list[str] = []
    for rr in getattr(d, "an", []) or []:
        try:
            if rr.type == dpkt.dns.DNS_A:
                out.append(socket.inet_ntoa(rr.ip))
            elif rr.type == dpkt.dns.DNS_AAAA:
                out.append(socket.inet_ntop(socket.AF_INET6, rr.ip6))
        except Exception:
            continue
    return out, True


def _question_partielle(buf: bytes) -> Optional[str]:
    """Ce qu'on a pu lire d'un nom coupe par le snaplen, suivi de « ... ».

    Jamais utilise comme nom (voir _read_question) : c'est un repere pour
    l'humain qui lit le verdict, rien d'autre."""
    pos = _HDR_LEN
    labels: list[str] = []
    while pos < len(buf):
        n = buf[pos]
        if n & 0xC0:
            return None                   # compression : pas une coupe du nom
        if n == 0:
            # Nom entier : c'est le type, juste derriere, que le snaplen a
            # coupe. On rend le nom tel quel, sans points de suspension.
            return _clean(".".join(x for x in labels if x)) or "..."
        pos += 1
        labels.append(buf[pos:pos + n].decode("ascii", "replace"))
        if pos + n > len(buf):
            break
        pos += n
    lu = _clean(".".join(x for x in labels if x))
    return (lu + "...") if lu else "..."


def parse_dns_datagram(ts: float, src: str, dst: str, sport: int, dport: int,
                       payload: bytes,
                       declared_len: Optional[int] = None) -> Optional[DnsMsg]:
    """Un datagramme UDP/53 -> DnsMsg, ou None s'il n'y a meme pas d'en-tete.

    `declared_len` est la longueur du payload annoncee par l'en-tete UDP
    (ulen - 8). Comparee a ce qui a ete capture, elle dit si le snaplen a
    coupe - information qu'on ne peut pas retrouver plus tard."""
    if len(payload) < _HDR_LEN:
        return None
    txid, flags, qd, an, _ns, _ar = _HDR.unpack_from(payload, 0)
    coupe = declared_len is not None and declared_len >= 0 and len(payload) < declared_len
    qname, qtype = _read_question(payload) if qd else (None, None)
    answers, lisible = ([], False) if coupe else _read_answers(payload)
    return DnsMsg(
        ts=ts, src=src, dst=dst, sport=sport, dport=dport,
        txid=txid,
        is_response=bool(flags & 0x8000),
        opcode=(flags >> 11) & 0x0F,
        rcode=flags & 0x000F,
        dns_truncated=bool(flags & 0x0200),
        qdcount=qd, ancount=an,
        qname=qname, qtype=qtype,
        # Seulement quand le snaplen a coupe : un nom illisible dans un
        # message capture en entier (compression dans la question, message
        # malforme) n'est pas « coupe par la capture ».
        qname_partial=(_question_partielle(payload)
                       if (qd and qname is None and coupe) else None),
        answers=answers, answers_readable=lisible,
        capture_truncated=coupe,
    )


def reassemble_stream(segments: Iterable[tuple[int, bytes]]) -> tuple[bytes, bool]:
    """Recolle les octets d'un sens d'un flux TCP. Rend (octets, complet).

    `segments` : (numero de sequence, octets). Volontairement minimaliste - le
    DNS sur TCP tient presque toujours en un ou deux segments, et un
    reassembleur general serait un projet a lui seul. Les doublons de
    retransmission sont ecartes, et le PREMIER TROU arrete tout : rendre des
    octets non contigus fabriquerait un message qui n'a jamais existe.
    `complet` dit si l'on est alle jusqu'au bout sans trou."""
    par_seq = {}
    for seq, data in segments:
        if data and seq not in par_seq:
            par_seq[seq] = data
    if not par_seq:
        return b"", True
    ordonnes = sorted(par_seq.items())
    attendu = ordonnes[0][0]
    out = bytearray()
    for seq, data in ordonnes:
        if seq < attendu:                 # chevauchement : deja pris
            recouvre = attendu - seq
            if recouvre >= len(data):
                continue
            data = data[recouvre:]
            seq = attendu
        if seq != attendu:
            return bytes(out), False      # trou : on s'arrete et on le dit
        out += data
        attendu = seq + len(data)
    return bytes(out), True


def parse_dns_over_tcp(ts: float, src: str, dst: str, sport: int, dport: int,
                       stream: bytes, complet: bool = True) -> list[DnsMsg]:
    """Messages DNS d'un flux TCP/53 (RFC 1035 §4.2.2 : chaque message est
    precede de sa longueur sur deux octets).

    Un flux peut en porter plusieurs (pipelining, transfert de zone). Le
    dernier message incomplet est ignore plutot que devine."""
    out: list[DnsMsg] = []
    pos = 0
    while pos + 2 <= len(stream):
        (taille,) = struct.unpack_from("!H", stream, pos)
        pos += 2
        corps = stream[pos:pos + taille]
        pos += taille
        if len(corps) < _HDR_LEN:
            break
        msg = parse_dns_datagram(ts, src, dst, sport, dport, corps,
                                 declared_len=taille)
        if msg is not None:
            # Un flux tronque rend des octets manquants indiscernables d'une
            # reponse courte : on marque la troncature plutot que de laisser
            # croire que tout a ete lu.
            if not complet or len(corps) < taille:
                msg.capture_truncated = True
                msg.answers = []
                msg.answers_readable = False
            msg.over_tcp = True
            out.append(msg)
    return out


def messages_tcp_non_lus(segments: Iterable[tuple[int, int, bytes]],
                         garde: int) -> bool:
    """Estime, depuis la capture coupee, si elle a coupe un segment d'un sens
    d'un flux TCP/53 et qu'au moins un message DNS de ce sens que lirait la
    capture entiere n'a meme pas son en-tete lu : sa question, sa reponse ou sa panne n'entrent pas
    dans le rapport, et rien ne le disait (revue du 04/12/2026 : au snaplen
    par defaut de capture.sh, seul le premier echange d'une connexion etait
    lu, et rien du tout en IPv6 avec horodatages TCP).

    `segments` : (numero de sequence, longueur de charge annoncee par les
    en-tetes IP et TCP ou, pour un segment a longueur IP nulle que la
    capture a coupe, deduite de la longueur d'origine de sa trame
    (`pcap.TcpPkt.payload_len_trame`), octets captures), tous les segments
    de ce sens.
    `garde` : ce que le lecteur garde au plus d'un segment
    (`pcap.MAX_TCP_PAYLOAD_KEPT`) ; une charge raccourcie par le lecteur
    lui-meme n'est pas une coupe de la capture.

    La reference est ce que lirait la capture ENTIERE, rebatie depuis la
    coupee : la charge annoncee de chaque segment, bornee par la garde, en
    numeros de sequence ; un message n'y est lu que si ses 14 premiers
    octets (longueur et en-tete) y tiennent. Un trou de la coupee n'arrete
    l'etendue que dans deux cas : un saut de 2**31 ou plus (retour a zero
    des numeros, que `reassemble_stream` ne traite pas : l'entiere s'y
    arrete aussi), et la garde d'un segment qui peut etre plus long que
    `garde`, quand ce segment, prolonge jusqu'au segment suivant, le serait.
    Peut l'etre un segment qui l'annonce, ou qui ne parait pas coupe : un
    en-tete IP de longueur nulle (capture prise avant la segmentation TSO ou
    LSO, comme pktmon sur un serveur Windows) cache sa longueur ; quand
    l'enregistrement garde une longueur d'origine plus grande que ses
    octets, l'appelant en deduit la charge (rien ne suit la charge TCP dans
    une telle trame, prise avant la carte), et le segment se montre coupe ;
    sinon, sa charge annoncee devient les octets gardes. L'etendue
    va alors jusqu'a sa garde et s'arrete : s'il l'est, l'entiere n'en lit
    que `garde` octets, sauf si une reemission couvre la suite (vue de la
    coupee avec sa longueur, elle prolonge l'etendue ; cachee par la coupe,
    ou a longueur IP nulle sans longueur d'origine, elle ne la prolonge pas,
    et la suite n'est pas comptee). Un segment que la coupe montre coupe
    annonce la longueur que donnent ses en-tetes, et le trou qui le suit est
    franchi, comme les autres, sauf trou de garde (relecture 9) : la coupee ne distingue pas un paquet perdu par la
    capture, que l'entiere n'a pas non plus, d'un paquet que la coupe a
    prive de son en-tete TCP ou de la suite d'un segment a longueur IP nulle
    sans longueur d'origine, que l'entiere lit. S'y arreter taisait ces
    derniers ; la suite d'un sens apres une perte de la capture est donc
    comptee, bien que l'entiere ne la lise pas non plus. Ne comptent pas, en
    general : une coupe qui ne tombe que dans le dernier message, son
    en-tete lu (ce message est deja marque `capture_truncated`, et rien ne
    vient apres) ; ce qui suit un retour a zero des numeros ou la garde d'un
    segment, celle-ci supposee aussi pour un segment qui ne parait pas coupe
    et dont la longueur est vraie, quand des octets caches par la coupe le
    suivent et que les deux depassent `garde` octets (l'entiere lit alors ce
    qui suit, et ce n'est pas compte) ; un message qui annonce moins de 12
    octets (la lecture s'y arrete aussi sur une capture entiere). Ces regles
    rebatissent l'entiere depuis la coupee, qui ne montre pas tout : une
    perte, une reemission, un paquet que la coupe cache ou un segment a
    longueur IP nulle sans longueur d'origine peuvent les tromper dans les
    deux sens ; un sens dont aucun segment ne se montre coupe n'est jamais
    compte, meme quand la coupe a raccourci de tels segments (forme 8 du
    README). Elle ne recoit ni les drapeaux, ni les fragments, ni la
    longueur IP elle-meme : TCP Fast Open accepte, un segment fragmente, un
    paquet mal forme ou un fichier tronque la trompent aussi. La lecture
    rejouee ici est celle de `reassemble_stream` puis
    `parse_dns_over_tcp`, sur les memes octets."""
    lisibles = []         # (debut, fin, garde possible) lus par l'entiere, par segment
    coupe = False
    captures = []
    for seq, annonce, octets in segments:
        if annonce <= 0:
            continue
        lisible = min(annonce, garde)
        # La garde peut arreter l'entiere dans ce segment s'il annonce plus
        # que `garde`, ou s'il ne parait pas coupe (longueur IP nulle possible).
        lisibles.append((seq, seq + lisible, annonce > garde or len(octets) >= annonce))
        if len(octets) < lisible:
            coupe = True
        if octets:
            captures.append((seq, octets))
    if not coupe:
        return False
    # Etendue que la capture entiere lirait depuis le debut du flux. A debut
    # et fin egaux, une copie montree coupee passe d'abord : sa longueur vaut
    # pour l'autre.
    lisibles.sort()
    debut, fin, garde_possible = lisibles[0]
    depart = debut        # debut du segment qui finit a `fin`
    for d, f, g in lisibles[1:]:
        if d > fin:       # trou dans la coupee
            if d - fin >= 2 ** 31:
                break     # retour a zero des numeros : l'entiere s'arrete la aussi
            if garde_possible and d - depart > garde:
                # Trou de garde : l'entiere ne lit que `garde` octets du segment.
                fin = max(fin, depart + garde)
                break
        if f > fin:
            fin, depart, garde_possible = f, d, g
    entete = 2 + _HDR_LEN
    if not captures or min(seq for seq, _ in captures) != debut:
        # Le debut du flux n'a laisse aucun octet : perdu si la capture
        # entiere en lirait au moins un en-tete.
        return fin - debut >= entete
    flux, _complet = reassemble_stream(captures)
    pos = fin_lue = 0
    while pos + 2 <= len(flux):
        (taille,) = struct.unpack_from("!H", flux, pos)
        if taille < _HDR_LEN:
            return False  # message invalide : la lecture s'arrete la, coupe ou pas
        if pos + entete > len(flux):
            break         # en-tete coupe : parse_dns_over_tcp s'arrete la
        fin_lue = pos = pos + 2 + taille
    # Le message suivant commence a fin_lue : la capture entiere en lirait
    # l'en-tete s'il tient dans son etendue.
    return fin - debut >= fin_lue + entete


@dataclass
class DnsResolution:
    """Toutes les tentatives d'un client pour resoudre UN nom, et l'issue."""

    client: str
    qname: str
    qtype: Optional[int]
    attempts: list[DnsMsg] = field(default_factory=list)
    response: Optional[DnsMsg] = None
    resolvers: list[str] = field(default_factory=list)
    # Vrai quand le nom affiche n'est qu'un debut (question coupee par le
    # snaplen) : la resolution a ete appariee par identifiant de transaction.
    qname_truncated: bool = False
    # Vrai quand la capture se termine sans qu'aucune reponse ne soit arrivee :
    # la duree observee est alors une BORNE INFERIEURE, pas une mesure.
    capture_ends_first: bool = False
    # TENTE et ABOUTI sont deux choses differentes, et les confondre annulait
    # la regle : au lab (15/08), dig a bien rejoue sa question en TCP/53 apres
    # un TC=1, mais le pare-feu simule a jete les SYN. Le repli etait donc
    # visible ET mort. Compter « tente » comme « resolu » faisait taire le
    # verdict exactement dans le cas qu'il existe pour attraper.
    tcp_retry_seen: bool = False
    tcp_retry_ok: bool = False

    @property
    def t_first(self) -> float:
        return self.attempts[0].ts if self.attempts else 0.0

    @property
    def t_last_attempt(self) -> float:
        return self.attempts[-1].ts if self.attempts else 0.0


# Marqueur de cle pour une question dont le nom est illisible. Un octet nul
# ne peut pas figurer dans un nom DNS lu : aucune collision possible.
_NOM_COUPE = "\x00coupe"


def _cle(msg: DnsMsg) -> Optional[tuple]:
    """Identifie la resolution a laquelle un message appartient. Le client est
    l'emetteur de la question ; sur une reponse, c'est le destinataire."""
    client = msg.dst if msg.is_response else msg.src
    if msg.qname is None:
        # Question annoncee mais illisible : le snaplen a coupe le nom (c'est
        # le cas de tout nom de plus de 34 caracteres avec le snaplen par
        # defaut de capture.sh). L'en-tete DNS (identifiant de transaction,
        # code de reponse) et l'en-tete UDP (ports) survivent, eux, a toutes
        # les troncatures : la resolution se range sous le debut lu du nom,
        # et la reponse y retrouve sa question par (port du client,
        # identifiant). Avant, ces messages n'allaient nulle part, l'etage
        # UDP jugeait l'echange a leur place et un SERVFAIL sortait « echange
        # UDP sans erreur », code retour 0 (revue du 03/12/2026).
        if not msg.qdcount:
            return None                   # reponse sans question (RFC 8906)
        if msg.qname_partial is None:
            return None                   # illisible sans coupure : malforme
        # Deux noms differents poses depuis le meme socket avec le meme
        # identifiant (vers deux resolveurs) restent ainsi deux resolutions.
        # Le type, lui, est hors capture : A et AAAA du meme nom partagent
        # cette cle, build_resolutions les separe par l'identifiant.
        return (client, _NOM_COUPE + msg.qname_partial.lower())
    # Nom entier, type coupe : le type vaut None, et A et AAAA du meme nom
    # partagent cette cle ; build_resolutions les separe par l'identifiant.
    return (client, msg.qname.lower(), msg.qtype)


def _debut(nom: str) -> str:
    """Le debut lu d'un nom coupe (sans ses points de suspension)."""
    return nom[:-3] if nom.endswith("...") else nom


def _noms_compatibles(a: str, b: str) -> bool:
    """Deux lectures du MEME nom. Une lecture coupee (elle finit par « ... »)
    ne donne que le debut du nom : l'autre lecture doit commencer pareil. Un
    nom lu jusqu'au bout, lui, n'est le debut de rien : `api.prod.example`
    n'est pas `api.prod.example.backend...`, et la reponse a l'un ne ferme
    pas la question de l'autre."""
    coupe_a, coupe_b = a.endswith("..."), b.endswith("...")
    x, y = _clean(_debut(a)).lower(), _clean(_debut(b)).lower()
    if coupe_a and coupe_b:
        return x.startswith(y) or y.startswith(x)
    if coupe_a:
        return y.startswith(x)
    if coupe_b:
        return x.startswith(y)
    return x == y


def _meme_nom(a: "DnsResolution", b: "DnsResolution") -> bool:
    if not (a.qname_truncated or b.qname_truncated):
        return a.qname.lower() == b.qname.lower()
    return _noms_compatibles(a.qname, b.qname)


def build_resolutions(msgs: Iterable[DnsMsg], capture_end: Optional[float] = None,
                      tcp53: Optional[Iterable[tuple]] = None,
                      orphelines: Optional[list] = None,
                      ) -> list[DnsResolution]:
    """Regroupe les messages en resolutions, dans l'ordre du temps.

    `tcp53` : les flux TCP vers le port 53 observes, sous la forme
    (ts_debut, client, serveur, etabli). Ils servent a repondre a UNE
    question, mais elle est decisive : quand un serveur repond TC=1 (« ma
    reponse ne tient pas dans un datagramme »), le client DOIT rejouer la
    question en TCP. Si ce repli echoue, la resolution est morte la - et la
    cause est presque toujours un pare-feu qui autorise UDP/53 en oubliant
    TCP/53.

    Le quatrieme element dit si la connexion s'est ETABLIE. Sans lui, des SYN
    restes sans reponse passaient pour un repli reussi.
    """
    ordered = sorted(msgs, key=lambda m: m.ts)
    resolutions: list[DnsResolution] = []
    # PLUSIEURS resolutions peuvent etre ouvertes pour la meme cle : deux
    # process du meme hote qui demandent le meme nom au meme moment sont deux
    # resolutions, pas une reemission (backlog 0.8.1). La liste garde l'ordre
    # d'ouverture ; une resolution repondue en est RETIREE (plus rien ne peut
    # la recruter), une resolution hors fenetre y reste mais ne recrute plus.
    ouvertes: dict[tuple, list[DnsResolution]] = {}
    # (client, port du client, txid) -> resolutions. Ne sert qu'a un cas : la
    # question et sa reponse n'ont pas ete coupees au meme endroit, l'une
    # porte un nom ou un type que l'autre n'a pas, et leurs cles different.
    # Une sous-interface VLAN suffit : `-i any -s 96` montre la question sans
    # tag et la reponse avec, a quatre octets d'ecart.
    par_socket: dict[tuple, list[DnsResolution]] = {}

    for m in ordered:
        k = _cle(m)
        if k is None:
            # Question illisible (tronquee des le nom) : on ne peut la
            # rattacher a rien sans risquer de melanger deux resolutions.
            if orphelines is not None:
                orphelines.append(m)
            continue
        candidates = ouvertes.get(k, [])
        if m.is_response:
            # La reponse porte le txid et vise le port du socket qui a pose
            # la question : quand plusieurs resolutions du meme nom sont
            # ouvertes, ce couple designe LA bonne. Les douze premiers octets
            # (donc le txid) et l'en-tete UDP (donc le port) survivent a
            # toutes les troncatures : l'appariement exact est toujours
            # possible quand la question l'est aussi.
            res = next((c for c in reversed(candidates)
                        if c.response is None and any(
                            a.txid == m.txid and a.sport == m.dport
                            for a in c.attempts)), None)
            if res is None:
                # Meme socket, meme txid, et deux lectures du meme nom dont
                # l'une n'a pas le type : c'est la reponse a cette question.
                # Une lecture coupee dans le nom n'a pas de type non plus, et
                # son debut doit commencer l'autre lecture. Deux noms lus en
                # entier et differents ne s'apparient jamais par ce chemin, ni
                # deux types lus.
                # Ce chemin ne rattache la reponse que si UNE seule resolution
                # de ce socket et de ce txid lui est compatible, repondue ou
                # non. Deux resolutions compatibles (A et AAAA posees avec le
                # meme txid, ou une question repondue puis reposee telle
                # quelle) : rien ne dit laquelle la reponse ferme, et une
                # reponse recue deux fois fermerait l'autre, au risque de
                # rendre saine une resolution en panne (un SERVFAIL perdu,
                # relecture du 04/12/2026). La reponse reste alors orpheline.
                # Une resolution deja repondue dont le type, lu sur la
                # question ou appris de sa reponse, est celui de la reponse
                # compte parmi les compatibles : c'est elle que vise un double
                # de sa reponse. Sans elle, le double d'une reponse A fermait
                # la question AAAA posee ensuite sur ce socket avec ce txid,
                # quand la coupe en avait pris le type (etiquette VLAN sur les
                # questions, balayage du 04/12/2026). Une resolution ouverte
                # de ce type aurait deja pris la reponse par l'appariement
                # exact : ce cas ne fait que rendre le chemin plus prudent.
                nom_m = m.qname or m.qname_partial
                compatibles = [c for c in par_socket.get((k[0], m.dport, m.txid), [])
                               if nom_m is not None
                               and (c.qtype is None or m.qtype is None
                                    or c.qtype == m.qtype)
                               and _noms_compatibles(c.qname, nom_m)]
                res = (compatibles[0] if len(compatibles) == 1
                       and compatibles[0].response is None else None)
                if res is not None:
                    candidates = ouvertes.get(_cle(res.attempts[0]), [])
                    if m.qname is not None:
                        # La reponse donne le nom entier : la resolution le
                        # prend, et le type quand la reponse le porte. Un type
                        # deja lu sur la question reste.
                        res.qname = m.qname
                        if m.qtype is not None:
                            res.qtype = m.qtype
                        res.qname_truncated = False
            # PAS de repli « la plus recente ouverte » : quand la question a
            # ete vue, l'appariement exact reussit toujours (txid et port
            # survivent a toutes les troncatures) ; quand elle ne l'a pas
            # ete, coller la reponse a une resolution nee d'une AUTRE
            # question preterait sa latence a la mauvaise. Le cas concret :
            # une reponse DUPLIQUEE (port-miroir, dup de capture) arrivait
            # apres que sa resolution a ete fermee, et le repli l'offrait a
            # une resolution concurrente encore ouverte du meme nom.
            if res is None:
                # Reponse sans question observee (capture demarree trop tard,
                # reponse arrivee au-dela du regroupement, echo de question
                # absent comme le permet RFC 8906) : elle ne prouve aucune
                # latence, on ne fabrique pas de resolution autour d'elle.
                #
                # Mais on la COMPTE : sans cela, une resolution pouvait sortir
                # « le serveur DNS ne repond pas », RESEAU confiance haute,
                # alors que la reponse du serveur etait dans la capture, lue
                # et jetee en silence (revue du 16/08/2026).
                if orphelines is not None:
                    orphelines.append(m)
                continue
            res.response = m
            if m.src not in res.resolvers:
                res.resolvers.append(m.src)
            # La resolution repondue quitte la liste des ouvertes : tous les
            # scans exigent `response is None`, la garder ne ferait que les
            # allonger - et sur une capture-flood du meme nom, les allonger
            # quadratiquement.
            if res in candidates:
                candidates.remove(res)
            continue
        # Question : reemission d'une resolution ouverte, ou nouvelle
        # resolution. Trois liens font la reemission - meme socket, meme
        # txid, ou un ecart compatible avec un timeout de resolveur. Une
        # question qui n'en a AUCUN (autre socket, autre txid, quelques
        # millisecondes d'ecart) est une resolution concurrente.
        #
        if m.qname is not None and m.qtype is not None:
            res = next((c for c in reversed(candidates)
                        if c.response is None
                        and m.ts - c.t_last_attempt <= NEW_RESOLUTION_GAP_S
                        and (any(a.sport == m.sport or a.txid == m.txid
                                 for a in c.attempts)
                             or m.ts - c.t_last_attempt >= CONCURRENT_GAP_S)),
                       None)
        elif m.qname is not None:
            # Nom entier, type coupe : la coupe tombe sur l'octet nul qui finit
            # le nom ou dans les deux octets du type (`tcpdump -s 96`, noms de
            # 13 ou 14 caracteres en IPv6 sous `-i any`). La cle porte le nom
            # mais pas le type : A et AAAA du meme nom s'y rangent ensemble.
            # Le socket ne les separe pas, getaddrinfo pose les deux sur le
            # meme a quelques microsecondes ; le prendre pour un lien faisait
            # de deux resolutions saines une « reponse apres reemission »,
            # RESEAU, code retour 1 (revue du 04/12/2026). L'identifiant, lui,
            # les separe :
            # - meme txid : la meme question rejouee, vers le meme serveur ou
            #   le suivant, quel que soit l'ecart ;
            # - sinon l'ecart d'un timeout, comme en capture entiere, sauf si
            #   ce socket et ce txid ont deja servi : la question a ete
            #   repondue et reposee telle quelle, c'est une resolution neuve.
            recentes = [c for c in reversed(candidates)
                        if c.response is None
                        and m.ts - c.t_last_attempt <= NEW_RESOLUTION_GAP_S]
            res = next((c for c in recentes
                        if any(a.txid == m.txid for a in c.attempts)), None)
            if res is None and not par_socket.get((k[0], m.sport, m.txid)):
                res = next((c for c in recentes
                            if m.ts - c.t_last_attempt >= CONCURRENT_GAP_S), None)
        else:
            # Nom coupe : la cle ne porte que le DEBUT du nom, et pas le type.
            # Deux questions rangees ici peuvent donc etre deux noms
            # differents (domaines de recherche, noms de service longs) ou A
            # et AAAA du meme nom, que getaddrinfo pose sur le meme socket a
            # quelques microsecondes. L'ecart d'un timeout ne suffit plus a
            # faire une reemission, ni le socket seul :
            # - meme socket ET meme txid : c'est le meme paquet renvoye ;
            # - sinon, l'ecart d'un timeout ET un lien (socket ou txid).
            # Une question deja repondue et reposee telle quelle (glibc
            # renvoie A et AAAA quand une seule des deux reponses manque)
            # ouvre une resolution neuve, comme en capture entiere.
            recentes = [c for c in reversed(candidates)
                        if c.response is None
                        and m.ts - c.t_last_attempt <= NEW_RESOLUTION_GAP_S]
            res = next((c for c in recentes
                        if any(a.sport == m.sport and a.txid == m.txid
                               for a in c.attempts)), None)
            if res is None and not par_socket.get((k[0], m.sport, m.txid)):
                res = next((c for c in recentes
                            if m.ts - c.t_last_attempt >= CONCURRENT_GAP_S
                            and any(a.sport == m.sport or a.txid == m.txid
                                    for a in c.attempts)), None)
        if res is None:
            res = DnsResolution(client=k[0],
                                qname=m.qname or m.qname_partial or "...",
                                qtype=m.qtype,
                                qname_truncated=m.qname is None)
            ouvertes.setdefault(k, []).append(res)
            resolutions.append(res)
        res.attempts.append(m)
        vus = par_socket.setdefault((k[0], m.sport, m.txid), [])
        if res not in vus:
            vus.append(res)
        if m.dst not in res.resolvers:
            res.resolvers.append(m.dst)

    tcp53 = list(tcp53 or [])
    for res in resolutions:
        if res.response is None:
            res.capture_ends_first = (
                capture_end is not None
                and capture_end - res.t_last_attempt <= CAPTURE_TAIL_S)
        if res.response is not None and res.response.dns_truncated:
            # Le repli doit suivre la reponse tronquee, pas la preceder.
            candidats = [t for t in tcp53
                         if t[0] >= res.response.ts - 1.0 and t[1] == res.client
                         and t[2] in res.resolvers]
            res.tcp_retry_seen = bool(candidats)
            # Une connexion TCP etablie prouve que le repli a pu commencer ;
            # une REPONSE DNS lue sur ce TCP prouve qu'il a abouti. La seconde
            # preuve est meilleure et prime quand elle existe : une session
            # etablie peut tres bien se faire couper avant la reponse.
            # Le repli doit venir du MEME client et du MEME resolveur. Sans
            # ces deux filtres - presents deux lignes plus haut pour
            # `tcp_retry_seen`, absents ici - n'importe quelle reussite TCP/53
            # ailleurs dans la capture effacait l'echec constate ici : un
            # client qui bascule sur son second nameserver, ou une capture de
            # port-miroir ou un autre hote reussit son repli, suffisaient a
            # faire disparaitre le verdict phare du module. Le qtype est
            # volontairement ignore (getaddrinfo emet A et AAAA pour le meme
            # nom, et un repli TCP reussi sur l'un vaut pour l'autre).
            reponse_tcp = any(
                autre.response is not None and autre.response.over_tcp
                and _meme_nom(autre, res)
                and autre.client == res.client
                and autre.response.src in res.resolvers
                and autre.response.ts >= res.response.ts
                for autre in resolutions if autre is not res)
            res.tcp_retry_ok = reponse_tcp or any(
                len(t) > 3 and t[3] for t in candidats)
    return resolutions


@dataclass
class DnsSignals:
    """Contrat entre l'etage DNS et les regles. Meme discipline que
    FlowSignals : ces noms sont des IDENTIFIANTS, ils apparaissent dans les
    fichiers `--rules` des utilisateurs."""

    qname: str = ""
    qtype: str = ""
    client: str = ""
    resolver: str = ""
    resolvers_tried: int = 0
    attempts: int = 0
    answered: bool = False
    latency_ms: Optional[float] = None
    t_first: float = 0.0
    # Duree observee : jusqu'a la reponse, ou jusqu'a la fin de la capture.
    observed_ms: float = 0.0
    # Vrai quand la capture s'arrete avant toute reponse : observed_ms est
    # alors un minimum, et aucune regle ne doit le presenter autrement.
    capture_ends_first: bool = False
    rcode: Optional[int] = None
    rcode_name: str = ""
    dns_truncated: bool = False
    tcp_retry_seen: bool = False
    tcp_retry_ok: bool = False
    capture_truncated: bool = False
    # mDNS : meme format, mais une question multicast sans reponse y est
    # normale. Les regles qui accusent s'en servent pour s'abstenir.
    is_mdns: bool = False
    answers_readable: bool = False
    answers_count: int = 0
    answers_str: str = ""
    # Le nom affiche est un debut de nom (snaplen) : `qname` finit par « ... »
    # et `qtype` vaut « ? ». `qtype` vaut aussi « ? » quand le nom est entier
    # et que la capture n'a coupe que le type.
    qname_truncated: bool = False

    def as_dict(self) -> dict:
        return asdict(self)


def compute_dns_signals(res: DnsResolution,
                        capture_end: Optional[float] = None) -> DnsSignals:
    rep = res.response
    latence = None
    if rep is not None and res.attempts:
        # Mesuree depuis la PREMIERE tentative : c'est le temps que
        # l'application a reellement attendu. Le mesurer depuis la derniere
        # reemission afficherait 40 ms la ou l'utilisateur en a subi 2400.
        latence = (rep.ts - res.t_first) * 1000.0
    if rep is not None:
        observe = latence or 0.0
    elif capture_end is not None:
        observe = max(0.0, (capture_end - res.t_first) * 1000.0)
    else:
        observe = max(0.0, (res.t_last_attempt - res.t_first) * 1000.0)
    tronque = any(m.capture_truncated for m in res.attempts) or (
        rep is not None and rep.capture_truncated)
    return DnsSignals(
        qname=res.qname,
        # Type inconnu parce que la capture l'a coupe (avec le nom, ou seul) :
        # « ? », pas une chaine vide qui ne dit rien. Un nom coupe vient
        # toujours d'un message coupe, donc `tronque` couvre les deux cas.
        qtype=qtype_name(res.qtype) or ("?" if tronque else ""),
        qname_truncated=res.qname_truncated,
        client=res.client,
        # Celui qui a REPONDU, pas le premier interroge. Toutes les regles se
        # servent de ce champ pour DESIGNER un responsable (« {resolver}
        # repond SERVFAIL », « {resolver} refuse »), et un client a
        # generalement deux nameservers : quand le premier se tait et que le
        # second repond une erreur, la version precedente accusait le premier,
        # c'est-a-dire la machine qui n'avait rien dit. Le premier interroge
        # ne sert de repli que faute de reponse (revue du 15/08/2026).
        resolver=(rep.src if rep is not None
                  else (res.resolvers[0] if res.resolvers else "")),
        resolvers_tried=len(res.resolvers),
        attempts=len(res.attempts),
        answered=rep is not None,
        latency_ms=latence,
        t_first=res.t_first,
        observed_ms=observe,
        capture_ends_first=res.capture_ends_first,
        rcode=rep.rcode if rep is not None else None,
        rcode_name=rcode_name(rep.rcode) if rep is not None else "",
        dns_truncated=bool(rep is not None and rep.dns_truncated),
        tcp_retry_seen=res.tcp_retry_seen,
        tcp_retry_ok=res.tcp_retry_ok,
        capture_truncated=tronque,
        is_mdns=any(m.sport == MDNS_PORT or m.dport == MDNS_PORT
                    for m in res.attempts) or bool(
            rep is not None and (rep.sport == MDNS_PORT
                                 or rep.dport == MDNS_PORT)),
        answers_readable=bool(rep is not None and rep.answers_readable),
        answers_count=len(rep.answers) if rep is not None else 0,
        answers_str=", ".join(rep.answers) if rep is not None else "",
    )


@dataclass
class FlowDnsLink:
    """Ce qu'une resolution apprend a propos d'un flux TCP."""

    qname: str
    answered_at: float
    latency_ms: Optional[float]
    lag_s: float
    # Vrai quand la resolution precede IMMEDIATEMENT la connexion : son delai
    # fait alors partie du temps que l'utilisateur a subi. Faux quand le nom
    # ne sert qu'a nommer l'hote (resolution plus ancienne, cache) - auquel
    # cas afficher « precede de 240 s » suggererait un lien de cause qui
    # n'existe pas.
    explains_delay: bool


# Delai maximal entre la reponse DNS et le premier paquet du flux pour que le
# temps de resolution compte dans le temps percu. Un connect() suit
# getaddrinfo() de quelques millisecondes ; deux secondes laissent la place a
# du travail applicatif entre les deux sans jamais rattacher une resolution
# qui n'a servi qu'a remplir un cache.
DELAY_ATTRIBUTION_WINDOW_S = 2.0

# Au-dela, on ne nomme meme plus : un enregistrement A expire (TTL usuel de
# 300 s) a pu changer d'adresse, et coller l'ancien nom a une IP recyclee
# serait une affirmation fausse presentee comme une aide a la lecture.
NAMING_WINDOW_S = 300.0


def link_flows(resolutions: Iterable[DnsResolution],
               flows: Iterable[tuple],
               ) -> dict[int, FlowDnsLink]:
    """Rattache chaque flux TCP au nom qui l'a produit.

    `flows` : (index du flux, adresse du serveur, horodatage du 1er paquet,
    adresse du CLIENT). Volontairement des primitifs et non des FlowSignals :
    ce module est lu par pcap.py, et l'importer creerait un cycle.

    Le client est INDISPENSABLE : c'est lui qui distingue « cette machine a
    attendu la resolution » de « une autre machine l'a resolue, celle-ci
    l'avait en cache ». Sans lui, le rapport attribuait a un hote le delai
    subi par un autre."""
    par_adresse = resolved_addresses(resolutions)
    detail = {(r.response.ts, r.qname, r.client): r for r in resolutions
              if r.response is not None}
    out: dict[int, FlowDnsLink] = {}
    for entree in flows:
        index, serveur, t_first = entree[0], entree[1], entree[2]
        client = entree[3] if len(entree) > 3 else None
        candidats = [(ts, nom, cli) for ts, nom, cli in par_adresse.get(serveur, [])
                     if ts <= t_first and t_first - ts <= NAMING_WINDOW_S
                     and (client is None or cli == client)]
        if not candidats:
            continue
        # La plus RECENTE anterieure au flux : si le nom a ete resolu deux
        # fois, c'est la derniere reponse qui a fourni l'adresse utilisee.
        ts, nom, cli = max(candidats, key=lambda c: c[0])
        res = detail.get((ts, nom, cli))
        lat = None
        if res is not None and res.attempts:
            lat = (res.response.ts - res.t_first) * 1000.0
        lag = t_first - ts
        out[index] = FlowDnsLink(
            qname=nom, answered_at=ts, latency_ms=lat, lag_s=lag,
            explains_delay=lag <= DELAY_ATTRIBUTION_WINDOW_S)
    return out


def resolved_addresses(resolutions: Iterable[DnsResolution],
                       ) -> dict[str, list[tuple[float, str, str]]]:
    """adresse -> [(ts de la reponse, nom, CLIENT qui a resolu)].

    Une adresse peut porter plusieurs noms (hebergement mutualise, VIP) et un
    nom changer d'adresse pendant la capture : on garde TOUT, horodate, et
    c'est l'appelant qui choisit.

    Le CLIENT fait partie du triplet depuis la revue du 15/08/2026. Sans lui,
    une capture multi-hotes - port-miroir, capture cote serveur, c'est-a-dire
    le cas courant - attachait la resolution lente d'une machine au flux TCP
    d'une AUTRE, en affirmant « precede de 2400 ms de resolution ». Le second
    hote avait le nom en cache et n'avait rien attendu."""
    out: dict[str, list[tuple[float, str, str]]] = {}
    for res in resolutions:
        rep = res.response
        if rep is None or not rep.answers_readable:
            continue
        for adresse in rep.answers:
            out.setdefault(adresse, []).append((rep.ts, res.qname, res.client))
    return out
