"""Correlation entre changements d'infra et verdicts TCP, DNS et UDP.

La timeline (timeline.py) repond « qu'est-ce qui a change dans l'infra ». Ce
module repond la question suivante, celle que l'admin se pose vraiment :
« lequel de ces changements concerne cette transaction en panne ? »

CE QU'IL FAIT ET CE QU'IL NE FAIT PAS
-------------------------------------
Il RANGE des suspects par pertinence. Il ne conclut JAMAIS a la causalite, et
le vocabulaire du rapport doit rester celui du soupcon. Deux raisons :

  1. La coincidence temporelle n'est pas la causalite. Sur une infra vivante,
     un changement precede a peu pres toujours un incident.
  2. On ne connait pas l'instant exact de l'anomalie. FlowSignals porte
     t_first (premier paquet du flux) et duration_s, pas l'horodatage du RST
     ou de la retransmission. Un changement « pendant » le flux peut donc
     etre exactement la cause d'un RST en pleine session — ou n'avoir aucun
     rapport. On le signale, on ne tranche pas.

On CLASSE, on ne FILTRE pas : un changement dont la categorie ne « colle » pas
au verdict reste affiche, simplement plus bas. Ecarter un changement parce
qu'il ne correspond pas a la theorie du moment serait exactement la faute que
cet outil existe pour eviter.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Optional

from .burst import BurstEvent
from .i18n import DEFAULT_LANG, t
from .rules.engine import DnsVerdict, FlowVerdict, Match, UdpVerdict
from .timeline import CHANGE_CATEGORIES, Timeline, TimelineEvent

# Fenetre au-dela de laquelle un changement anterieur n'est plus rattache a un
# flux precis. Alignee sur le seuil deja utilise par le rapport pour marquer
# « precede l'incident » (report.py) : un seul seuil dans l'outil, pas deux
# qui divergeraient.
STRONG_WINDOW_S = 300.0

# Combien de suspects au plus par flux. Au-dela, le panneau de verdict devient
# une liste de logs et noie ce qu'il devait mettre en avant ; la section
# globale de la timeline reste la pour tout voir.
MAX_SUSPECTS_PER_FLOW = 3

# Categories qui peuvent devenir SUSPECTES pour un flux. Sur-ensemble strict de
# CHANGE_CATEGORIES, et les deux ensembles doivent le rester : une rafale de
# journaux n'est PAS un changement d'infra (rien n'a change, une application
# s'est mise a hurler), donc elle n'a rien a faire dans Timeline.changes(), qui
# repond a « qu'est-ce qui a change ». Elle a en revanche tout a faire ici :
# c'est exactement l'observation que l'admin cherche quand un serveur tombe
# apres une operation planifiee et que tout le monde accuse l'operation.
# « scan » entre ici pour la meme raison et avec la meme reserve : une fenetre
# de balayage n'est pas un changement d'infra, mais c'est le suspect que tout le
# monde designe en premier quand un serveur tombe. L'afficher AVEC sa fenetre
# exacte est la seule facon de le dedouaner quand il est hors de cause.
SUSPECT_CATEGORIES = CHANGE_CATEGORIES | {"burst", "scan"}

# Affinite categorie de changement <-> verdict : quel type de changement peut
# PLAUSIBLEMENT produire ce type de panne. Sert uniquement a classer, jamais a
# exclure. Chaque ligne encode un raisonnement d'expert, pas une statistique.
_AFFINITY: dict[str, set[str]] = {
    # Paquets perdus, SYN sans reponse, ICMP de rejet : un changement de lien,
    # d'adressage ou de regle de filtrage est le suspect naturel. Un hote qui
    # redemarre explique aussi un SYN sans reponse.
    #
    # PAS de "burst" ici, et c'est le coeur de la fonctionnalite : une
    # application qui hurle dans son journal ne fait pas perdre des paquets sur
    # le chemin. Lui donner une affinite RESEAU la ferait remonter en tete du
    # panneau exactement quand elle est hors de cause, et l'outil existe pour
    # eviter ce genre d'accusation. Elle reste affichee, plus bas : on classe,
    # on ne filtre pas.
    #
    # "scan" en revanche EST plausible ici, et c'est le seul endroit ou une
    # observation de la capture peut expliquer une panne de transport : des
    # centaines de SYN font saturer une table de conntrack ou declencher un
    # blocage automatique cote firewall, et le SYN sans reponse qui suit
    # ressemble alors trait pour trait a une perte reseau.
    "RESEAU": {"network", "change", "reboot", "scan"},
    # Rien n'ecoute sur le port, ou reponse applicative lente : un service qui
    # vient de tomber/redemarrer, un paquet mis a jour, un hote pas encore
    # remonte. Une rafale de journaux est le meme process vu par l'autre bout :
    # une application partie en boucle d'erreur ne repond plus a temps.
    # Le scan y figure aussi : un balayage ouvre des centaines de sockets sur
    # le service et epuise son pool de connexions, ce qui se lit comme une
    # application lente. Il reste un SUSPECT, pas une cause — c'est justement
    # la confusion que le rapport doit permettre de trancher.
    "APP": {"service", "change", "reboot", "burst", "scan"},
    # L'application ne lit plus sa socket (zero window) : bascule sur batterie
    # (CPU bride), service en difficulte, changement de configuration. Une
    # rafale sature le disque, le collecteur ou le CPU : c'est le mecanisme
    # classique par lequel un journal emballe met une machine a genoux.
    "OS": {"power", "service", "change", "burst"},
    "HOTE": {"power", "service", "change", "burst"},
    # AMBIGU l'est par construction : afficher une affinite donnerait une
    # fausse impression de piste. Aucune categorie privilegiee.
    "AMBIGU": set(),
}


@dataclass
class Suspect:
    """Un evenement rattache a une transaction, avec de quoi le juger."""

    event: TimelineEvent
    # Ecart signe au debut de la transaction : positif avant, negatif pendant.
    delay_s: float
    # La categorie du changement peut-elle plausiblement produire ce verdict ?
    affinity: bool

    @property
    def during_flow(self) -> bool:
        return self.delay_s < 0

    def describe(self, lang: str = DEFAULT_LANG, *, transaction: bool = False) -> str:
        """Une ligne pour le rapport. Sur un horodatage sans fuseau fiable
        (RFC3164 sans --syslog-tz), pas de precision a la seconde : afficher
        un chiffre qu'on n'a pas serait mentir.

        Une rafale porte en plus son volume et sa duree : « rafale » ne veut
        pas dire la meme chose a 250 et a 9000 lignes, et sans ces deux
        chiffres l'admin doit aller relire le message brut pour juger.
        """
        rafale = isinstance(self.event, BurstEvent)
        ecart = abs(self.delay_s)
        if self.event.tz_known:
            quand = t("correlate.seconds", lang, n=ecart)
        else:
            quand = t("correlate.minutes_approx", lang,
                      n=max(1, round(ecart / 60)))
        # Pour une rafale, on nomme l'instant de reference : elle a une duree
        # propre, donc « avant le flux » tout court laisserait croire que la
        # rafale entiere precede le flux alors que seul son DEBUT est date.
        if transaction:
            position = t("correlate.during_transaction" if self.during_flow
                         else "correlate.before_transaction", lang)
        elif self.during_flow:
            position = t("correlate.during_flow", lang)
        else:
            position = t("correlate.before_first_packet" if rafale
                         else "correlate.before_flow", lang)
        ligne = f"{quand} {position}"
        if not rafale:
            return ligne
        b = self.event
        assert isinstance(b, BurstEvent)          # garanti par `rafale`
        return t("correlate.burst_evidence", lang, program=b.ident,
                 host=b.host, lines=b.lines, span=max(0.0, b.end - b.ts),
                 when=ligne)


def _suspects_for_transaction(t_first: float, t_end: float, primary: Optional[Match],
                             timeline: Optional[Timeline], window_s: float,
                             limit: int) -> list[Suspect]:
    """Classe les evenements dans [t_first - window_s, t_end], bornes incluses."""
    if timeline is None or primary is None or primary.verdict == "RAS":
        return []

    # L'epoch 0 est un debut valide (pcap synthetique ou anonymise).
    plausibles = _AFFINITY.get(primary.verdict, set())

    out: list[Suspect] = []
    for e in timeline.events:
        if e.category not in SUSPECT_CATEGORIES:
            continue
        if not (t_first - window_s <= e.ts <= t_end):
            continue
        out.append(Suspect(event=e, delay_s=t_first - e.ts,
                           affinity=e.category in plausibles))

    # Affinite decroissante, puis le plus proche du debut de la transaction.
    out.sort(key=lambda s: (not s.affinity, abs(s.delay_s)))
    return out[:limit]


def suspects_for(fv: FlowVerdict | DnsVerdict | UdpVerdict, timeline: Timeline,
                 window_s: float = STRONG_WINDOW_S,
                 limit: int = MAX_SUSPECTS_PER_FLOW) -> list[Suspect]:
    """Evenements a verifier, du plus pertinent au moins."""
    if isinstance(fv, DnsVerdict):
        return suspects_for_dns(fv, timeline, window_s, limit)
    if isinstance(fv, UdpVerdict):
        return suspects_for_udp(fv, timeline, window_s, limit)
    s = fv.signals
    return _suspects_for_transaction(s.t_first, s.t_first + max(0.0, s.duration_s),
                                    fv.primary, timeline, window_s, limit)


def suspects_for_dns(dv: DnsVerdict, timeline: Optional[Timeline],
                     window_s: float = STRONG_WINDOW_S,
                     limit: int = MAX_SUSPECTS_PER_FLOW) -> list[Suspect]:
    """Une resolution muette se termine a sa derniere tentative observee."""
    s = dv.signals
    if s.tcp_ts_inherited:
        return []
    if s.answered:
        end = s.t_first + s.observed_ms / 1000
    else:
        # Un appelant qui ne fournit que les signaux ne donne pas les dates
        # des reemissions. La premiere question reste la seule borne certaine.
        end = dv.t_last_attempt if dv.t_last_attempt is not None else s.t_first
    return _suspects_for_transaction(s.t_first, end, dv.primary, timeline, window_s, limit)


def suspects_for_udp(uv: UdpVerdict, timeline: Optional[Timeline],
                     window_s: float = STRONG_WINDOW_S,
                     limit: int = MAX_SUSPECTS_PER_FLOW) -> list[Suspect]:
    """Evenements a verifier jusqu'a la fin de la conversation UDP."""
    s = uv.signals
    return _suspects_for_transaction(s.t_first, s.t_first + max(0.0, s.duration_s),
                                    uv.primary, timeline, window_s, limit)


# ---------------------------------------------------------------------------
# Jointure process <-> flux, retroactive (v1.2)
#
# Le snapshot d'hote (hostsnap.py) est pris a UN instant : il rate le process
# deja mort quand la capture s'arrete. Une source d'evenements date chaque
# connexion a son etablissement, donc elle retrouve le process meme disparu.
# ---------------------------------------------------------------------------

# Tolerance d'horloge entre la capture et le journal d'evenements. Sur une
# meme machine (cas normal : capture + Sysmon cote a cote), l'ecart est nul ;
# la marge couvre un pcap et des events venant de deux hotes.
CLOCK_TOLERANCE_S = 60.0

# Marge CAUSALE : de combien un connect() peut preceder le premier paquet du
# flux sans qu'il faille invoquer une derive d'horloge. L'appel systeme
# precede l'emission de quelques microsecondes, mais les journaux datent a la
# milliseconde et une machine chargee peut retarder l'ecriture : une seconde
# couvre largement, sans jamais atteindre les dizaines de secondes ou la
# question devient « est-ce vraiment ce flux ? ».
CAUSALITE_S = 1.0


@dataclass
class ProcessAttribution:
    """Le process qui detenait la socket, retrouve a posteriori."""

    event: TimelineEvent
    # "client" ou "serveur" : de quel COTE du flux se trouve ce process. Savoir
    # lequel des deux on a identifie change entierement la lecture du verdict.
    side: str
    # Nombre total d'evenements de connexion qui collaient a ce flux. > 1 =
    # reutilisation de port sur une capture longue : on affiche le plus proche
    # du debut du flux, mais l'admin doit savoir qu'il y avait ambiguite.
    candidates: int = 1
    # True quand les DEUX extremites ont ete confrontees (Sysmon, WFP). False
    # quand la source ne donne que la destination (auditd connect()) : la
    # correspondance est alors plus faible et le rapport doit l'annoncer.
    exact: bool = True
    # True quand l'evenement tombe DANS la duree du flux. False quand il n'est
    # rattache que grace a la tolerance d'horloge : elle est appliquee
    # symetriquement (les horloges de la capture et du journal derivent dans
    # les deux sens), si bien qu'un connect() posterieur a la fin du flux peut
    # etre retenu. C'est voulu - une derive de 30 s entre deux machines est
    # banale - mais l'admin doit savoir que l'attribution repose sur cette
    # tolerance et non sur une concordance directe (revue du 26/07/2026).
    within_flow: bool = True

    @property
    def connection(self):
        return self.event.connection

    def describe(self, lang: str = DEFAULT_LANG) -> str:
        c = self.connection
        assert c is not None                      # garanti par la construction
        # `self.side` reste "client"/"serveur" (valeur JSON) ; seul le libelle
        # affiche suit la langue.
        txt = t("correlate.attr_side", lang, proc=c.process_label(),
                side=t(f"correlate.side_{self.side}", lang))
        if c.user:
            txt += t("correlate.attr_user", lang, user=c.user)
        if not self.exact:
            txt += t("correlate.attr_inexact", lang)
        if not self.within_flow:
            txt += t("correlate.attr_clock_tolerance", lang)
        if self.candidates > 1:
            txt += t("correlate.attr_candidates", lang, n=self.candidates)
        return txt


def _norm_ip(value: str) -> str:
    """Forme canonique d'une adresse, pour comparer deux sources qui ne
    l'ecrivent pas de la meme facon.

    pcap.py passe par socket.inet_ntop, donc l'IPv6 en sort COMPRESSEE
    ("fe80::1"). Sysmon rend la forme etendue ("fe80:0:0:0:0:0:0:1"), et une
    adresse lien-local peut trainer un identifiant de zone ("fe80::1%12").
    Comparer les chaines brutes faisait echouer la jointure sur TOUT flux
    IPv6, sans aucun signal — la panne muette typique.

    Une socket double pile jointe en IPv4 se nomme "::ffff:10.0.0.5" sur la
    machine, et 10.0.0.5 sur le fil. C'est le cas de tout service qui ecoute
    sur "::" (Java, Node, Go...).

    Une valeur non analysable revient telle quelle en minuscules : mieux vaut
    une comparaison litterale qu'une exception sur une donnee douteuse.
    """
    import ipaddress

    # La zone d'abord : ss ecrit « [fe80::1]%eth0 », Windows « fe80::1%12 ».
    txt = (value or "").strip().lower().split("%", 1)[0].strip("[]")
    if not txt:
        return ""
    try:
        ip = ipaddress.ip_address(txt)
    except ValueError:
        return txt
    return (getattr(ip, "ipv4_mapped", None) or ip).compressed


def _same_endpoint(ip_a: str, port_a: int, ip_b: str, port_b: int) -> bool:
    return port_a == port_b and _norm_ip(ip_a) == _norm_ip(ip_b)


def _side_of(conn, sig) -> Optional[tuple[str, bool]]:
    """De quel cote du flux se trouve le process de cet evenement ?

    Retourne (cote, exact) ou None si l'evenement ne concerne pas ce flux.
    `exact` = les DEUX extremites ont ete confrontees.

    Correspondance EXACTE (Sysmon EID3, WFP 5156) : on teste les deux sens du
    quadruplet, l'evenement pouvant venir de la machine cliente (elle initie)
    ou serveur (elle recoit). Un port identique sur une autre adresse est un
    autre flux : la correspondance doit porter sur les quatre champs.

    Correspondance PARTIELLE (auditd) : un record connect() ne contient QUE la
    destination — le noyau n'a pas encore attribue le port source au moment de
    l'appel. Exiger les deux extremites rendrait la jointure Linux
    silencieusement inerte (verifie : _side_of retournait None sur 100 % des
    events auditd). On accepte donc la destination seule, et l'appelant marque
    l'attribution comme non exacte : plusieurs process contactant le meme
    serveur:port dans la fenetre sont alors indiscernables, et le rapport doit
    le dire plutot que de designer un coupable avec un aplomb qu'il n'a pas.
    """
    if (_same_endpoint(conn.src_ip, conn.src_port, sig.client, sig.cport)
            and _same_endpoint(conn.dst_ip, conn.dst_port, sig.server, sig.sport)):
        return ("client", True)
    if (_same_endpoint(conn.src_ip, conn.src_port, sig.server, sig.sport)
            and _same_endpoint(conn.dst_ip, conn.dst_port, sig.client, sig.cport)):
        return ("serveur", True)
    # Source inconnue : uniquement le cas connect(), donc le process observe
    # est forcement le CLIENT du flux. Un flux ENTRANT (accept() cote serveur)
    # n'a pas de connect() correspondant dans le journal local, il ne peut donc
    # pas produire de faux positif ici.
    if not conn.src_ip and not conn.src_port:
        if _same_endpoint(conn.dst_ip, conn.dst_port, sig.server, sig.sport):
            return ("client", False)
    return None


def attribution_for(fv: FlowVerdict, timeline: Timeline,
                    tolerance_s: float = CLOCK_TOLERANCE_S,
                    ) -> Optional[ProcessAttribution]:
    """Retrouve le process d'un flux via les evenements de connexion.

    Contrairement aux suspects, cette jointure vaut AUSSI pour un flux sain :
    savoir quel process parle est utile meme sans panne.
    """
    sig = fv.signals
    t_end = sig.t_first + max(0.0, sig.duration_s)
    trouves: list[tuple[float, TimelineEvent, str, bool, bool]] = []

    for e in timeline.events:
        c = e.connection
        if c is None:
            continue
        # TCP seulement : le reste des flux n'est pas modelise par cet outil.
        if c.protocol and c.protocol != "tcp":
            continue
        if not (sig.t_first - tolerance_s <= e.ts <= t_end + tolerance_s):
            continue
        match = _side_of(c, sig)
        if match is None:
            continue
        side, exact = match
        # La borne basse est ANTERIEURE au flux, et ce n'est pas un detail :
        # un connect() PRECEDE toujours le paquet qu'il produit. Une premiere
        # version comparait a `sig.t_first` tout court, si bien que
        # l'attribution la plus banale qui soit - le connect() journalise
        # trois millisecondes avant le SYN - etait declaree « hors du flux »,
        # affichait un avertissement de derive d'horloge sans raison, et
        # passait DERRIERE au tri : un evenement parasite tombant au milieu du
        # flux battait le connect() qui l'avait cree. Revue du 15/08/2026.
        dans_le_flux = (sig.t_first - CAUSALITE_S) <= e.ts <= t_end
        trouves.append((abs(e.ts - sig.t_first), e, side, exact, dans_le_flux))

    if not trouves:
        return None
    # Une correspondance EXACTE prime toujours sur une partielle, quelle que
    # soit la proximite temporelle : si Sysmon et auditd alimentent la meme
    # analyse, la source la plus precise gagne. Puis un evenement tombant DANS
    # la vie du flux prime sur un evenement rattache par la seule tolerance
    # d'horloge. A qualite egale, le plus proche du debut du flux.
    trouves.sort(key=lambda t: (not t[3], not t[4], t[0]))
    _ecart, event, side, exact, dans_le_flux = trouves[0]
    # `candidates` ne compte que les correspondances de MEME qualite : melanger
    # les deux gonflerait l'avertissement d'ambiguite avec des events qu'on
    # n'aurait de toute facon pas retenus.
    meme_qualite = sum(1 for t in trouves if t[3] == exact)
    return ProcessAttribution(event=event, side=side,
                              candidates=meme_qualite, exact=exact,
                              within_flow=dans_le_flux)


def attributions(verdicts: list[FlowVerdict],
                 timeline: Optional[Timeline]) -> dict[int, ProcessAttribution]:
    """Table {index du flux -> attribution}, meme convention que correlate()."""
    if timeline is None:
        return {}
    return {i: a for i, fv in enumerate(verdicts)
            if (a := attribution_for(fv, timeline))}


def correlate(verdicts: Sequence[FlowVerdict | DnsVerdict | UdpVerdict],
              timeline: Optional[Timeline]) -> dict[int, list[Suspect]]:
    """Table {index du verdict dans `verdicts` -> suspects}.

    Indexee par position et non par objet : FlowVerdict n'est pas hashable
    (dataclass mutable), et deux flux peuvent partager le meme quadruplet
    dans une capture longue.
    """
    if timeline is None:
        return {}
    return {i: s for i, fv in enumerate(verdicts)
            if (s := suspects_for(fv, timeline))}
