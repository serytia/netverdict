# netverdict

[![PyPI](https://img.shields.io/pypi/v/netverdict)](https://pypi.org/project/netverdict/)
[![Python](https://img.shields.io/pypi/pyversions/netverdict)](https://pypi.org/project/netverdict/)
[![CI](https://github.com/serytia/netverdict/actions/workflows/ci.yml/badge.svg)](https://github.com/serytia/netverdict/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-GPLv2-blue)](LICENSE)

**La capture reseau dit si le probleme vient du reseau, de l'application ou du
systeme — avec les preuves, et une piste de correction.**

🇬🇧 [English version: README.md](https://github.com/serytia/netverdict/blob/main/README.md)

Fini le blame game "c'est le reseau / c'est l'appli / c'est le serveur".
`netverdict` lit un pcap (et si possible un snapshot de l'etat de l'hote pris
au meme moment), en extrait les signaux TCP qui ne mentent pas, et rend un
**verdict argumente** :

```
$ netverdict analyze capture.pcapng --snapshot snapshot.json

18 paquets lus - 18 TCP, 0 UDP, 0 ICMP, 0 autres IP, 0 non-IP, 0 fragments, 0 illisibles - 1 conversations TCP
+---------  APP - 10.0.0.42:51006 -> 10.0.0.5:5432 [confiance haute] --------+
| Reponse applicative lente, reception prouvee par ACK rapide                |
|   * 3 echanges : ACK serveur en 5 ms mais reponse en 800 ms (p50), 0 perte |
|   * etat hote : [SRV-DB01] socket detenue par postgres (pid 4212),         |
|     cpu machine 22%, disque 97%, ram libre 512 Mo                          |
|                                                                            |
| Piste de correction :                                                      |
|   Le reseau a livre la requete (ACK immediat) puis a attendu l'application.|
|   Chercher COTE APPLICATIF de 10.0.0.5:5432 : ...                          |
+----------------------------------------------------------------------------+
```

Le raisonnement est celui qu'un expert applique en lisant un pcap dans
Wireshark — encode dans un moteur de regles deterministe :

| Signature observee | Verdict |
|---|---|
| SYN repetes sans reponse | RESEAU (DROP silencieux ou hote injoignable) |
| ICMP admin-prohibited | RESEAU (REJECT explicite, l'equipement est identifie) |
| RST immediat au SYN | APP (rien n'ecoute sur ce port) |
| Retransmissions massives | RESEAU (perte sur le chemin) |
| Zero window | HOTE (l'application ne lit plus sa socket) |
| ACK rapide mais reponse lente | APP (le delai est dans le serveur, preuve a l'appui) |
| ICMP fragmentation-needed | RESEAU (MTU/tunnel) |
| RST en pleine session | AMBIGU (timeout firewall, IPS, ou crash — qui a emis ?) |

## Installation

```
pip install netverdict                # analyse : aucune dependance systeme
pip install "netverdict[explain]"     # + synthese narrative via l'API Claude (optionnel)
pip install "netverdict[evtx]"        # + lecture directe des .evtx binaires
```

Depuis les sources (pour contribuer) :

```
git clone https://github.com/serytia/netverdict
cd netverdict
pip install -e ".[dev]"
pytest
```

100 % Python (dpkt). Pas besoin de Wireshark/tshark, ni sur le poste
d'analyse, ni sur les serveurs.

## Usage

```
# Analyser une capture existante
netverdict analyze capture.pcapng
netverdict analyze capture.pcapng --json          # sortie machine
netverdict analyze capture.pcapng --explain       # + synthese narrative (API Claude)

# v1.1 : croiser avec ce qui a change dans l'infra (timeline)
netverdict analyze capture.pcapng --events events.xml --syslog fw01.log --changes changements.jsonl
#   --events : events Windows (.evtx avec l'extra [evtx], ou export XML :
#              wevtutil qe System /f:xml > events.xml)
#   --syslog : fichiers syslog plats (RFC3164/RFC5424 melanges acceptes)
#   --changes : changements d'infra dates, en tableau JSON ou JSON Lines. Repeter pour plusieurs fichiers.
```

L'outil qui connait l'infra produit le fichier. Pour le lire, netverdict ne
se connecte a rien et ne demande aucun identifiant. Chaque objet porte un
`message` et un `ts` (ISO 8601 ou secondes Unix). Une heure sans fuseau est
lue dans le fuseau du poste d'analyse et signalee comme approximative.
Pour lire les exports Microsoft Graph et Intune a sept decimales, le lecteur
accepte de 1 a 9 chiffres dans la fraction de seconde de l'heure ISO.
Il tronque a la microseconde avant le fenetrage. Ainsi, `34.1234567` secondes
deviennent `34.123456`. Un changement peut ainsi figurer sur la borne
de fin de la capture. Un decalage UTC avec une fraction de seconde
accepte jusqu'a six chiffres.
Le message doit contenir du texte dans les 300 premiers caracteres conserves
pour le rapport.
Utiliser des nombres JSON standard. Un litteral `NaN`, `Infinity` ou
`-Infinity` invalide la ligne en JSON Lines ou le tableau JSON entier.
Voici un export `changements.jsonl` de deux lignes.

```jsonl
{"ts":"2026-12-06T09:30:00+01:00","message":"Strategie pare-feu appliquee","source":"intune","host":"pc-17","category":"change","ident":"FW-12"}
{"ts":"2026-12-06T08:31:00Z","message":"Spouleur redemarre","host":"pc-17","category":"service","severity":1}
```

La fenetre commence 15 minutes avant le premier paquet de la capture et se
termine au dernier, quel que soit leur protocole. Un dernier paquet qui ne se
lit pas comme du TCP, seul a plus d'une heure de tous les autres, ne compte
pas : c'est en general une date fausse. Sans paquet TCP, toutes les dates
importees sont conservees.
Pour chaque evenement ou suspect importe, `source` nomme le producteur et
`source_file` designe le fichier dans les compteurs, par exemple
`changes:changements.jsonl`. En cas de collision, les fichiers suivants
recoivent le suffixe `#2`, puis `#3`.

Une resolution peut recevoir des suspects seulement si chacun de ses
messages DNS sur TCP (question, nouvelle tentative ou reponse) est le
premier de son sens sur la connexion. Parmi les segments de donnees
captures dans ce sens, le premier dans l'ordre de capture doit aussi
porter le plus petit numero de sequence.

La troncature de l'heure ISO et l'arrondi des heures de capture et de
changement en secondes flottantes peuvent masquer un ecart. Cet ecart est
de moins de 1,25 microseconde aux dates actuelles. Un changement qui
tombe alors sur la borne est inclus.

Si le changement d'infrastructure le plus proche de la capture en est separe
de plus de 24 h, le rapport le dit en une ligne, et le JSON porte la cle
`clock_warning`. Les heures de la capture et celles des changements ne se
recouvrent pas, par exemple pour une trace datee depuis le demarrage d'une
VM : aucun de ces changements ne peut etre rattache.

```
# Fuseau des lignes RFC3164 (le format n'en porte AUCUN). A donner des que le
# syslog ne vient pas d'une machine reglee comme le poste d'analyse : sinon les
# evenements se decalent et sortent de la fenetre, en silence.
netverdict analyze capture.pcapng --syslog central.log --syslog-tz UTC
netverdict analyze capture.pcapng --syslog fw01.log    --syslog-tz Europe/Paris
netverdict analyze capture.pcapng --syslog fw01.log    --syslog-tz +02:00
#   UTC / nom IANA / decalage fixe. Le nom IANA gere l'heure d'ete.
#   Sans effet sur les lignes RFC5424, qui portent deja leur fuseau.

# OU les paquets se perdent-ils ? Deux captures du meme trafic, deux points.
netverdict compare amont.pcap aval.pcap
#   amont = pres du client, aval = pres du serveur, captures SIMULTANEES.
#   Un segment vu en amont et absent en aval s'est perdu ENTRE les deux
#   points ; s'ils sont tous retrouves, le chemin intermediaire est hors de
#   cause et il faut chercher au-dela. C'est le seul moyen de trancher sans
#   supposition. Les horloges des deux machines n'ont pas besoin d'etre
#   synchronisees : le decalage est estime, et l'outil se tait sur la latence
#   plutot que d'en inventer une quand il ne peut pas l'estimer.
#   EXPERIMENTAL : lire « Limites connues » avant de se fier a un verdict
#   RESEAU qui en sort.

# Qui detenait la socket ? La reponse MEME SI le process est deja mort.
netverdict analyze capture.pcap --audit /var/log/audit/audit.log   # Linux
netverdict analyze capture.pcapng --events sysmon.xml              # Windows (Sysmon)
netverdict analyze capture.pcapng --events security.xml            # Windows (WFP natif)
#   WFP = audit natif Windows, SANS installer d'agent :
#     auditpol /set /subcategory:"Filtering Platform Connection" /success:enable
#     wevtutil qe Security /f:xml > security.xml
#     auditpol /set /subcategory:"Filtering Platform Connection" /success:disable
#   (tres verbeux : a activer le temps du diagnostic. 5157 dit aussi quel
#    process s'est fait BLOQUER une connexion — Sysmon, lui, reste muet.)
#   Le snapshot d'etat hote est pris a UN instant : il rate le process qui
#   s'est termine avant la fin de la capture. Un journal, lui, date chaque
#   connexion a son etablissement — l'attribution devient retroactive.
#   Linux  : regle a charger (une fois) —
#            auditctl -a always,exit -F arch=b64 -S connect -k netverdict_connect
#            (persistant : un fichier dans /etc/audit/rules.d/)
#   Windows: Sysmon avec NetworkConnect actif —
#            sysmon -c netverdict/capture/sysmon-netverdict.xml
#   Si la source est presente mais la regle absente, l'outil le DIT au lieu
#   de rendre un rapport muet.
# Le rapport ajoute les changements des 15 min precedant la capture
# (service installe, regle firewall rechargee, passage sur batterie...)
# et marque ceux qui precedent l'incident de peu.
#
# Les changements pertinents figurent sous « A verifier en premier » dans le
# panneau de chaque flux TCP, resolution DNS ou conversation UDP en defaut.
# Un `*` signale un type de changement pouvant produire ce verdict precis
# (regle firewall -> RESEAU, crash de service -> APP, batterie -> OS).
# C'est un CLASSEMENT de suspects, jamais une conclusion de causalite : les
# changements sans affinite restent affiches, plus bas.

# Capture assistee : trafic + etat hote en un coup (console admin/root)
netverdict capture --duration 60                  # Windows: pktmon (natif) / Linux: tcpdump

# Lister les regles de verdict
netverdict rules

# Sortie en francais (defaut depuis 0.7.0 : anglais). Disponible sur toutes
# les sous-commandes, et via l'environnement pour ne pas la repeter :
netverdict analyze capture.pcap --lang fr
export NETVERDICT_LANG=fr                         # Windows : $env:NETVERDICT_LANG="fr"
```

Code retour : `0` = rien d'anormal, `1` = au moins un verdict, `2` = erreur.

### Langue de la sortie

`--lang {fr,en}` choisit la langue des verdicts, des preuves, des pistes de
correction, de la timeline, des messages d'erreur et de la synthese
`--explain`. Les descriptions des options de
`--help` suivent `NETVERDICT_LANG`. **Depuis 0.7.0 le defaut est `en`**
(l'outil est sur PyPI, son public est international) : les francophones passent
`--lang fr` ou exportent `NETVERDICT_LANG=fr` une fois pour toutes. `--lang`
prime sur `$NETVERDICT_LANG`, qui prime sur le defaut.

Ce que `--lang` ne change **jamais**, volontairement : les jetons de verdict
(`RESEAU`, `APP`, `OS`, `HOTE`, `AMBIGU`, `RAS`), les valeurs de `confidence`
et les cles du JSON. Ce sont des identifiants, pas de la prose : ils
apparaissent dans les fichiers `--rules` et dans les scripts qui filtrent la
sortie `--json`. Les traduire ferait casser un `verdict == "RESEAU"` le jour
ou quelqu'un exporte `NETVERDICT_LANG=en` — sans le moindre message. Le
libelle *affiche* en console suit la langue (`NETWORK`, `HOST`...), la donnee
ne bouge pas.

Les regles personnelles (`--rules mes-regles.yaml`) acceptent les champs
freres `title_en` / `evidence_en` / `remediation_en`. Une regle sans
traduction sort en francais quelle que soit la langue demandee, sans erreur.

La capture assistee est **tronquee par defaut** (128 octets/paquet sous Windows,
96 sous Linux) : suffisant pour l'analyse et leger.

**Ce n'est PAS une garantie d'absence de credential**, contrairement a ce que
ce README affirmait avant le 25/07/2026. La troncature coupe a N octets *depuis
le debut de la trame* — un paquet plus court que N est donc capture EN ENTIER,
payload compris. Mesure :

| Payload | `-s 96` | 128 o |
|---|---|---|
| `PASS hunter2` (POP3/FTP en clair) | **complet** | **complet** |
| `USER admin` + `PASS ...` | **complet** | **complet** |
| `{"token":"eyJhbGciOi..."}` | **complet** | **complet** |
| En-tete `Authorization: Basic ...` (51 o) | 42/51 o | **complet** |

Autrement dit : la troncature elimine les gros transferts, pas les secrets
courts — et les protocoles d'authentification en clair sont precisement courts.
Traiter un bundle comme une donnee sensible : le relire avant de le transmettre,
et ne recourir aux options « paquets entiers » des scripts de capture
(`capture.ps1 -FullPackets` sous Windows, `capture.sh -s 262144` sous Linux,
jusqu'a 262 144 octets par trame)
que lorsque c'est necessaire et assume.

L'option `--explain` n'envoie jamais le pcap. Elle envoie en revanche le
rapport JSON, et celui-ci contient plus que des verdicts : adresses IP, ports,
noms DNS resolus, et — quand des sources hote sont fournies — noms de process,
noms d'utilisateurs, ainsi que **le corps de chaque ligne de journal** passee
par `--events` / `--syslog` / `--audit` / `--changes`. Voir
[SECURITY.md](https://github.com/serytia/netverdict/blob/main/SECURITY.md).
Le modele appele, Claude Opus 5.6, exige la conservation des donnees pendant
30 jours chez Anthropic. Une organisation sans conservation (« zero data
retention ») recoit une erreur d'API a la place de la synthese, sauf accord
d'Anthropic pour ce modele ; le rapport, lui, ne change pas.
Avec `--json`, la synthese sort sur la sortie d'erreur : la sortie standard
ne porte que le JSON.

## DNS : le temps que le TCP ne peut pas montrer

Une resolution lente se produit **avant le SYN**. Elle echappe donc a tout ce
que l'etage TCP sait mesurer - et c'est pourquoi, jusqu'a la 0.7, une capture
ou l'utilisateur avait attendu 2,4 s donnait ceci :

```
13 paquets lus - 10 TCP, 0 UDP, 0 ICMP, 0 autres IP, 0 non-IP, 0 fragments, 0 illisibles
[RAS] 1 conversation(s) au transport sain            # code retour 0
```

Le verdict TCP etait juste. Le silence ne l'etait pas : trois paquets avaient
disparu du compte, et toute supervision branchee sur ce code retour lisait
« rien d'anormal ».

| Observe | Verdict |
|---|---|
| Questions repetees, aucune reponse | RESEAU (resolveur injoignable ou filtre) |
| Reponse seulement apres reemission | RESEAU (perte sur le chemin DNS) |
| Reponse en plus d'une seconde | RESEAU (le delai precede la connexion) |
| SERVFAIL | APP (le resolveur echoue : amont, DNSSEC, zone cassee) |
| REFUSED | RESEAU (ACL sur le resolveur) |
| NXDOMAIN | APP (faute de frappe, suffixe de recherche, enregistrement absent) |
| TC=1 sans repli TCP/53 | RESEAU (le pare-feu autorise UDP/53 et oublie TCP/53) |
| Une question, pas de reponse, capture finie | AMBIGU (indecidable, et il le dit) |

Les flux sont aussi NOMMES : une conversation TCP precedee de la resolution
qui a produit son adresse porte ce nom, et - seulement si la resolution la
precede immediatement - le temps qu'elle a coute.

Le DNS transporte par **TCP/53** est decode lui aussi (prefixe de longueur sur
2 octets, segments reassembles) : une reponse tronquee suivie d'un repli TCP
reussi n'est plus prise pour un echec. Le mDNS (5353) est decode et compte,
mais les regles qui accusent s'y abstiennent - une question multicast sans
reponse, c'est le protocole qui fonctionne.

Les regles vivent dans `netverdict/rules/dns.yaml`. Un fichier `--rules`
personnel peut contenir les deux familles : chaque regle est routee par son
champ `scope` (`flow` par defaut), donc une regle DNS ne sera jamais evaluee
par accident contre un flux TCP.

## UDP : ce qu'un datagramme permet de dire

| Observe | Verdict |
|---|---|
| ICMP port-unreachable | APP (rien n'ecoute - le jumeau UDP du RST au SYN) |
| ICMP administratively-prohibited | RESEAU (un equipement se nomme et filtre) |
| ICMP fragmentation-needed | RESEAU (datagramme trop grand pour le chemin) |
| Un service connu pour repondre reste muet | AMBIGU (DROP, ou service qui ignore) |
| Echange bidirectionnel, aucun ICMP | RAS |
| Tout le reste sans reponse | *rien* - voir ci-dessous |

**Les verdicts UDP reposent sur l'ICMP, jamais sur le silence.** Un port ferme
ou un REJECT explicite sont des ACTES ; l'absence de reponse n'est rien, parce
que syslog, NetFlow, StatsD et les traps SNMP emettent en aveugle par
conception. Seuls les ports dont on sait qu'ils repondent (NTP, SNMP, RADIUS,
TFTP, IKE...) autorisent a dire quelque chose d'un silence - et meme la, le
verdict reste AMBIGU : un service peut recevoir et ignorer volontairement
(secret RADIUS inconnu, mauvaise communaute SNMP), ce qui est indiscernable
d'un DROP vu du client.

Avant la 0.8, un service UDP arrete (RADIUS, SNMP, un collecteur syslog) ne
produisait aucun verdict et un code retour 0, alors que l'ICMP etait deja
decode dans la capture : il n'etait rattache a rien.

## Comment ca marche

Deux etages strictement separes, comme decodeurs/regles dans Wazuh :

1. **Mesure** (`pcap.py`, `flows.py`, `signals.py`) : lecture de la capture,
   reconstruction des conversations TCP, calcul des signaux — retransmissions
   (avec exclusion des doublons de capture et des keepalives), RTT, zero
   window, delai requete->reponse applicatif, delai d'ACK serveur, ICMP
   rattaches. Que des faits, aucun jugement.
2. **Verdict** (`rules/`) : regles declaratives YAML — conditions sur les
   signaux, verdict, confiance, preuves interpolees, remediation redigee.
   Chaque seuil est commente avec sa justification.

Ajouter ses propres regles : `netverdict analyze ... --rules mes_regles.yaml`
(meme format que `netverdict/rules/builtin.yaml`). Le verdict d'un flux est
celui de la regle de plus haute priorite qui s'applique (50 par defaut) ; a
priorite egale, les regles integrees passent d'abord. « Transport sain » est
a la priorite 10 : pour passer devant lui, une regle personnelle doit avoir
11 ou plus.

## Plateformes

| | Analyse (`analyze`) | Capture assistee | Jointure process <-> flux |
|---|---|---|---|
| Linux | oui | `capture.sh` (tcpdump + ss) | `--audit` (auditd) |
| Windows | oui | `capture.ps1` (pktmon, natif) | `--events` : Sysmon EID 3, **ou WFP 5156/5157 sans agent** |
| macOS | oui | non — capturer avec `tcpdump`, puis analyser | non |

`compare` (deux captures, deux points) fonctionne sur les trois.

CI : Linux/Windows/macOS x Python 3.11-3.13, plus un job en fuseau decale,
un avec les extras installes, un sur le paquet construit.

## Statut de validation

- **Valide** : plus de 1 100 tests automatises, verts sur Linux, Windows et macOS
  (Python 3.11 a 3.13) et sous fuseau decale ; selon la plateforme et les
  extras installes, quelques-uns sont ignores.
- **Valide au kernel** : 8 scenarios de panne reproduits par un vrai noyau
  Linux (netem, iptables, vraies sockets — `lab/`), plus la jointure auditd
  sur un journal auditd reel. Les pcaps produits servent de fixtures.
- **DNS valide contre de vrais serveurs** : 9 scenarios de plus, repondus par
  dnsmasq 2.91 et BIND 9.20 dans des namespaces (`lab/dns_scenario.sh`). Un
  `netem delay 1500ms` est mesure a 1501 ms, y compris sur une capture prise
  a `-s 96` ou les adresses sont illisibles. Cette confrontation a trouve un
  defaut REEL — un repli TCP/53 simplement TENTE comptait comme reussi, ce
  qui faisait taire le verdict dans le cas meme qu'il vise — et trois defauts
  dans le banc d'essai lui-meme.
- **UDP valide au kernel** : 5 scenarios (`lab/udp_scenario.sh`) ou les
  erreurs ICMP sont emises par la pile Linux elle-meme. L'un d'eux est un
  TEMOIN NEGATIF : un flux syslog a sens unique, sur lequel netverdict doit
  rester MUET. Il a paye tout de suite — la premiere version de la regle
  accusait tout port inconnu, et cinq datagrammes syslog suffisaient a lever
  un panneau et a faire basculer le code retour.
- **Valide sur incident reel** : chaine de capture Windows complete (pktmon
  -> analyse) contre un service lent, un port ferme et un port filtre — les
  trois verdicts exacts.
- **Pas encore fait** : incidents de production subis (non provoques). Les
  verdicts sont un point de depart outille, pas un oracle — AMBIGU est un
  verdict assume, et le rapport dit ce qu'il n'a pas su lire.

Ce que ces validations ont coute, et pourquoi elles figurent ici : chacune a
trouve des defauts que les tests sur donnees fabriquees ne voyaient pas —
detection de retransmissions cassee par TSO/GSO, `pktmon` qui annonce un
type de trame et en ecrit un autre, `auditd` dont le format par defaut n'est
pas celui de sa documentation, et des pannes Windows declenchees par des
donnees Linux. Les fixtures ecrites a la main decrivent l'outil qu'on
imagine ; l'execution reelle decrit celui qui existe.

## Limites connues (v1)

- TCP, DNS et UDP (IPv4/IPv6). Pas de QUIC, pas de reassemblage de fragments.
  La ligne de comptes BOUCLE toujours : ce qui n'est pas analyse se voit.
- **DoH et DoT sont invisibles.** La resolution chiffree passe en TCP/443 ou
  TCP/853 et ressemble a n'importe quelle connexion.
- Les reponses DNS sont les premieres victimes d'un snaplen serre :
  `tcpdump -s 96` laisse 54 octets de message DNS en Ethernet/IPv4, 34 en
  Ethernet/IPv6, et sous `tcpdump -i any` (en-tete SLL2) 48 en IPv4 et 28
  en IPv6 : assez pour l'en-tete et une question courte, rarement pour les
  enregistrements de reponse. Les adresses resolues sont perdues, donc les
  flux ne peuvent pas etre nommes. Un nom long est coupe lui aussi, au-dela
  de 40 caracteres en Ethernet/IPv4, de 20 en Ethernet/IPv6, de 34 en IPv4
  et de 14 en IPv6 sous `-i any` : question et reponse sont alors
  appariees par leur identifiant de transaction, et le verdict affiche le
  debut du nom suivi de `...` ; quand la coupe ne prend que le type, il
  s'affiche `?`. L'identifiant et le code de reponse (RCODE) vivent dans
  les 12 premiers octets du message ; le complement d'un code etendu
  (BADVERS, BADCOOKIE) est dans l'enregistrement OPT, qui n'est pas lu dans
  une reponse coupee : BADVERS se lit alors NOERROR. Ce que la
  coupe fausse, c'est
  surtout le regroupement des questions en resolutions et le rattachement
  des reponses : sans le nom entier ou sans le type, deux questions
  differentes peuvent se lire comme une seule reemise, une reemission
  comme deux questions, et une reponse rester sans question. La liste
  qui suit n'est pas close : la coupe peut fausser le verdict DNS dans
  les deux sens, une panne perdue (code de retour 0) comme une fausse
  alerte (code de retour 1). Formes rejouees ou le verdict est faux :
  - deux questions que la coupe rend identiques (deux noms qui commencent
    pareil dans les octets captures, ou deux types d'un meme nom quand le
    type est coupe), du meme client (et, quand le nom est coupe, du meme
    port ou avec le meme identifiant), la seconde partie 0,5 s ou plus
    apres la premiere encore sans reponse : elles peuvent se lire comme une
    seule resolution reemise. Une panne de la premiere (pas de reponse,
    lenteur) disparait alors, remplacee par une reponse apres reemission ou
    par une lenteur qui n'a pas eu lieu ; et quand la premiere est repondue
    apres le depart de la seconde, du trafic sain peut sortir « reponse
    apres reemission », RESEAU, code de retour 1 ;
  - la meme question reposee avec un NOUVEL identifiant, moins de 0,5 s
    apres la precedente, quand le nom ou le type est coupe : rien ne la
    distingue alors des questions A et AAAA qu'une libc pose ensemble, et
    elle se lit comme une seconde resolution. Si l'une reste sans reponse,
    l'alerte reste mais dit « pas de reponse » la ou la capture entiere dit
    « reponse apres reemission » ; si les deux recoivent leur reponse, la
    reemission peut ne pas etre vue, et le code de retour passer de 1 a 0 ;
  - une reemission qui change a la fois de port et d'identifiant, quand le
    nom est coupe : elle se lit comme un serveur muet suivi d'une reponse
    rapide, la ou la capture entiere voit une reponse lente apres
    reemission ;
  - les questions A et AAAA d'un meme nom posees avec le MEME identifiant,
    quand le nom ou le type est coupe : elles peuvent se lire comme une seule
    question reemise, ou comme deux questions sans reponse quand la
    question et sa reponse ne sont pas coupees au meme endroit (etiquette
    VLAN d'un seul cote, par exemple) : RESEAU, code de retour 1, sur du
    trafic sain ; sur une panne, « pas de reponse » au lieu du SERVFAIL ou
    du repli TCP manquant que lit la capture entiere ;
  - une question posee du meme port avec le meme identifiant qu'une
    question precedente deja repondue, quand la question et sa reponse ne
    sont pas coupees au meme endroit et que la coupe, des questions ou des
    reponses, ne distingue pas les deux (la meme question reposee telle
    quelle, ou un autre nom qui ne differe qu'au-dela des octets captures
    d'un cote : les deux noms peuvent alors s'afficher differents) : la
    reponse a la seconde peut rester orpheline, et la question sortir « pas
    de reponse », y compris a la place d'un SERVFAIL. Quand le client
    repose ses questions parce qu'une reponse manquait, l'alerte de cette
    reponse manquante est deja la, et le code de retour ne change pas ;
    sinon, RESEAU, code de retour 1, sur du trafic sain ;
  - une reponse qui ferme une autre question que la sienne : sa question
    n'est pas dans la capture (paquet perdu par le noyau), ou c'est le
    double d'une reponse deja recue, arrive apres une nouvelle question
    (port-miroir, capture sur deux interfaces). Il faut que cette autre
    question soit posee du meme port avec le meme identifiant, et que la
    coupe ne la distingue pas de la sienne (un autre type du meme nom, ou
    un autre nom de meme debut, quand le nom ou le type est coupe). Une
    panne de cette question (SERVFAIL, pas de reponse) est alors perdue :
    code de retour 0 la ou la capture entiere rend 1. A l'inverse, quand
    sa propre question manque a la capture, une panne que porte la reponse
    (SERVFAIL, NXDOMAIN, TC sans repli TCP) est mise sur l'autre question,
    saine : code de retour 1 la ou la capture entiere rend 0 ;
  - un repli TCP apres une reponse tronquee (TC) qui passe par une
    connexion TCP/53 ouverte plus d'une seconde avant, quand la capture
    garde moins de 12 octets du message DNS porte par TCP : le repli peut
    passer inapercu et le verdict peut accuser « pas de repli TCP »,
    RESEAU, code de retour 1, en general avec l'avertissement des
    connexions TCP/53 coupees (voir la forme suivante) ; un paquet du repli
    dont la coupe emporte l'en-tete TCP (en IPv6 avec un en-tete
    d'extension par exemple) ne le declenche pas a lui seul ;
  - une connexion TCP/53 qui porte plusieurs echanges a la suite, dont un
    segment est coupe : un trou non comble arrete la lecture de ce sens.
    Si une reponse manque, sa question peut sortir « pas de reponse »,
    RESEAU, code de retour 1, ou « la capture s'arrete trop tot », AMBIGU.
    Tous les messages TCP d'un sens portent l'heure de son premier paquet
    qui garde des donnees, et l'attente part de la premiere tentative de
    la resolution, qui peut etre bien anterieure a la question concernee.
    Si le trou cache une question, sa reponse peut rester orpheline et une
    panne (SERVFAIL, NXDOMAIN) disparaitre du rapport : le code de retour
    peut alors passer de 1 a 0. Au snaplen par defaut de `capture.sh`
    (`-s 96`, sous `-i any`), une question portee par TCP, seule dans son
    segment, est coupee des que son nom depasse 4 caracteres en IPv4 (16
    sans horodatages TCP ; 4 de plus en SLL, l'en-tete de lien des anciens
    tcpdump, au lieu de SLL2), et quel que soit le nom en IPv6 sans
    horodatages sous SLL2 ; deux questions qui partagent un segment le
    sont souvent aussi. Si un trou interrompt la lecture dans la premiere
    question, celle-ci reste lisible si son prefixe et ses douze octets
    d'en-tete ont ete gardes, et les suivantes manquent ; en IPv6 avec
    horodatages, le DNS porte par TCP n'est en general pas lu du tout. Un
    avertissement compte alors, en general, les connexions TCP/53 dont la
    coupe cache au moins un message DNS que la capture entiere lirait (au
    moins son en-tete) ; il ne change pas le code de retour. Un paquet mal
    forme ou un fichier tronque peuvent aussi le declencher. Une coupe qui
    ne tombe que dans le dernier message d'un sens, son en-tete lu, n'est
    en general pas comptee : ce message est lu, et rien ne vient apres. La
    suite d'un sens apres un segment de plus de 8 192 octets (gros
    transfert de zone, segments regroupes par GRO ou TSO) ne l'est en
    general pas non plus : le lecteur ne garde que les 8 192 premiers
    octets d'un segment, et la capture entiere ne lit pas davantage, sauf
    si une reemission couvre la suite ; une question dont la reponse vient
    apres peut alors sortir « pas de reponse », RESEAU, code de retour 1,
    meme en trames entieres. Il en va de meme apres un paquet que la
    capture a perdu. L'avertissement rebatit depuis la capture coupee ce
    que lirait la capture entiere, et ne le peut pas toujours : apres une
    telle perte, il peut compter la connexion, le compteur pouvant
    confondre cette perte avec un trou que seule la coupe a creuse (paquet
    prive de son en-tete TCP, segment dont l'en-tete IP annonce une
    longueur nulle quand la capture n'en garde pas la longueur d'origine) ;
    et quand la coupe cache un paquet que la capture entiere lit, il peut
    se taire. Un segment peut porter une longueur IP nulle, par exemple un
    envoi LSO ou TSO capture avant sa segmentation : sur Windows Server
    2025, pktmon, qu'utilise `capture.ps1`, a garde cette longueur nulle
    pour les 19 envois du corps HTTP mesure. Pour cet avertissement, la
    charge TCP peut etre estimee a partir de la longueur d'origine que
    pktmon ou tcpdump enregistre pour la trame ; des octets apres TCP, un
    FCS par exemple, peuvent gonfler l'estimation. Sans origine
    exploitable, cette coupe peut passer inapercue dans ce sens : dans
    l'essai a 128 octets sans origine exploitable, avec une reponse A et
    une reponse AAAA de plus d'un MSS chacune pour le meme nom, la seconde
    n'est pas lue, sa question sort « pas de reponse », RESEAU, code de
    retour 1, et aucun des deux sens ne declenche l'avertissement.

  Quand la capture ne garde meme pas les 12 premiers octets (IPv6 a
  `-s 68`), le DNS n'est pas lu du tout : aucune regle DNS ne s'applique
  (SERVFAIL, REFUSED, NXDOMAIN, lenteur, question seule sans reponse,
  reponse tronquee sans repli TCP, reemission repondue), et le code de
  retour peut etre 0 ; un avertissement dit que des datagrammes UDP/53
  trop courts ont ete ignores. Quand seules les reponses les perdent
  (coupe asymetrique), les questions peuvent sortir « pas de reponse »,
  code de retour 1, sur du trafic sain.

  `capture.sh` capture sous `-i any`. A `-s 256`, sous SLL2 sans options
  IPv4 ni extension IPv6, une question UDP simple tient encore avec un
  nom de 170 caracteres. Avec 12 octets d'options TCP, il reste 164 octets
  de donnees par segment en IPv6, 184 en IPv4. Deux messages DNS dans le
  meme segment comptent ensemble. Des en-tetes plus longs reduisent ces
  budgets. Pour garder jusqu'a 262 144 octets par trame, utiliser
  `capture.sh -s 262144`.
- La lecture du DNS porte par TCP se trompe aussi sur des captures
  entieres, dans des formes connues. Un repli TCP apres une reponse
  tronquee qui emprunte une connexion TCP/53 deja ouverte peut sortir
  « Reponse DNS tronquee et aucun repli TCP/53 observe », RESEAU, code de
  retour 1, sur du trafic sain. Apres une retransmission plus longue
  qu'une copie deja capturee au meme numero, apres un TCP Fast Open
  accepte, ou sur une capture qui commence sur une sonde keepalive ou au
  milieu d'une reponse, la suite d'un sens peut ne pas etre lue : une
  panne qui suit peut se perdre, ou une question sortir « pas de
  reponse ». Si l'en-tete IPv6 de base annonce un fragment atomique,
  suivi d'options de destination puis de TCP, dpkt 1.9.8 ne decode pas
  le paquet. Dans les captures Ethernet et SLL2 testees, les paquets de
  cette connexion sont comptes comme illisibles et aucun flux TCP
  n'apparait.
- Sur une capture pktmon d'un emetteur Windows (`capture.ps1`), un envoi
  plus long qu'un MSS peut garder une longueur IP nulle. Si la capture
  ne garde qu'une partie des donnees TCP, le rapport peut sous-estimer
  le volume envoye. Dans le transfert HTTP mesure, avec une limite de
  128 octets par trame, il affiche 1 487 octets cote client pour
  400 081 envoyes. Chacun des 52 paquets distincts figurait deux fois
  dans cette capture, et certaines copies en double ont subsiste apres
  le filtrage.
- `compare` est experimental : il apparie les segments par numero de
  sequence et longueur exacts. Entre deux machines reelles, le decoupage
  materiel (TSO, GSO, GRO) peut couper les memes octets differemment a
  chaque point de capture, et `compare` annonce alors une perte qui n'a pas
  eu lieu. Desactiver ce decoupage sur les interfaces de capture, ou prendre
  un verdict RESEAU de `compare` comme une piste a confirmer. Il en va de meme
  quand les deux captures ne couvrent pas la meme duree : ce qu'une connexion
  a echange avant le debut de la seconde, ou apres sa fin, peut etre compte
  comme perdu.
- Les doublons de capture (la meme trame vue deux fois par
  `tcpdump -i any` sur un hote a pont ou a sous-interface VLAN) sont ecartes
  quand deux paquets sont identiques dans tout ce qui en a ete lu, a moins de
  100 µs d'ecart. Deux limites en decoulent. En IPv6, qui n'a pas
  d'identifiant IP, des ACK dupliques emis en moins de 100 µs ne se
  distinguent d'un tel doublon que par leurs blocs SACK : sans SACK, ou
  quand le snaplen les coupe (`-i any -s 96` avec les horodatages TCP), ils
  sont ecartes aussi et la perte qu'ils signalent peut passer inapercue ;
  `capture.sh -s 256` garde ces blocs. En UDP, deux datagrammes distincts de
  meme longueur, emis en moins de 100 µs sans identifiant IP et identiques
  dans les octets captures, ne sont comptes qu'une fois quand leur somme de
  controle ne les separe pas (capture sur l'hote emetteur, somme calculee
  par la carte).
- Pour chaque connexion TCP, le RTT est mesure separement entre le point de
  capture et chaque extremite sur les poignees de main et les ACK purs de
  donnees. Les ACK differes peuvent encore augmenter le p95 sur cette jambe.
  Aucune regle ne rend donc un verdict RESEAU sur le seul p95. En revanche un
  p95 eleve n'est pas ignore : une mediane saine avec une queue significative
  produit un verdict AMBIGU explicite (« pics de latence que la capture ne sait
  pas attribuer »), qui nomme les deux causes possibles — gigue du chemin ou
  delayed ACK — et donne de quoi les separer. Ni faux verdict reseau, ni faux
  « transport sain ».
- Une gigue du chemin ne se juge qu'a l'interieur d'une connexion : il faut
  plusieurs mesures sur la meme jambe. Des connexions courtes (une ou deux
  mesures chacune) prises sous gigue sortent chacune « transport sain » : le
  scenario `jitter` du laboratoire (8 requetes HTTP courtes sous `netem delay
  60ms 50ms`) est dans ce cas et n'est plus signale en latence. Les versions
  jusqu'a 0.9.0 le signalaient en comparant les deux sens du trajet, ce qui
  accusait aussi tout lien lent mais stable. Le seul signal que cette
  capture garde est un renvoi sur un de ses huit flux, que le client declare
  avoir recu en double (DSACK) : ce flux sort AMBIGU, et la capture en code
  1. C'est pour lui que la tolerance du point suivant a un plancher.
- Un renvoi que le pair declare avoir recu en double (DSACK, RFC 2883) reste
  compte comme une retransmission, mais il est aussi compte a part
  (`retrans_inutiles`) et le rapport le dit. Deux effets. Les trois verdicts
  de perte (`retrans-heavy`, `perte-rafale-unique`, `perte-sans-reprise`) et
  l'alerte de repli affichent combien de leurs renvois sont dans ce cas :
  proche du total, c'est la signature d'accuses qui tardent ou se perdent sur
  le chemin de retour, ou d'un chemin qui desordonne ou duplique, plutot que
  d'un lien qui perd dans le sens du renvoi. Et un flux dont le SEUL renvoi
  de donnees est dans ce cas reste un transport sain, avec une preuve qui le
  dit : sur un echange court, ce seul renvoi depassait le seuil de 1 % et
  faisait sortir un flux sain en alerte (banc du 03/12/2026 : 15 captures
  saines sur 486, soit 5 prises d'echanges de 62 segments, gardees chacune
  sous trois formes). C'est une tolerance, pas une preuve. Un DSACK etablit
  que le pair a recu ces octets deux fois, pas que l'original etait arrive a
  temps : un accuse en retard, un accuse perdu sur le retour, un paquet
  double par le reseau, et une perte reparee par un renvoi que le reseau
  double, donnent le meme DSACK, et une capture ne les separe pas. La
  tolerance a donc trois bornes.
  - Un seul renvoi : a partir de deux, le flux est juge comme avant.
  - Aucun autre signe dans le flux. D'abord, aucun autre paquet reemis : un
    SYN ou un SYN/ACK repete, un FIN seul reemis, une sonde de maintien ou
    de fenetre, un dernier octet repete, des octets qui repassent a moins de
    3 ms (copie rapide ou desordre de capture, que rien ne separe) et un
    segment qui en recouvre un autre ne sont pas comptes comme des
    retransmissions. Ils sont comptes a part (`renvois_hors_compte`), et un
    seul retire la tolerance : sans cette borne, un chemin mort ou un pair
    disparu ressortait sain des qu'il portait en plus un renvoi declare recu
    en double. Ensuite, aucun cote n'a reclame par trois accuses identiques
    de suite : une telle rafale dit qu'un segment n'est pas arrive a sa
    place, perte ou desordre.
  - Au moins 20 segments de donnees. En dessous, ce renvoi peut etre le seul
    temoin d'un chemin qui retarde : le scenario `jitter` ci-dessus tient en
    flux de 4 segments. 20 est un plancher choisi, pas mesure : rien n'a ete
    mesure entre ces 4 segments et les 62 des echanges du banc.

  Trois limites de lecture. A `-s 96`, le bloc DSACK d'un paquet IPv6 qui
  porte aussi l'horodatage est coupe et n'est pas vu (`capture.sh -s 256` le
  garde). Seuls les 256 derniers renvois de chaque sens sont rapproches d'un
  DSACK. Et `renvois_hors_compte` ne sert qu'a borner cette tolerance : un
  flux SANS retransmission comptee dont le SYN s'est perdu, dont le FIN n'est
  jamais acquitte ou dont le pair ne repond plus aux sondes sort toujours
  « transport sain ». Cet angle mort est anterieur a cette version et n'y est
  pas corrige.
- Un envoi du client que le serveur acquitte et auquel il ne repond pas n'est
  PAS une alerte. Le flux sort « Transport sain ; le dernier envoi du client
  est reste sans reponse », code de sortie 0, avec la duree de l'attente et ce
  qui l'a bornee (fin de la capture, fermeture par le client ou par le
  serveur). Le rapport console l'affiche avec sa preuve au lieu de le fondre
  dans la ligne des conversations saines. Dans une capture, une application
  muette, un long-poll en cours et un message qui n'attend pas de reponse ont
  la meme forme : sur deux ecoutes de serveurs en service, 24 flux sur 217
  finissaient sur un envoi acquitte, reste au moins 500 ms sans reponse quand
  la capture s'est arretee. La ligne apparait a partir de 500 ms, le seuil
  au-dela duquel une reponse arrivee est deja dite lente. Ses limites :
  - L'attente se mesure jusqu'au dernier paquet de la capture. Si rien n'y
    suit l'acquittement (capture filtree sur le seul flux, ou interface ou
    ce flux est seul), elle se reduit au delai de cet acquittement : la
    ligne n'apparait pas, sauf si cet accuse a lui-meme tarde 500 ms ou
    plus, et le flux sort « transport sain » comme avant. Sur le banc du
    03/12/2026, la ligne apparait dans 6 des 11 captures d'une application
    muette ; les 5 autres sont dans ce cas.
  - Un flux dont l'ouverture n'est pas dans la capture ne recoit pas cette
    ligne (22 des 24 flux ci-dessus).
  - Prise du cote du client, la capture ne dit pas si une reponse est partie
    du serveur et s'est perdue en route.
  - Toute donnee du serveur ferme l'attente : de deux requetes enchainees
    dont seule la premiere recoit sa reponse, la seconde n'est pas signalee.
  - La fermeture par le client borne l'attente : une requete suivie aussitot
    de son FIN (demi-fermeture) n'est pas signalee, meme si le serveur
    devait encore repondre. Un envoi emis apres la fermeture du serveur (FIN
    ou RST) n'ouvre pas d'attente.
  - L'attente part de l'envoi, pas de son acquittement : si c'est l'accuse
    qui a tarde, la duree affichee le contient, et la preuve donne ce delai.
  - Deux captures recollees en un fichier : le trou entre elles est compte
    comme une attente.
  - Une sonde de maintien d'un octet, emise par un client qui n'a encore
    envoye aucune donnee, est prise pour un envoi : la ligne peut alors
    apparaitre avec « 1 octets en tout ». Ce defaut de lecture est anterieur
    a cette version.
- Un palier de latence porte seulement par des segments envoyes seuls (un
  segment, rien d'autre en attente, acquitte tard) n'est pas signale : depuis
  un seul point de capture, un trajet qui s'allonge et un recepteur qui
  differe ses ACK donnent exactement les memes paquets. Un acquittement
  tardif couvrant plusieurs segments leve le doute, et le flux sort alors
  RESEAU. Une capture prise a l'autre extremite tranche aussi.
- Sens client/serveur estime par heuristique si la capture demarre en pleine
  session (signale dans le rapport).
- Le snapshot hote vient d'une seule machine (celle ou on a lance la capture).
  Il est pris a UN instant : il rate le process deja mort a la fin de la
  capture. La jointure Sysmon (Event ID 3), elle, est retroactive et le
  retrouve — voir « Jointure process » ci-dessous.
- Jointure process <-> flux : correspondance sur le quadruplet EXACT (les deux
  sens sont testes), TCP uniquement, avec 60 s de tolerance d'horloge entre la
  capture et le journal. Un port client reutilise pendant la capture produit
  plusieurs candidats : le plus proche du debut du flux est retenu, et le
  rapport signale l'ambiguite plutot que de la taire.
- Syslog RFC3164 (sans fuseau) : par defaut l'heure est interpretee dans le
  fuseau du poste d'analyse, et les horodatages concernes sont marques `~`
  dans le rapport. Une source en UTC lue depuis un poste en heure locale se
  decale alors HORS de la fenetre, et le rapport affiche « aucun changement
  detecte » — a lire comme « rien n'a ete retenu », pas comme « rien n'a
  change ». **Corriger avec `--syslog-tz`** (voir Usage) : les horodatages
  deviennent exacts, le `~` disparait et le delai avant l'incident est donne
  a la seconde.
- `--syslog-tz` avec un decalage FIXE (`+02:00`) est faux de part et d'autre
  d'un changement d'heure : un fichier qui traverse le passage a l'heure
  d'hiver sera mal date sur une moitie. Preferer un nom IANA
  (`Europe/Paris`), qui gere l'heure d'ete. Sur une heure ambigue (celle qui
  existe deux fois lors du retour a l'heure d'hiver), la premiere occurrence
  est retenue.
- **Strategie appliquee avec retard.** Un suspect est cherche jusqu'a 300 s
  avant le debut d'une transaction. Une strategie Intune modifiee plus tot
  n'est pas rattachee, meme si le poste ne l'a appliquee qu'ensuite.
- **Repere « precede l'incident ».** Dans la chronologie, il reste fonde sur
  le premier flux TCP en defaut, pas sur une resolution DNS ni sur une
  conversation UDP.
- **Avertissement d'horloge.** Il compare les changements a la premiere et a
  la derniere trame vues. Une trame aberrante, datee loin dans le futur, peut
  le faire taire.

## Roadmap

- v1.1 (fait) : timeline multi-sources — events Windows (EVTX/XML) + syslog
  pour repondre a "qu'est-ce qui a change dans l'infra juste avant ?".
- v1.2 (fait) : `--syslog-tz`, correlation changement->verdict, jointure
  process<->flux retroactive via Sysmon Event ID 3 — validee depuis sur un
  enregistrement Sysmon reel. Pour activer la source (console admin) :

  ```powershell
  sysmon -i -accepteula <chemin>\netverdict\capture\sysmon-netverdict.xml
  ```

  Cette configuration n'active QUE l'Event ID 3 (NetworkConnect), desactive par
  defaut dans le Sysmon livre avec Windows 11 24H2. Les 21 autres types
  d'evenements y sont en `onmatch="include"` sans aucune regle, ce qui les
  laisse eteints — on n'allume pas un journal complet pour une jointure.
- Rafales de journaux et fenetres de scan (fait) : voir plus bas.
- v2 : capture pilotee des deux cotes (client ET serveur) et comparaison.

## Rafales de journaux et fenetres de scan

Un serveur tombe quelques minutes apres un scan de vulnerabilites. Tout le monde
accuse le scan. Les journaux montrent une application en boucle d'erreur SQL a
900 lignes par minute : c'est elle qui l'a fait tomber. netverdict lit les deux
faits et, surtout, les place l'un par rapport a l'autre :

```
netverdict analyze loss.pcap --syslog central.log --syslog-tz UTC
```

* **Rafales de journaux** (`--syslog`) : un couple `(hote, programme)` qui ecrit
  au moins 200 lignes par minute, et au moins 20 fois sa propre base. Affichee
  avec son volume, sa duree, son pic et la ligne qui se repete.
* **Fenetres de scan** (lues dans la capture seule, sans option) : un meme client
  qui sonde 30 ports distincts ou plus d'un meme serveur en 120 s au plus,
  majoritairement des SYN sans donnees. Affichee avec son **debut et sa fin** —
  c'est la fin qui dedouane, et elle est aussi dans le JSON (`scans[].end`).
* Quand les deux sont la, une ligne tranche : « le scan s'est termine 180 s avant
  le debut de la rafale » ou « la rafale a commence pendant le scan ». Sans
  `--syslog-tz`, l'heure du syslog est devinee : la ligne s'arrondit alors a la
  minute (« environ 3 min ... (heure source approximative) ») plutot que
  d'annoncer des secondes, et la ligne de chevauchement porte le meme marqueur
  (« ... pendant le scan (heure source approximative) ») : un chevauchement lu
  sur une heure devinee est une coincidence probable, pas une mesure.

Ni l'un ni l'autre n'est un verdict. Ce sont des suspects rattaches aux flux,
aux resolutions DNS et aux conversations UDP qu'ils pourraient plausiblement
expliquer, et un scan termine avant le debut des
ennuis est exactement ce que le rapport sert a montrer. Pour rejouer la demo avec
une rafale dans le corpus : `python lab/gen_syslog_corpus.py --burst
app-billing:900:-180` (desactivee par defaut).

## Licence

GPL-2.0
