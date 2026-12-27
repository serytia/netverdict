"""Moteur de regles : FlowSignals -> verdicts avec preuves et remediation.

Meme philosophie que des regles Wazuh : DECLARATIF. Une regle est de la
donnee (YAML), pas du code — lisible, diffable, extensible par l'utilisateur
sans toucher au moteur (--rules fichier.yaml en plus des builtin).

Une regle :
  - id, verdict (RESEAU|APP|OS|HOTE|AMBIGU|RAS), priority, confidence, title
  - when:   conditions all/any sur les champs de FlowSignals
  - unless: conditions inhibitrices (une seule vraie suffit a inhiber)
  - evidence: templates interpoles avec les signaux -> les preuves citees
  - remediation: texte redige a la main, jamais genere

Traduction (v0.6) : `title`/`evidence`/`remediation` portent le francais, et
les champs freres `title_en`/`evidence_en`/`remediation_en` l'anglais. Une
traduction absente retombe sur le francais — jamais d'erreur, jamais de trou
dans le rapport. Le champ `verdict` et le champ `confidence`, eux, ne sont PAS
traduits : ce sont des identifiants sur lesquels le JSON et les regles
utilisateur s'appuient (voir i18n.py).

Le mini-DSL de condition est volontairement pauvre : "champ op litteral".
Pas d'eval(), pas d'expressions arbitraires — une regle illisible est une
regle fausse en puissance.
"""

from __future__ import annotations

import math
import string
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, get_args, get_type_hints

import yaml

from ..dns import DnsSignals
from ..i18n import DEFAULT_LANG, LANGS, t
from ..signals import FlowSignals
from ..udp import UdpSignals

VERDICTS = {"RESEAU", "APP", "OS", "HOTE", "AMBIGU", "RAS"}

# Une regle s'evalue contre UN contrat de signaux. `flow` = FlowSignals (une
# conversation TCP), `dns` = DnsSignals (une resolution de nom). Le champ
# existe pour que le fichier `--rules` d'un utilisateur puisse contenir les
# deux : sans lui, une regle DNS serait sondee contre FlowSignals et
# exploserait au chargement sur « Champ inconnu: latency_ms » - message vrai
# mais incomprehensible pour qui vient d'ecrire une regle DNS parfaitement
# valide.
SCOPES = {"flow", "dns", "udp"}

_OPS = {
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    ">=": lambda a, b: a >= b,
    "<=": lambda a, b: a <= b,
    ">":  lambda a, b: a > b,
    "<":  lambda a, b: a < b,
}


class RuleError(ValueError):
    """Regle malformee : on echoue au CHARGEMENT, jamais a l'evaluation.
    Une regle qui casse pendant l'analyse produirait un verdict partiel
    silencieux — inacceptable pour un outil dont le produit est la confiance."""


def _parse_literal(tok: str) -> Any:
    low = tok.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("none", "null"):
        return None
    try:
        return int(tok)
    except ValueError:
        pass
    try:
        return float(tok)
    except ValueError:
        pass
    return tok.strip("\"'")


@dataclass
class Condition:
    fld: str
    op: str
    value: Any

    @classmethod
    def parse(cls, expr: str) -> "Condition":
        # Ordre de test : operateurs longs d'abord, sinon ">=" matche sur ">".
        for op in ("==", "!=", ">=", "<=", ">", "<"):
            if op in expr:
                left, right = expr.split(op, 1)
                fld = left.strip()
                if not fld or not fld.replace("_", "").isalnum():
                    raise RuleError(f"Champ invalide dans la condition: {expr!r}")
                return cls(fld=fld, op=op, value=_parse_literal(right.strip()))
        raise RuleError(f"Aucun operateur reconnu dans: {expr!r}")

    def eval(self, sig: dict) -> bool:
        if self.fld not in sig:
            raise RuleError(f"Champ inconnu: {self.fld!r} (typo dans la regle ?)")
        actual = sig[self.fld]
        # None ne se compare pas : seul ==/!= a un sens, les relations sont
        # fausses (un RTT non mesurable n'est ni grand ni petit).
        if actual is None and self.op not in ("==", "!="):
            return False
        if self.value is None or actual is None:
            return _OPS[self.op](actual, self.value) if self.op in ("==", "!=") else False
        try:
            return _OPS[self.op](actual, self.value)
        except TypeError:
            raise RuleError(
                f"Types incompatibles: {self.fld}={actual!r} {self.op} {self.value!r}")


@dataclass
class Clause:
    """Noeud all/any, un niveau d'imbrication libre (all de any de all...)."""
    mode: str                      # "all" | "any"
    children: list                 # Condition | Clause

    @classmethod
    def parse(cls, node: Any, default_mode: str = "all") -> "Clause":
        if isinstance(node, str):
            return cls(mode="all", children=[Condition.parse(node)])
        if isinstance(node, list):
            return cls(mode=default_mode,
                       children=[cls._parse_child(c) for c in node])
        if isinstance(node, dict) and len(node) == 1:
            mode = next(iter(node))
            if mode not in ("all", "any"):
                raise RuleError(f"Clause inconnue: {mode!r} (attendu all/any)")
            body = node[mode]
            if not isinstance(body, list):
                raise RuleError(f"'{mode}' doit contenir une liste")
            return cls(mode=mode, children=[cls._parse_child(c) for c in body])
        raise RuleError(f"Structure de condition invalide: {node!r}")

    @classmethod
    def _parse_child(cls, node: Any):
        if isinstance(node, str):
            return Condition.parse(node)
        return cls.parse(node)

    def eval(self, sig: dict) -> bool:
        results = (c.eval(sig) for c in self.children)
        return all(results) if self.mode == "all" else any(results)

    def valider(self, sig: dict) -> None:
        """Evalue TOUTES les conditions, sans court-circuit, pour le dry-run.

        `eval` s'arrete des la premiere condition fausse d'un `all` - c'est le
        comportement voulu a l'analyse, mais il rendait le controle de
        chargement partiel : une faute de frappe placee apres une condition
        fausse n'etait jamais atteinte, donc jamais signalee. La moitie des
        conditions des regles livrees n'etaient ainsi jamais eprouvees, et une
        regle utilisateur pouvait contenir un champ inexistant sans que
        `--rules` ne dise rien (revue du 15/08/2026).
        """
        for c in self.children:
            if isinstance(c, Clause):
                c.valider(sig)
            else:
                c.eval(sig)


class _EvidenceFormatter(string.Formatter):
    """Interpole les signaux dans les preuves en tolerant les None :
    '{rtt_ms_p50:.1f}' sur un RTT non mesure rend 'n/a' au lieu de crasher."""

    def get_value(self, key, args, kwargs):
        v = kwargs.get(key) if isinstance(key, str) else None
        return "n/a" if v is None else v

    def format_field(self, value, format_spec):
        if value == "n/a":
            return "n/a"
        return super().format_field(value, format_spec)


_FMT = _EvidenceFormatter()


def _interpole(phrase: str, signaux: dict) -> str:
    try:
        return _FMT.vformat(phrase, (), signaux)
    except (ValueError, TypeError, AttributeError, LookupError) as e:
        raise RuleError(f"gabarit fautif: {phrase!r} ({e})")


_BLOCS = (dict, list, set)


def _identifiant(v: Any) -> Any:
    """Un nombre fait un id valable, et il reste un nombre dans le JSON. Tout
    le reste devient du texte : sans guillemets, YAML lit 2026-12-27 comme une
    date, no comme un booleen, et .nan n'est egal a rien, pas meme a lui."""
    if v is None or isinstance(v, _BLOCS):
        raise RuleError(f"id de regle inutilisable: {v!r}")
    return v if type(v) is int or (type(v) is float and math.isfinite(v)) else str(v)


def _texte(d: dict, champ: str, defaut: Optional[str] = None) -> str:
    """Un champ de texte. YAML lit 404, yes ou une date sans guillemets comme
    autre chose que du texte : ils en redeviennent ici. Une liste ou un bloc a
    la place d'une phrase, en revanche, est une faute."""
    v = d.get(champ)
    if v is None:
        v = defaut
    if v is None or isinstance(v, _BLOCS):
        raise RuleError(f"Regle {d['id']!r}: {champ} attend un texte, pas {v!r}")
    return str(v)


def _ou_liste_vide(v: Any) -> Any:
    """Rien d'ecrit vaut une liste vide. `false` ou `0`, non : c'est une faute."""
    return [] if v in (None, "", {}) else v


def _phrases(d: dict, champ: str) -> list[str]:
    v = _ou_liste_vide(d.get(champ))
    if not isinstance(v, list) or not all(isinstance(p, str) for p in v):
        raise RuleError(f"Regle {d['id']!r}: {champ} attend une liste de phrases "
                        f"entre guillemets, pas {v!r}")
    return list(v)


@dataclass
class Rule:
    id: str
    verdict: str
    priority: int
    confidence: str
    title: str
    when: Clause
    unless: Optional[Clause]
    evidence: list[str]
    remediation: str
    scope: str = "flow"
    # Regle RAS « a dire ». Le rapport console agrege les conversations saines
    # en une ligne ; une regle RAS qui porte un FAIT (un envoi reste sans
    # reponse) serait alors invisible pour qui lit l'ecran. Avec notice, son
    # flux s'affiche avec sa preuve, comme un verdict. Ne change ni le verdict
    # ni le code de sortie.
    notice: bool = False
    # Traductions, par code de langue. Le francais reste dans les champs
    # ci-dessus (compatibilite : tout code existant lit `rule.title`).
    title_i18n: dict[str, str] = field(default_factory=dict)
    evidence_i18n: dict[str, list[str]] = field(default_factory=dict)
    remediation_i18n: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        if not isinstance(d, dict):
            raise RuleError(f"une regle est un bloc de champs, pas {d!r}")
        missing = {"id", "verdict", "title", "when"} - set(d)
        if missing:
            raise RuleError(f"Regle {d.get('id', '?')!r}: champs manquants {missing}")
        ident = _identifiant(d["id"])
        if _texte(d, "verdict") not in VERDICTS:
            raise RuleError(f"Regle {d['id']!r}: verdict {d['verdict']!r} inconnu "
                            f"(attendu: {sorted(VERDICTS)})")
        scope = d.get("scope", "flow")
        if not isinstance(scope, str) or scope not in SCOPES:
            raise RuleError(f"Regle {d['id']!r}: scope {scope!r} inconnu "
                            f"(attendu: {sorted(SCOPES)})")
        notice = d.get("notice", False)
        if not isinstance(notice, bool):
            raise RuleError(f"Regle {d['id']!r}: notice vaut true ou false, "
                            f"pas {notice!r}")
        try:
            priorite = int(d.get("priority", 50))
        except (TypeError, ValueError, OverflowError):
            raise RuleError(f"Regle {d['id']!r}: priority attend un nombre, "
                            f"pas {d['priority']!r}")
        # Champs freres `<champ>_<lang>` pour toute langue connue autre que le
        # francais, qui est porte par le champ nu. Une regle utilisateur qui
        # n'en fournit aucun reste parfaitement valide : elle sortira en
        # francais quelle que soit --lang, ce qui est honnete et ne casse rien.
        titres, preuves, remedes = {}, {}, {}
        for lang in LANGS:
            # Le champ nu (title/evidence/remediation) porte TOUJOURS le
            # francais, quelle que soit DEFAULT_LANG (voir docstring de la
            # classe) : comparer a DEFAULT_LANG ici sautait "en" une fois le
            # defaut passe a l'anglais, et les regles builtin (qui ne
            # fournissent que title_en/evidence_en/remediation_en) se
            # retrouvaient sans aucune traduction enregistree -> title_for
            # ("en") repliait sur le francais. Bug reel revele par le
            # changement de DEFAULT_LANG, corrige ici (pas un contournement
            # de test : le champ nu est fixe en francais par construction).
            if lang == "fr":
                continue
            if titre := _texte(d, f"title_{lang}", ""):
                titres[lang] = titre
            if phrases := _phrases(d, f"evidence_{lang}"):
                preuves[lang] = phrases
            if remede := _texte(d, f"remediation_{lang}", "").strip():
                remedes[lang] = remede
        sauf = _ou_liste_vide(d.get("unless"))
        return cls(
            id=ident,
            scope=scope,
            verdict=d["verdict"],
            priority=priorite,
            confidence=_texte(d, "confidence", "moyenne"),
            title=_texte(d, "title"),
            when=Clause.parse(d["when"]),
            unless=Clause.parse({"any": sauf}) if sauf != [] else None,
            evidence=_phrases(d, "evidence"),
            remediation=_texte(d, "remediation", "").strip(),
            notice=notice,
            title_i18n=titres,
            evidence_i18n=preuves,
            remediation_i18n=remedes,
        )

    # --- acces localise ; repli sur le francais, jamais d'exception ---------

    def title_for(self, lang: str = DEFAULT_LANG) -> str:
        return self.title_i18n.get(lang) or self.title

    def evidence_for(self, lang: str = DEFAULT_LANG) -> list[str]:
        return self.evidence_i18n.get(lang) or self.evidence

    def remediation_for(self, lang: str = DEFAULT_LANG) -> str:
        return self.remediation_i18n.get(lang) or self.remediation


@dataclass
class Match:
    rule: Rule
    evidence: list[str]
    remediation: str = ""          # remediation de la regle, interpolee
    # Titre deja localise. Porte par le Match et non relu depuis la regle :
    # l'appelant qui affiche n'a pas a savoir dans quelle langue l'analyse a
    # tourne, et le JSON ne peut pas diverger de la console.
    title: str = ""

    @property
    def verdict(self) -> str: return self.rule.verdict

    def __post_init__(self):
        if not self.title:
            self.title = self.rule.title


@dataclass
class FlowVerdict:
    signals: FlowSignals
    matches: list[Match] = field(default_factory=list)   # tri par priorite desc

    @property
    def primary(self) -> Optional[Match]:
        return self.matches[0] if self.matches else None

    @property
    def verdict(self) -> str:
        return self.primary.verdict if self.primary else "RAS"


def load_rules(extra_files: Optional[list[str | Path]] = None) -> list[Rule]:
    """Regles de flux TCP (scope `flow`) : builtin.yaml + fichiers utilisateur."""
    return _load([Path(__file__).parent / "builtin.yaml"], extra_files,
                 scope="flow", signaux=FlowSignals)


def load_dns_rules(extra_files: Optional[list[str | Path]] = None) -> list[Rule]:
    """Regles de resolution DNS (scope `dns`) : dns.yaml + fichiers utilisateur.

    Les memes fichiers `--rules` sont relus ici : une regle utilisateur est
    routee par son `scope`, pas par le fichier ou elle se trouve."""
    return _load([Path(__file__).parent / "dns.yaml"], extra_files,
                 scope="dns", signaux=DnsSignals)


def load_udp_rules(extra_files: Optional[list[str | Path]] = None) -> list[Rule]:
    """Regles de conversation UDP (scope `udp`) : udp.yaml + utilisateur."""
    return _load([Path(__file__).parent / "udp.yaml"], extra_files,
                 scope="udp", signaux=UdpSignals)


def _regles_du_fichier(f: Path) -> list:
    """Un fichier absent, illisible ou mal forme est une RuleError comme les
    autres. Sans cela, une faute de frappe sur --rules sortait en trace, avec
    le code 1 : celui d'un verdict."""
    try:
        doc = yaml.safe_load(f.read_text(encoding="utf-8"))
    except OSError as e:
        raise RuleError(f"{f}: {e.strerror or e}")
    except (yaml.YAMLError, ValueError, RecursionError) as e:
        raise RuleError(f"{f}: {' '.join(str(e).split())}")
    if doc in (None, "", []):            # fichier vide, ou tout en commentaire
        doc = {}
    regles = _ou_liste_vide(doc.get("rules")) if isinstance(doc, dict) else None
    if not isinstance(regles, list):
        raise RuleError(f"{f}: une liste de regles est attendue sous `rules:`")
    return regles


# Les phrases toutes faites qu'`evaluate` ajoute aux signaux d'un flux, pour
# les preuves seulement.
_CONTEXTES = dict.fromkeys(("rtt_context", "dsack_context", "echanges_context"), "")


def _sondes(classe) -> list[dict]:
    """Deux jeux de signaux pour eprouver une regle : les valeurs par defaut,
    puis les memes avec les champs facultatifs remplis d'une valeur de leur
    type. A None, un champ echappe aux comparaisons comme aux gabarits : la
    faute n'y sortait qu'au premier flux ou il est mesure."""
    vide, pleine = classe(), classe()
    for nom, genre in get_type_hints(classe).items():
        if getattr(pleine, nom) is None:
            setattr(pleine, nom, get_args(genre)[0](1))
    return [vide.as_dict(), pleine.as_dict()]


def _load(base: list[Path], extra_files: Optional[list[str | Path]],
          scope: str, signaux: type) -> list[Rule]:
    files = list(base) + [Path(p) for p in (extra_files or [])]
    rules: list[Rule] = []
    seen_ids: set[str] = set()
    # Dry-run de chaque regle sur des signaux de synthese : une typo de champ
    # explose ICI, au chargement, pas au milieu d'une analyse.
    sondes = _sondes(signaux)
    for f in files:
        for d in _regles_du_fichier(f):
            try:
                r = Rule.from_dict(d)
            except RecursionError:       # `when: &a [*a]`
                raise RuleError(f"{f}: une regle dont un bloc se contient lui-meme")
            if r.scope != scope:
                continue                 # elle sera chargee par l'autre etage
            if r.id in seen_ids:
                raise RuleError(f"Id de regle duplique: {r.id!r} (dans {f.name})")
            seen_ids.add(r.id)
            try:
                # `valider` et non `eval` : sans court-circuit, sinon la
                # moitie des conditions ne sont jamais eprouvees (voir
                # Clause.valider).
                for sonde in sondes:
                    r.when.valider(sonde)
                    if r.unless is not None:
                        r.unless.valider(sonde)
                    # TOUTES les langues sont eprouvees, pas seulement le
                    # francais : une accolade fautive dans une traduction doit
                    # exploser au chargement comme n'importe quelle autre
                    # faute de regle. Sans ca, elle attendrait le premier
                    # --lang en, c'est a dire le pire moment (en pleine
                    # analyse d'incident).
                    for lang in LANGS:
                        for phrase in (*r.evidence_for(lang),
                                       r.remediation_for(lang)):
                            _interpole(phrase, {**sonde, **_CONTEXTES})
            except RuleError as e:
                raise RuleError(f"Regle {r.id!r} ({f.name}): {e}")
            rules.append(r)
    return rules


# Une capture de triage contient surtout des flux sains ou anodins ; on ne
# rend un AMBIGU par defaut que si le flux presente une anomalie qu'aucune
# regle n'explique — sinon le rapport noierait le signal sous le bruit.
def _has_unexplained_anomaly(s: FlowSignals) -> bool:
    return (s.retrans_total > 0
            or s.zw_from_client + s.zw_from_server > 0
            or s.rst_midstream
            or (s.syn_count > 0 and not s.synack_seen))


AMBIGU_FALLBACK = Rule(
    id="fallback-ambigu",
    verdict="AMBIGU",
    priority=0,
    confidence="basse",
    title="Anomalies presentes mais tableau incomplet",
    when=Clause(mode="all", children=[]),
    unless=None,
    evidence=[
        "retrans={retrans_total} dsack={retrans_inutiles} "
        "hors_compte={renvois_hors_compte} "
        "zw={zw_from_client}+{zw_from_server} "
        "rst_midstream={rst_midstream} syn={syn_count} synack={synack_seen}",
    ],
    remediation=(
        "La capture ne suffit pas a trancher. Refaire une capture plus longue "
        "englobant le debut de l'incident, idealement des deux cotes "
        "(client ET serveur) avec 'netverdict capture' pour joindre l'etat hote."
    ),
    title_i18n={"en": "Anomalies present but the picture is incomplete"},
    # La preuve est un vidage de compteurs : les noms de champs sont ceux du
    # moteur, il n'y a rien a traduire.
    evidence_i18n={},
    remediation_i18n={"en": (
        "The capture is not enough to decide. Take a longer capture covering "
        "the start of the incident, ideally from both sides (client AND "
        "server) with 'netverdict capture' to attach the host state."
    )},
)


def _matches_for(sig_dict: dict, rules: list[Rule], lang: str) -> list[Match]:
    """Confronte un jeu de signaux a des regles. Ne connait ni les flux ni le
    DNS : c'est ce qui permet aux deux etages de partager le meme moteur."""
    matches: list[Match] = []
    for r in rules:
        if not r.when.children:
            continue
        if not r.when.eval(sig_dict):
            continue
        if r.unless is not None and r.unless.eval(sig_dict):
            continue
        ev = [_interpole(phrase, sig_dict) for phrase in r.evidence_for(lang)]
        matches.append(Match(
            rule=r, evidence=ev, title=r.title_for(lang),
            remediation=_interpole(r.remediation_for(lang), sig_dict)))
    matches.sort(key=lambda m: -m.rule.priority)
    return matches


@dataclass
class DnsVerdict:
    """Pendant de FlowVerdict pour une resolution de nom."""

    signals: DnsSignals
    matches: list[Match] = field(default_factory=list)
    # Borne de correlation pour une resolution sans reponse. Elle ne fait
    # pas partie des signaux du moteur ni du JSON.
    t_last_attempt: Optional[float] = None

    @property
    def primary(self) -> Optional[Match]:
        return self.matches[0] if self.matches else None

    @property
    def verdict(self) -> str:
        return self.primary.verdict if self.primary else "RAS"


def evaluate_dns(all_signals: list[DnsSignals], rules: list[Rule],
                 lang: str = DEFAULT_LANG, *,
                 last_attempts: Optional[Iterable[float]] = None) -> list[DnsVerdict]:
    verdicts = [DnsVerdict(signals=s, matches=_matches_for(s.as_dict(), rules, lang))
                for s in all_signals]
    if last_attempts is not None:
        for dv, ts in zip(verdicts, last_attempts, strict=True):
            dv.t_last_attempt = ts
    return verdicts


@dataclass
class UdpVerdict:
    """Pendant de FlowVerdict pour une conversation UDP."""

    signals: UdpSignals
    matches: list[Match] = field(default_factory=list)

    @property
    def primary(self) -> Optional[Match]:
        return self.matches[0] if self.matches else None

    @property
    def verdict(self) -> str:
        return self.primary.verdict if self.primary else "RAS"


def evaluate_udp(all_signals: list[UdpSignals], rules: list[Rule],
                 lang: str = DEFAULT_LANG) -> list[UdpVerdict]:
    return [UdpVerdict(signals=s, matches=_matches_for(s.as_dict(), rules, lang))
            for s in all_signals]


def evaluate(all_signals: list[FlowSignals], rules: list[Rule],
             lang: str = DEFAULT_LANG) -> list[FlowVerdict]:
    out: list[FlowVerdict] = []
    for s in all_signals:
        sig_dict = s.as_dict()
        # Contexte de la preuve seulement. Les signaux JSON restent independants
        # de la langue, et le nombre de mesures exclues est propre a ce flux.
        contexte = ""
        if s.rtt_leg:
            hote = s.server if s.rtt_leg == "server" else s.client
            contexte = t("rtt.leg", lang, host=hote)
            if s.rtt_samples_carried:
                cle = "rtt.carried.one" if s.rtt_samples_carried == 1 else "rtt.carried"
                contexte += t(cle, lang, n=s.rtt_samples_carried)
        sig_dict["rtt_context"] = contexte
        # Meme principe pour les renvois que le pair a declares recus en
        # double : un flux reste « transport sain » quand son seul renvoi est
        # dans ce cas et que la capture ne montre aucun autre paquet reemis,
        # et la preuve doit alors dire pourquoi le taux affiche depasse le
        # seuil. Sinon elle dit seulement combien ils sont, et combien de
        # paquets reemis restent hors du compte.
        dsack = ""
        if s.retrans_inutiles:
            if s.retrans_total == 1 and s.renvois_hors_compte == 0:
                dsack = t("retrans.dsack.seul", lang)
            else:
                dsack = t("retrans.dsack", lang, n=s.retrans_inutiles,
                          total=s.retrans_total)
                if s.renvois_hors_compte:
                    dsack += t("retrans.hors_compte", lang,
                               n=s.renvois_hors_compte)
        sig_dict["dsack_context"] = dsack
        # « 0 echange repondu, reponse la plus lente n/a ms » ne se lit pas.
        if s.exchanges and s.ttfb_ms_max is not None:
            echanges = t("echanges.repondus", lang, n=s.exchanges,
                         ms=f"{s.ttfb_ms_max:.0f}")
        else:
            echanges = t("echanges.aucun", lang)
        sig_dict["echanges_context"] = echanges
        matches = _matches_for(sig_dict, rules, lang)
        if not matches and _has_unexplained_anomaly(s):
            ev = [_FMT.vformat(t, (), sig_dict)
                  for t in AMBIGU_FALLBACK.evidence_for(lang)]
            matches.append(Match(rule=AMBIGU_FALLBACK, evidence=ev,
                                 title=AMBIGU_FALLBACK.title_for(lang),
                                 remediation=AMBIGU_FALLBACK.remediation_for(lang)))
        out.append(FlowVerdict(signals=s, matches=matches))
    return out
