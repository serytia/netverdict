"""Jointure entre les flux et le snapshot d'etat hote pris a la capture.

Le snapshot (produit par netverdict/capture/capture.ps1 ou capture.sh) repond a la
question que le pcap seul ne peut pas trancher : QUI detient cette socket,
et dans quel etat etait la machine. C'est lui qui transforme un verdict
HOTE en verdict APP (process identifie, machine saine) ou OS (machine
saturee).

Format attendu (snapshot.json) :
{
  "host": "SRV-APP01", "os": "windows", "taken_at": "2026-07-24T14:03:22",
  "connections": [{"local_ip": "10.0.0.5", "local_port": 8443,
                   "remote_ip": "10.0.0.42", "remote_port": 51234,
                   "state": "ESTABLISHED", "pid": 4212, "process": "java"}],
  "top_cpu": [{"pid": 4212, "process": "java", "cpu_pct": 97.0}],
  "cpu_pct": 63.0, "mem_free_mb": 512, "disk_busy_pct": 98.0
}
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple, Optional

from .correlate import _norm_ip
from .i18n import DEFAULT_LANG, t
from .signals import FlowSignals
from .timeline import clean_changes_text


@dataclass
class HostContext:
    host: str
    process: Optional[str]       # process qui detient la socket du flux
    pid: Optional[int]
    cpu_pct: Optional[float]
    disk_busy_pct: Optional[float]
    mem_free_mb: Optional[float]
    process_cpu_pct: Optional[float]

    def summary(self, lang: str = DEFAULT_LANG) -> str:
        parts = []
        if self.process:
            p = t("host.socket_owner", lang, process=self.process)
            if self.pid:
                p += t("host.pid", lang, pid=self.pid)
            if self.process_cpu_pct is not None:
                p += t("host.process_cpu", lang, pct=self.process_cpu_pct)
            parts.append(p)
        if self.cpu_pct is not None:
            parts.append(t("host.cpu", lang, pct=self.cpu_pct))
        if self.disk_busy_pct is not None:
            parts.append(t("host.disk", lang, pct=self.disk_busy_pct))
        if self.mem_free_mb is not None:
            parts.append(t("host.mem_free", lang, mb=self.mem_free_mb))
        return f"[{self.host}] " + ", ".join(parts) if parts else ""


def _inattendu(champ: str, valeur, lang: str) -> ValueError:
    return ValueError(t("err.snapshot_value", lang, champ=champ, valeur=repr(valeur)[:60]))


def _objets(data: dict, champ: str, lang: str) -> list[dict]:
    """Une liste d'objets, vide si le champ manque ou s'il est vide.
    PowerShell 5.1 ecrit [null] la ou il n'y avait rien a lister."""
    brut = data.get(champ)
    if brut in (None, "", {}):
        return []
    if isinstance(brut, list):
        lus = [o for o in brut if o is not None]
        if all(isinstance(o, dict) for o in lus):
            return lus
    raise _inattendu(champ, brut, lang)


def _nombre(objet: dict, champ: str, en: type, lang: str):
    """Le champ, None s'il manque. Un nombre reste comme il est ecrit (12 ne
    devient pas 12.0 dans le JSON rendu), un texte est converti. « NaN » et
    l'infini ne mesurent rien, et n'ont pas d'ecriture en JSON."""
    v = objet.get(champ)
    if v is None or v == "":
        return None
    try:
        n = en(v)
        if not math.isfinite(n):
            return None
    except (TypeError, ValueError, OverflowError):
        raise _inattendu(champ, v, lang) from None
    return v if type(v) is int else n


def _nom(objet: dict, champ: str, lang: str) -> str:
    """Un nom ou une adresse, "" s'il manque. Nettoye ici, une fois : il vient
    d'un fichier, et finit dans un terminal."""
    v = objet.get(champ)
    if isinstance(v, (dict, list)):
        raise _inattendu(champ, v, lang)
    return clean_changes_text(str(v or ""))


class _Socket(NamedTuple):
    ip: str
    distant: tuple[str, int]           # port 0 : reliee a personne
    reservee: bool                     # « Bound » : n'ecoute pas non plus
    process: str
    pid: int


class HostSnapshot:
    # Les ecoutes sur toutes les adresses, par ordre de preference, pour un
    # flux IPv6 ou non : 0.0.0.0 n'accepte pas d'IPv6, « :: » prend souvent les
    # deux mais cede l'IPv4 a une socket qui ne fait que cela.
    _PARTOUT = {False: ("0.0.0.0", "::", ""), True: ("::", "")}

    # Une socket sans process proprietaire : TIME_WAIT/CLOSE_WAIT survivent au
    # process qui les a ouvertes, et l'OS les rattache alors a un pseudo-
    # process (Windows : "Idle" pid 0 ou "System" ; Linux : pas de users:()).
    # Afficher « socket detenue par Idle (pid 0) » n'est pas une attribution,
    # c'est du bruit qui ressemble a une reponse — et sur une capture reelle
    # ca designait un coupable inexistant (constate le 26/07). Mieux vaut ne
    # rien dire : l'absence d'attribution est une information honnete.
    _PSEUDO_PROCESS = {"idle", "system", "system idle process", "-", ""}

    def __init__(self, data: dict, lang: str = DEFAULT_LANG):
        if not isinstance(data, dict):
            raise _inattendu("snapshot", data, lang)
        self.host = _nom(data, "host", lang) or "?"
        self._mesures = {champ: _nombre(data, champ, float, lang)
                         for champ in ("cpu_pct", "disk_busy_pct", "mem_free_mb")}
        self._par_port: dict[int, list[_Socket]] = {}
        self._adresses: set[str] = set()
        for c in _objets(data, "connections", lang):
            # Tout est lu avant d'ecarter la ligne : une valeur illisible se
            # dit, meme la ou personne ne tient la socket.
            port, pid = (_nombre(c, champ, int, lang) for champ in ("local_port", "pid"))
            s = _Socket(ip=_norm_ip(_nom(c, "local_ip", lang)),
                        distant=(_norm_ip(_nom(c, "remote_ip", lang)),
                                 _nombre(c, "remote_port", int, lang) or 0),
                        reservee=_nom(c, "state", lang).lower() == "bound",
                        process=_nom(c, "process", lang), pid=pid)
            self._adresses.add(s.ip)
            if pid and s.process.strip().lower() not in self._PSEUDO_PROCESS:
                self._par_port.setdefault(port, []).append(s)
        self._cpu_by_pid = {}
        for p in _objets(data, "top_cpu", lang):
            pid, cpu = _nombre(p, "pid", int, lang), _nombre(p, "cpu_pct", float, lang)
            if cpu is not None:
                self._cpu_by_pid[pid] = float(cpu)

    @classmethod
    def load(cls, path: str | Path, lang: str = DEFAULT_LANG) -> "HostSnapshot":
        # utf-8-sig : PowerShell 5.1 ecrit l'UTF-8 avec BOM, json.loads
        # s'etrangle dessus ; -sig tolere les deux formes.
        try:
            return cls(json.loads(Path(path).read_text(encoding="utf-8-sig")), lang)
        except RecursionError as e:
            raise ValueError(str(e)) from None

    def _proprietaire(self, sig: FlowSignals) -> tuple[Optional[str], Optional[int]]:
        """(process, pid) de la socket du flux, None pour ce qu'on ignore.

        Le PORT seul ne suffit pas : un port-forward local (VBoxHeadless,
        ssh -L, docker-proxy) ecoute le meme numero qu'un service distant et
        se ferait attribuer le flux a tort (constate sur capture reelle).
        L'IP locale doit etre celle d'un bout du flux ; une ecoute wildcard
        reste acceptee, une IP differente est rejetee.

        Par ordre de preference : la socket de CE flux, reconnue a ses deux
        bouts ; l'ecoute qui a pu l'accepter ; une autre connexion du meme
        port, quand le flux etait deja fini a l'instant du snapshot ; un port
        seulement reserve. Cote serveur d'abord, le cas le plus courant.

        Les deux derniers ne valent que pour le port d'un service. Celui d'un
        client est ephemere : son flux fini, il passe a un autre programme.
        """
        bouts = ((_norm_ip(sig.server), sig.sport), (_norm_ip(sig.client), sig.cport))
        trouves: dict[tuple, set[tuple[str, int]]] = {}
        for cote, ((ip, port), en_face) in enumerate(zip(bouts, bouts[::-1])):
            # Le snapshot vient d'UNE machine. Si elle porte l'adresse d'en
            # face et pas celle-ci, son ecoute wildcard sert un autre service.
            ailleurs = en_face[0] in self._adresses and ip not in self._adresses
            ici = (ip,) if ailleurs else (ip, *self._PARTOUT[":" in ip])
            ephemere = cote == 1 and sig.direction_confident
            for s in self._par_port.get(port, []):
                lien = (0 if s.distant == en_face else 2 if s.distant[1]
                        else 3 if s.reservee else 1)
                if s.ip in ici and not (ephemere and lien > 1):
                    trouves.setdefault((lien, cote, ici.index(s.ip)), set()).add((s.process, s.pid))
        if not trouves:
            return None, None
        # Plusieurs workers d'un meme programme : son nom est sur, pas le pid.
        # Plusieurs programmes : en nommer un serait un tirage au sort.
        noms, pids = (set(x) for x in zip(*trouves[min(trouves)]))
        if len(noms) > 1:
            return None, None
        return noms.pop(), pids.pop() if len(pids) == 1 else None

    def context_for(self, sig: FlowSignals) -> Optional[HostContext]:
        # Sans proprietaire connu, les metriques machine restent renseignees :
        # elles, sont vraies.
        process, pid = self._proprietaire(sig)
        return HostContext(host=self.host, process=process, pid=pid,
                           process_cpu_pct=self._cpu_by_pid.get(pid) if pid else None,
                           **self._mesures)
