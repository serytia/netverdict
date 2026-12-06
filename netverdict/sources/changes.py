"""Import hors ligne de changements d'infrastructure, en JSON ou JSON Lines."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import date, datetime
from itertools import chain
from pathlib import Path
from typing import TextIO

from ..i18n import DEFAULT_LANG, t
from ..timeline import CATEGORIES, SourceStats, TimelineEvent, _clean

# Bornes du calendrier UTC, sans appeler le localtime du systeme
# (les epochs negatifs sont notamment utiles sur les captures anonymisees).
_EPOCH_DAY = date(1970, 1, 1)
_MIN_TS = (date.min - _EPOCH_DAY).days * 86400
_END_TS = ((date.max - _EPOCH_DAY).days + 1) * 86400


def _integer(digits: str) -> int | None:
    try:
        return int(digits)
    except ValueError:
        # Au-dela de la limite de chiffres de Python, json.loads perdrait
        # tout le tableau, meme si cet entier est dans un champ ignore.
        return None


def _records(stream: TextIO) -> Iterator[object]:
    first = next((line for line in stream if line.strip()), "")
    if first.lstrip().startswith("["):
        # Un tableau peut etre indente. Si sa syntaxe est cassee, les
        # frontieres des objets ne sont plus fiables : erreur de fichier.
        yield from json.loads(first + stream.read(), parse_int=_integer)
        return

    for line in chain((first,), stream):
        if not line.strip():
            continue
        try:
            yield json.loads(line, parse_int=_integer)
        except (ValueError, RecursionError):
            # En JSON Lines, la prochaine ligne est toujours independante.
            yield None


def _timestamp(value: object) -> tuple[float, bool]:
    if isinstance(value, str):
        stamp = value.strip()
        # fromisoformat accepte une date seule et lui invente minuit.
        # Un tel instant pourrait devenir un suspect par simple coincidence.
        if not any(separator in stamp for separator in ("T", "t", " ")):
            raise ValueError("heure absente de la date ISO")
        dt = datetime.fromisoformat(stamp)
        # Comme RFC3164, une heure naive utilise le fuseau local a cette
        # date. La timeline signalera l'incertitude jusque dans les suspects.
        ts = dt.timestamp()
        known = dt.tzinfo is not None
    elif type(value) in (int, float):
        # Les booleens JSON ne sont pas des nombres de secondes.
        ts = value
        known = True
    else:
        raise ValueError("horodatage absent ou invalide")
    if not _MIN_TS <= ts < _END_TS:
        # Ecarte aussi NaN et les infinis, qui fausseraient le fenetrage.
        raise ValueError("horodatage hors du calendrier")
    return float(ts), known


def _event(record: object) -> tuple[TimelineEvent, bool]:
    if not isinstance(record, dict):
        raise ValueError("objet attendu")
    ts, tz_known = _timestamp(record.get("ts"))
    message = record.get("message")
    if not isinstance(message, str) or not message.strip():
        raise ValueError("message absent ou vide")
    host = record.get("host", "")
    source = record.get("source", "changes")
    ident = record.get("ident", "")
    severity = record.get("severity", 0)
    if not isinstance(host, str) or not isinstance(source, str):
        raise ValueError("host et source doivent etre du texte")
    if type(ident) not in (str, int):
        raise ValueError("ident doit etre du texte ou un entier")
    if type(severity) is not int or not 0 <= severity <= 3:
        raise ValueError("severity doit etre un entier de 0 a 3")

    category = record.get("category", "change")
    unknown = not isinstance(category, str) or category not in CATEGORIES
    # La source vient du fichier et s'affiche au terminal, contrairement
    # aux noms constants des autres parseurs. Appliquer le meme nettoyage.
    source = _clean(source.strip().lower()) or "changes"
    return TimelineEvent(ts=ts, tz_known=tz_known, source=source, host=host,
                         ident=str(ident), message=message, severity=severity,
                         category="info" if unknown else category), unknown


def parse(path: str | Path,
          lang: str = DEFAULT_LANG) -> tuple[list[TimelineEvent], SourceStats]:
    """Un record est un element de tableau ou une ligne non vide de JSON Lines."""
    events: list[TimelineEvent] = []
    stats = SourceStats()
    unknown_categories = 0
    try:
        with Path(path).open(encoding="utf-8-sig") as stream:
            for record in _records(stream):
                stats.total_lines += 1
                try:
                    event, unknown = _event(record)
                except (ValueError, OSError, OverflowError):
                    stats.unparsed += 1
                    continue
                events.append(event)
                stats.parsed += 1
                unknown_categories += unknown
    except (OSError, ValueError, RecursionError) as exc:
        detail = exc.strerror if isinstance(exc, OSError) and exc.strerror else exc
        raise ValueError(
            t("err.changes_unreadable", lang, path=path, e=detail)) from exc

    if unknown_categories:
        stats.note = t("note.changes_unknown_category", lang, n=unknown_categories)
    events.sort(key=lambda event: event.ts)
    return events, stats
