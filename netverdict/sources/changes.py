"""Import hors ligne de changements d'infrastructure, en JSON ou JSON Lines."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from datetime import date, datetime, timedelta, timezone
from itertools import chain
from pathlib import Path
from typing import TextIO

from ..i18n import DEFAULT_LANG, t
from ..timeline import CATEGORIES, SourceStats, TimelineEvent, _MAX_TEXT, clean_changes_text

# Bornes du calendrier UTC, sans appeler le localtime du systeme
# (les epochs negatifs sont notamment utiles sur les captures anonymisees).
_EPOCH_DAY = date(1970, 1, 1)
_MIN_TS = (date.min - _EPOCH_DAY).days * 86400
_END_TS = ((date.max - _EPOCH_DAY).days + 1) * 86400

# Les heures Graph et Intune ont sept decimales. Le lecteur accepte 1 a 9
# chiffres et fromisoformat conserve les six premiers sans arrondir. La troncature
# ISO et l'arrondi des heures de capture et de changement en secondes flottantes
# peuvent masquer un ecart de moins de 1,25 microseconde aux dates actuelles.
_ISO_STAMP = re.compile(
    r"(?P<date>[^Tt ]+)[Tt ]"
    r"(?P<clock>[0-9]{2}(?::?[0-9]{2}(?::?[0-9]{2}(?:[.,][0-9]{1,9})?)?)?)"
    r"(?P<zone>Z|[+-].+)?"
)
# Un meme decalage est compact (+013045) ou ponctue (+01:30:45).
# fromisoformat accepte +01:60 et le convertit silencieusement en +02:00.
_ISO_OFFSET = re.compile(
    r"(?P<sign>[+-])(?P<hours>[01][0-9]|2[0-3])"
    r"(?:(?P<sep>:?)(?P<minutes>[0-5][0-9])"
    r"(?:(?P=sep)(?P<seconds>[0-5][0-9])(?:[.,](?P<fraction>[0-9]{1,6}))?)?)?"
)


def _integer(digits: str) -> int | None:
    try:
        return int(digits)
    except ValueError:
        # Au-dela de la limite de chiffres de Python, json.loads perdrait
        # tout le tableau, meme si cet entier est dans un champ ignore.
        return None


def _reject_constant(token: str) -> None:
    # Le decodeur accepte par defaut ces extensions, meme dans un champ ignore.
    raise ValueError(f"constante JSON invalide : {token}")


def _records(stream: TextIO) -> Iterator[object]:
    first = next((line for line in stream if line.strip()), "")
    if first.lstrip().startswith("["):
        # Un tableau peut etre indente. Si sa syntaxe est cassee, les
        # frontieres des objets ne sont plus fiables : erreur de fichier.
        yield from json.loads(first + stream.read(), parse_int=_integer,
                              parse_constant=_reject_constant)
        return

    for line in chain((first,), stream):
        if not line.strip():
            continue
        try:
            yield json.loads(line, parse_int=_integer, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            # En JSON Lines, la prochaine ligne est toujours independante.
            yield None


def _iso_datetime(stamp: str) -> datetime:
    match = _ISO_STAMP.fullmatch(stamp)
    if not match:
        raise ValueError("date ISO avec heure attendue (neuf decimales au plus)")
    dt = datetime.fromisoformat(f"{match['date']}T{match['clock']}")
    zone = match["zone"]
    if zone is None:
        return dt
    if zone == "Z":
        return dt.replace(tzinfo=timezone.utc)
    offset = _ISO_OFFSET.fullmatch(zone)
    if not offset:
        raise ValueError("decalage ISO invalide")
    delta = timedelta(hours=int(offset["hours"]), minutes=int(offset["minutes"] or 0),
                      seconds=int(offset["seconds"] or 0),
                      microseconds=int((offset["fraction"] or "").ljust(6, "0")))
    return dt.replace(tzinfo=timezone(-delta if offset["sign"] == "-" else delta))


def _timestamp(value: object) -> tuple[float, bool]:
    if isinstance(value, str):
        dt = _iso_datetime(value.strip())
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
    if not isinstance(message, str):
        raise ValueError("message absent ou vide")
    # Des tabulations avant la coupe deviendraient des points au nettoyage.
    # Le texte utile doit se trouver dans la partie effectivement lisible.
    message = message[:_MAX_TEXT]
    if not message.strip():
        raise ValueError("message vide apres troncature")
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
    source = clean_changes_text(source.strip().lower()[:_MAX_TEXT]) or "changes"
    event = TimelineEvent(ts=ts, tz_known=tz_known, source=source,
                          host=clean_changes_text(host), ident=clean_changes_text(str(ident)),
                          message=clean_changes_text(message), severity=severity,
                          category="info" if unknown else category)
    if not event.message.strip():
        raise ValueError("message vide apres nettoyage et troncature")
    return event, unknown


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
        raise ValueError(t("err.changes_unreadable", lang,
                           path=clean_changes_text(str(path)),
                           e=clean_changes_text(str(detail)))) from exc

    if unknown_categories:
        stats.note = t("note.changes_unknown_category", lang, n=unknown_categories)
    elif stats.unparsed and not stats.parsed:
        stats.note = t("note.changes_no_usable_entries", lang)
    events.sort(key=lambda event: event.ts)
    return events, stats
