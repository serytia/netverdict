"""Export de changements date : lecture, fenetrage et suspects dans les deux rapports."""

import json
import time
from pathlib import Path

import pytest

from netverdict.cli import main
from netverdict.sources.changes import parse


FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("tableau", [True, False], ids=["tableau", "jsonl"])
def test_formats_champs_et_tri(tmp_path, tableau):
    objets = [
        {"ts": "1970-01-02T03:04:05.250+02:00", "message": "Service relance",
         "source": "intune", "host": "srv01", "ident": "P-17",
         "category": "service", "severity": 3, "extension": {"version": 4}},
        {"ts": 0.125, "message": "Strategie appliquee"},
        {"ts": "1970-01-01T00:00:00Z", "message": "A l'epoch"},
    ]
    # Meme extension et espaces initiaux : seul le contenu distingue les formats.
    texte = (json.dumps(objets, indent=2) if tableau
             else "\n\n".join(json.dumps(objet) for objet in objets))
    chemin = tmp_path / "export.txt"
    chemin.write_text(" \n\t" + texte + "\n", encoding="utf-8-sig")
    evenements, stats = parse(chemin)

    assert (stats.total_lines, stats.parsed, stats.unparsed) == (3, 3, 0)
    assert not stats.note
    debut, minimal, service = evenements
    # Un jour + 1 h 04 min 05,250 s depuis l'epoch.
    assert [e.ts for e in evenements] == [0.0, 0.125, 90245.25]
    assert all(e.tz_known for e in evenements)
    assert debut.message == "A l'epoch"
    assert (minimal.source, minimal.host, minimal.ident) == ("changes", "", "")
    assert (minimal.category, minimal.severity) == ("change", 0)
    assert (service.message, service.source, service.host, service.ident,
            service.category, service.severity) == (
        "Service relance", "intune", "srv01", "P-17", "service", 3)


def test_heure_sans_fuseau_reste_incertaine(tmp_path):
    chemin = tmp_path / "local.jsonl"
    chemin.write_text('{"ts":"2026-01-15T12:34:56","message":"Redemarrage"}',
                      encoding="utf-8")
    (evenement,), stats = parse(chemin)
    assert stats.parsed == 1
    assert evenement.tz_known is False
    # La valeur attendue suit le fuseau de la machine ou tourne la suite.
    assert evenement.ts == time.mktime((2026, 1, 15, 12, 34, 56, 0, 0, -1))


@pytest.mark.parametrize("tableau", [True, False], ids=["tableau", "jsonl"])
def test_rejets_par_enregistrement_sans_perdre_la_suite(tmp_path, tableau):
    # 1e400 est un nombre JSON valide qui deborde un flottant Python.
    # 253402300800 designe le premier instant de l'an 10000 en UTC.
    entier_trop_long = "9" * 6000
    objets = [
        '{"message":"Date absente"}',
        '{"ts":1}',
        '{"ts":"hier","message":"Date"}',
        '{"ts":"2026-01-15","message":"Heure absente"}',
        '{"ts":1e400,"message":"Epoch non fini"}',
        '{"ts":253402300800,"message":"Epoch hors calendrier"}',
        '{"ts":' + entier_trop_long + ',"message":"Epoch hors plage"}',
        '{"ts":true,"message":"Booleen"}',
        '{"ts":1,"message":"  "}',
        '{"ts":1,"message":42}',
        '{"ts":1,"message":"Niveau","severity":4}',
        'null',
        '{"ts":0,"message":"Dernier valide","extension":' + entier_trop_long + '}',
    ]
    texte = "[" + ",\n".join(objets) + "]" if tableau else "\n".join(objets)
    chemin = tmp_path / "export"
    chemin.write_text(texte, encoding="utf-8")
    evenements, stats = parse(chemin)
    assert [e.message for e in evenements] == ["Dernier valide"]
    assert (stats.total_lines, stats.parsed, stats.unparsed) == (13, 1, 12)


def test_source_externe_reste_sur_une_ligne(tmp_path):
    chemin = tmp_path / "export.json"
    objet = {"ts": 0, "source": "op\nsec", "message": "Rechargement"}
    chemin.write_text(json.dumps(objet), encoding="utf-8")
    (evenement,), _ = parse(chemin)
    assert evenement.source == "op.sec"


def test_cli_fenetre_suspects_et_avertissements(tmp_path, capsys):
    # slow_app.pcap : premier paquet a 0, dernier a 3 s + 2000 us.
    export = tmp_path / "policies"
    export.write_text(
        '{"ts":-900.001,"message":"Trop ancien"}\n'
        '{"ts":-900,"message":"Borne basse"}\n'
        'objet casse\n'
        '{"ts":-60,"message":"Service relance","source":"intune",'
        '"host":"srv01","category":"service","ident":"P-17"}\n'
        '{"ts":3.002,"message":"Borne haute","category":"info"}\n'
        '{"ts":3.003,"message":"Trop tard"}\n',
        encoding="utf-8")
    second = tmp_path / "inventaire"
    second.write_text('[{"ts":-1,"message":"Objet neutre","category":"inconnue"}]',
                      encoding="utf-8")
    args = ["analyze", str(FIXTURES / "slow_app.pcap"), "--lang", "fr",
            "--changes", str(export), "--changes", str(second)]

    assert main(args + ["--json"]) == 1
    rapport = json.loads(capsys.readouterr().out)
    timeline = rapport["timeline"]
    assert timeline["windowed"] is True
    assert [(e["ts"], e["message"], e["category"]) for e in timeline["events"]] == [
        (-900, "Borne basse", "change"), (-60, "Service relance", "service"),
        (-1, "Objet neutre", "info"), (3.002, "Borne haute", "info")]
    stats = timeline["stats"]
    premier = stats["changes:policies"]
    assert (premier["total_lines"], premier["parsed"], premier["unparsed"]) == (6, 5, 1)
    autre = stats["changes:inventaire"]
    assert (autre["total_lines"], autre["parsed"], autre["unparsed"]) == (1, 1, 0)
    assert "categorie inconnue" in autre["note"] and "info" in autre["note"]
    assert "1" in autre["note"]
    (flux,) = rapport["flows"]
    (suspect,) = flux["suspects"]
    assert (suspect["source"], suspect["ident"], suspect["message"]) == (
        "intune", "P-17", "Service relance")
    assert suspect["affinity"] is True and suspect["delay_s"] == 60

    assert main(args) == 1
    texte = capsys.readouterr().out
    # Le panneau du flux affiche lui aussi le suspect : verifier la section precise.
    avant, section = texte.split("Changements dans l'infra (fenetre de la capture)")
    assert "Service relance" in avant and "Service relance" in section
    assert "Borne basse" in section and "Objet neutre" not in texte
    assert "Trop ancien" not in texte and "Trop tard" not in texte
    assert "5/6 entrees lues, 1 illisibles" in section
    assert " ".join(autre["note"].split()) in " ".join(section.split())


def test_cli_cumule_syslog_et_changes(tmp_path, capsys):
    log = tmp_path / "fw.log"
    log.write_text("<134>1 1970-01-01T00:00:00Z fw01 firewalld 512 - - "
                   "Configuration reloaded: 42 rules applied\n", encoding="utf-8")
    export = tmp_path / "parc.jsonl"
    export.write_text('{"ts":0.5,"message":"Strategie appliquee","source":"intune"}\n',
                      encoding="utf-8")
    rc = main(["analyze", str(FIXTURES / "clean.pcap"), "--syslog", str(log),
               "--changes", str(export), "--json"])
    assert rc == 0
    timeline = json.loads(capsys.readouterr().out)["timeline"]
    assert [(e["ts"], e["source"]) for e in timeline["events"]] == [
        (0.0, "syslog"), (0.5, "intune")]
    assert {nom: (st["total_lines"], st["parsed"], st["unparsed"])
            for nom, st in timeline["stats"].items()} == {
        "syslog:fw.log": (1, 1, 0), "changes:parc.jsonl": (1, 1, 0)}


@pytest.mark.parametrize("contenu", [None, b'[{"ts":1,', b"\xff"],
                         ids=["absent", "tableau-tronque", "encodage"])
def test_fichier_illisible(tmp_path, capsys, contenu):
    chemin = tmp_path / "illisible.json"
    if contenu is not None:
        chemin.write_bytes(contenu)
    with pytest.raises(ValueError):
        parse(chemin)
    rc = main(["analyze", str(FIXTURES / "clean.pcap"), "--changes", str(chemin), "--json"])
    sortie = capsys.readouterr()
    assert rc == 2 and not sortie.out
    assert "--changes" in sortie.err and chemin.name in sortie.err


@pytest.mark.parametrize(("lang", "mot"), [("fr", "cumulable"), ("en", "repeatable")])
def test_aide_bilingue(monkeypatch, capsys, lang, mot):
    monkeypatch.setenv("NETVERDICT_LANG", lang)
    with pytest.raises(SystemExit) as exc:
        main(["analyze", "--help"])
    assert exc.value.code == 0
    aide = " ".join(capsys.readouterr().out.split()).lower()
    # La premiere mention figure dans l'usage, la derniere dans l'aide detaillee.
    description = aide.rsplit("--changes", 1)[1].split("--", 1)[0]
    assert "json" in description and mot in description


def test_cli_sans_source_sur_la_meme_capture(capsys):
    args = ["analyze", str(FIXTURES / "slow_app.pcap"), "--lang", "en"]
    assert main(args + ["--json"]) == 1
    rapport = json.loads(capsys.readouterr().out)
    assert "timeline" not in rapport
    assert all("suspects" not in flux for flux in rapport["flows"])
    assert main(args) == 1
    assert "Infrastructure changes" not in capsys.readouterr().out
