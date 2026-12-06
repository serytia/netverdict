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
    assert "source_file" not in timeline["events"][0]
    assert timeline["events"][1]["source_file"] == "changes:parc.jsonl"
    assert {nom: (st["total_lines"], st["parsed"], st["unparsed"])
            for nom, st in timeline["stats"].items()} == {
        "syslog:fw.log": (1, 1, 0), "changes:parc.jsonl": (1, 1, 0)}

    args = ["analyze", str(FIXTURES / "slow_app.pcap"), "--syslog", str(log), "--json"]
    assert main(args) == 1
    (suspect_syslog,) = json.loads(capsys.readouterr().out)["flows"][0]["suspects"]
    assert "source_file" not in suspect_syslog
    assert main(args + ["--changes", str(export)]) == 1
    suspects = json.loads(capsys.readouterr().out)["flows"][0]["suspects"]
    (syslog_mixte,) = [entree for entree in suspects if entree["source"] == "syslog"]
    assert syslog_mixte == suspect_syslog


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


def test_message_vide_apres_coupe_ne_devient_pas_suspect(tmp_path, capsys):
    export = tmp_path / "longueurs.json"
    objets = [
        {"ts": -2, "message": " " * 300 + "X", "ident": "perdu"},
        {"ts": -2, "message": "\t" * 300 + "X", "ident": "tabulations"},
        {"ts": -1, "message": " " * 299 + "XZ", "ident": "visible"},
    ]
    export.write_text(json.dumps(objets), encoding="utf-8")
    assert main(["analyze", str(FIXTURES / "slow_app.pcap"),
                 "--changes", str(export), "--json"]) == 1
    rapport = json.loads(capsys.readouterr().out)
    stats = rapport["timeline"]["stats"]["changes:longueurs.json"]
    assert (stats["total_lines"], stats["parsed"], stats["unparsed"]) == (3, 1, 2)
    (evenement,) = rapport["timeline"]["events"]
    (suspect,) = rapport["flows"][0]["suspects"]
    for entree in (evenement, suspect):
        assert entree["ident"] == "visible" and entree["message"].strip() == "X"


@pytest.mark.parametrize(("lang", "illisible", "hors_fenetre", "rejet", "conclusion"), [
    ("fr", "aucune entree exploitable", "aucun changement d'infrastructure retenu",
     "toutes les entrees de ce fichier ont ete rejetees", "n'expliquent pas l'incident"),
    ("en", "no usable entries", "no infrastructure changes retained",
     "all entries in this file were rejected", "do not explain the incident"),
])
def test_tout_rejete_differe_de_tout_hors_fenetre(tmp_path, capsys, lang, illisible,
                                                 hors_fenetre, rejet, conclusion):
    export = tmp_path / "export.jsonl"
    export.write_text('{"message":"Sans date"}\n{}\n', encoding="utf-8")
    args = ["analyze", str(FIXTURES / "slow_app.pcap"), "--lang", lang,
            "--changes", str(export)]
    assert main(args + ["--json"]) == 1
    timeline = json.loads(capsys.readouterr().out)["timeline"]
    stats = timeline["stats"]["changes:export.jsonl"]
    assert timeline["events"] == []
    assert (stats["parsed"], stats["unparsed"]) == (0, 2)
    assert rejet in stats["note"].lower()
    assert main(args) == 1
    texte = " ".join(capsys.readouterr().out.lower().split())
    assert illisible in texte and rejet in texte and conclusion not in texte

    # Meme capture, meme section vide, mais l'export a bien ete lu cette fois.
    export.write_text('{"ts":3600,"message":"Apres la capture"}\n', encoding="utf-8")
    assert main(args) == 1
    texte = " ".join(capsys.readouterr().out.lower().split())
    assert hors_fenetre in texte and illisible not in texte and rejet not in texte


def test_demi_codets_isoles_dans_chacun_des_quatre_champs(tmp_path, capsys):
    export = tmp_path / "texte.json"
    # Une lettre entre les deux demi-codets les empeche de former une paire.
    # Le dernier caractere forme une vraie paire JSON et doit etre conserve.
    champs = ("message", "source", "host", "ident")
    valeur = "a\ud800b\udcffc\U0001f600"
    attendu = "a.b.c\U0001f600"
    objet = {champ: valeur for champ in champs}
    objet["ts"] = 0
    export.write_text(json.dumps([objet], ensure_ascii=True), encoding="utf-8")
    (evenement,), stats = parse(export)
    assert (stats.parsed, stats.unparsed) == (1, 0)
    for champ in champs:
        texte = getattr(evenement, champ)
        assert texte.encode("utf-8", errors="strict") == attendu.encode("utf-8")

    assert main(["analyze", str(FIXTURES / "slow_app.pcap"),
                 "--changes", str(export), "--json"]) == 1
    rapport = json.loads(capsys.readouterr().out.encode("utf-8", errors="strict"))
    (evenement_json,) = rapport["timeline"]["events"]
    (suspect_json,) = rapport["flows"][0]["suspects"]
    for entree in (evenement_json, suspect_json):
        assert [entree[champ] for champ in champs] == [attendu] * 4


def test_provenance_de_lecture_apres_permutation_de_fichiers_homonymes(tmp_path, capsys):
    fichiers = [tmp_path / site / "policies" for site in ("nord", "sud")]
    for chemin in fichiers:
        chemin.parent.mkdir()
    args = ["analyze", str(FIXTURES / "slow_app.pcap"), "--lang", "en",
            "--changes", str(fichiers[0]), "--changes", str(fichiers[1])]
    for messages in (("Plan A", "Plan B"), ("Plan B", "Plan A")):
        for chemin, message in zip(fichiers, messages):
            # Chaque operation garde sa date, sa source declaree et son message.
            # Seul le fichier qui la porte change entre les deux lectures.
            objet = {"ts": -1 if message == "Plan A" else -2, "source": "intune",
                     "message": message, "source_file": "changes:forge"}
            chemin.write_text(json.dumps(objet), encoding="utf-8")
        assert main(args + ["--json"]) == 1
        rapport = json.loads(capsys.readouterr().out)
        attendus = {messages[0]: "changes:policies", messages[1]: "changes:policies#2"}
        assert set(rapport["timeline"]["stats"]) == set(attendus.values())
        for entrees in (rapport["timeline"]["events"], rapport["flows"][0]["suspects"]):
            assert len(entrees) == 2
            assert {e["source"] for e in entrees} == {"intune"}
            assert {e["message"]: e["source_file"] for e in entrees} == attendus

    assert main(args) == 1
    panneau, section = capsys.readouterr().out.split("Infrastructure changes (capture window)")
    for cle in ("changes:policies", "changes:policies#2"):
        assert f"[{cle}]" in panneau and f"[{cle}]" in section


@pytest.mark.parametrize("constante", ["NaN", "Infinity", "-Infinity"])
@pytest.mark.parametrize("tableau", [True, False], ids=["tableau", "jsonl"])
def test_constantes_non_json_dans_un_champ_ignore(tmp_path, tableau, constante):
    valide = '{"ts":0,"message":"Lu","extension":{"valeur":"NaN"}}'
    invalide = '{"ts":1,"message":"Rejet","extension":{"valeur":' + constante + '}}'
    export = tmp_path / "constantes"
    if tableau:
        export.write_text("[" + ",".join((valide, invalide, valide)) + "]", encoding="utf-8")
        with pytest.raises(ValueError):
            parse(export)
    else:
        export.write_text("\n".join((valide, invalide, valide)), encoding="utf-8")
        evenements, stats = parse(export)
        assert [e.message for e in evenements] == ["Lu", "Lu"]
        assert (stats.total_lines, stats.parsed, stats.unparsed) == (3, 2, 1)


def test_decalages_invalides_rejetes_sans_normalisation(tmp_path):
    export = tmp_path / "decalages.json"
    offsets = ("+01:60", "-00:60", "+0160", "+00:00:60", "+24:00",
               "+00:00:00.2500001", "+00:59", "-00:59",
               "+00:00:00.250000", "-00:00:00.250000")
    objets = [{"ts": "1970-01-02T00:00:00" + offset, "message": offset}
              for offset in offsets]
    export.write_text(json.dumps(objets), encoding="utf-8")
    evenements, stats = parse(export)
    assert [(e.message, e.ts) for e in evenements] == [
        ("+00:59", 86400 - 59 * 60), ("+00:00:00.250000", 86399.75),
        ("-00:00:00.250000", 86400.25), ("-00:59", 86400 + 59 * 60)]
    assert (stats.total_lines, stats.parsed, stats.unparsed) == (10, 4, 6)


def test_fenetre_apres_troncature_iso_a_la_microseconde(tmp_path, capsys):
    export = tmp_path / "precision.json"
    objets = [
        {"ts": "1970-01-01T00:00:03.002000Z", "message": "Dernier paquet"},
        {"ts": "1970-01-01T00:00:03,002000999Z", "message": "Ramene sur la borne"},
        {"ts": "1970-01-01T00:00:03.002001001Z", "message": "Reste dehors"},
    ]
    export.write_text(json.dumps(objets), encoding="utf-8")
    assert main(["analyze", str(FIXTURES / "slow_app.pcap"),
                 "--changes", str(export), "--json"]) == 1
    timeline = json.loads(capsys.readouterr().out)["timeline"]
    stats = timeline["stats"]["changes:precision.json"]
    assert (stats["parsed"], stats["unparsed"]) == (3, 0)
    assert [(e["ts"], e["message"]) for e in timeline["events"]] == [
        (3.002, "Dernier paquet"), (3.002, "Ramene sur la borne")]


def test_heure_graph_a_sept_decimales_tronquee(tmp_path):
    export = tmp_path / "intune.jsonl"
    export.write_text('{"ts":"2026-12-06T09:12:34.1234567Z","message":"Strategie"}',
                      encoding="utf-8")
    (evenement,), stats = parse(export)
    assert (stats.parsed, stats.unparsed) == (1, 0)
    # 20793 jours depuis 1970, puis 9 h 12 min 34 s UTC.
    assert evenement.ts == 1_796_548_354.123456
    assert evenement.tz_known is True


def test_dix_decimales_iso_rejetees(tmp_path):
    export = tmp_path / "precision.jsonl"
    export.write_text('{"ts":"1970-01-01T00:00:00.1234567890Z","message":"Dix"}\n'
                      '{"ts":"1970-01-01T00:00:00.1Z","message":"Suivant"}\n',
                      encoding="utf-8")
    evenements, stats = parse(export)
    assert (stats.total_lines, stats.parsed, stats.unparsed) == (2, 1, 1)
    assert [(e.ts, e.message) for e in evenements] == [(0.1, "Suivant")]


def test_separateurs_et_marques_bidi_preservent_le_texte_legitime(tmp_path):
    export = tmp_path / "rtl.jsonl"
    hebreu = "\u05e9\u05dc\u05d5\u05dd"
    arabe = "\u0645\u0631\u062d\u0628\u0627"
    marques = "\u2028\u2029\u061c\u200e\u202e\u2066\u206f"
    champs = ("message", "source", "host", "ident")
    objet = {champ: hebreu + marques + arabe for champ in champs}
    objet["ts"] = 0
    export.write_text(json.dumps(objet, ensure_ascii=False), encoding="utf-8")
    (evenement,), stats = parse(export)
    assert (stats.parsed, stats.unparsed) == (1, 0)
    for champ in champs:
        assert getattr(evenement, champ) == hebreu + "......." + arabe


def test_nom_de_fichier_nettoye_seulement_a_l_affichage(tmp_path, capsys):
    # Ces caracteres de controle visuel sont autorises dans un nom meme sous Windows.
    export = tmp_path / "avant\u2028\u061cfin.jsonl"
    export.write_text('{"ts":0,"message":"Ouvert"}', encoding="utf-8")
    autre = tmp_path / "avant..fin.jsonl"
    autre.write_text('{}\n{"ts":1,"message":"Autre fichier"}\n', encoding="utf-8")
    args = ["analyze", str(FIXTURES / "slow_app.pcap"),
            "--changes", str(export), "--changes", str(autre)]
    assert main(args + ["--json"]) == 1
    rapport = json.loads(capsys.readouterr().out)
    stats = rapport["timeline"]["stats"]
    assert {nom: (st["total_lines"], st["parsed"], st["unparsed"])
            for nom, st in stats.items()} == {
        "changes:avant..fin.jsonl": (1, 1, 0), "changes:avant..fin.jsonl#2": (2, 1, 1)}
    for entrees in (rapport["timeline"]["events"], rapport["flows"][0]["suspects"]):
        assert {e["message"]: e["source_file"] for e in entrees} == {
            "Ouvert": "changes:avant..fin.jsonl", "Autre fichier": "changes:avant..fin.jsonl#2"}
    assert main(args) == 1
    texte = capsys.readouterr().out
    assert "changes:avant..fin.jsonl:" in texte and "changes:avant..fin.jsonl#2:" in texte
    assert "\u2028" not in texte and "\u061c" not in texte

    absent = tmp_path / "absent\u2029\u061cfin.jsonl"
    assert main(["analyze", str(FIXTURES / "slow_app.pcap"),
                 "--changes", str(absent), "--json"]) == 2
    sortie = capsys.readouterr()
    assert not sortie.out and len(sortie.err.splitlines()) == 1
    assert "absent..fin.jsonl" in sortie.err and "\u061c" not in sortie.err


def test_capture_sans_tcp_date_conserve_les_changements_lointains(tmp_path, capsys):
    export = tmp_path / "ancien.json"
    export.write_text('[{"ts":0,"message":"Hors des dates du lab"}]', encoding="utf-8")
    capture = FIXTURES / "lab" / "udp_syslog_unidirectionnel.pcap"
    assert main(["analyze", str(capture), "--changes", str(export), "--json"]) == 0
    timeline = json.loads(capsys.readouterr().out)["timeline"]
    assert timeline["windowed"] is False
    assert [(e["ts"], e["message"]) for e in timeline["events"]] == [
        (0, "Hors des dates du lab")]
