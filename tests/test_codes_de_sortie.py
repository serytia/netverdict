"""« 0 = rien, 1 = un verdict, 2 = une erreur » : le contrat, des deux cotes.

Une panne qui rend 1 passe pour un verdict dans la supervision qui lit ce
code. La 0.11.0 en avait une dizaine : un fichier --rules mal ecrit, une
capture coupee donnee a compare, --explain sans identifiant, une sortie
coupee par `| head`... Chacune finit maintenant par une phrase et le code 2.
"""
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

from netverdict.cli import main

RACINE = Path(__file__).parent.parent


def _regle(**champs):
    return {"id": "maison", "verdict": "APP", "priority": 99, "title": "t",
            "when": ["pkts_total >= 1"], **champs}


def _fichier(tmp_path, *regles):
    # JSON est du YAML : l'ecriture ne depend d'aucun guillemet.
    f = tmp_path / "regles.yaml"
    f.write_text(json.dumps({"rules": list(regles)}), encoding="utf-8")
    return f


# ------------------------------------------------------------------ --rules

FAUTES = {
    "yaml coupe": "rules: [\n",
    "yaml latin-1": "rules:\n  - {id: r1, title: \xe9t\xe9}\n".encode("latin-1"),
    "date impossible": "rules: 2026-13-45\n",
    "rules n'est pas une liste": "rules: 5\n",
    "rules vaut faux": "rules: false\n",
    "fichier qui vaut faux": "false\n",
    "tiret oublie": "rules:\n  id: r1\n  verdict: APP\n",
    "liste sans rules": "- {id: r1}\n",
    "regle en une phrase": "rules: [abc]\n",
    "id en bloc": _regle(id={"a": 1}),
    "id vide": _regle(id=None),
    "id en ensemble": "rules:\n  - {id: !!set {a}, verdict: APP, title: t, when: [pkts_total >= 1]}\n",
    "verdict en liste": _regle(verdict=["APP"]),
    "scope en liste": _regle(scope=["flow"]),
    "titre vide": _regle(title=None),
    "titre en liste": _regle(title=["a", "b"]),
    "priorite en lettres": _regle(priority="haute"),
    "priorite vide": _regle(priority=None),
    "preuve sans tiret": _regle(evidence="une phrase"),
    "preuve lue comme un bloc": _regle(evidence=[{"client": "x"}]),
    "preuves valent faux": _regle(evidence=False),
    "unless vaut faux": _regle(unless=False),
    "titre traduit en liste": _regle(title_en=[]),
    "preuves traduites valent faux": _regle(evidence_en=False),
    "remede traduit en bloc": _regle(remediation_en={}),
    "accolade ouverte": _regle(evidence=["{client"]),
    "accolade dans la traduction": _regle(remediation_en="{client"),
    "attribut inconnu": _regle(evidence=["{client.nom}"]),
    # Ces deux-la passaient le chargement et cassaient au premier flux ou la
    # latence est mesuree : a None, le champ echappe a tout.
    "comparaison d'un champ facultatif": _regle(when=["rtt_ms_p50 > haut"]),
    "format d'un champ facultatif": _regle(evidence=["{rtt_ms_p50:d} ms"]),
    "champ facultatif d'une regle dns": _regle(scope="dns", when=["latency_ms > lent"]),
    "format d'une phrase toute faite": _regle(evidence=["{echanges_context:d}"]),
    "bloc qui se contient": "rules:\n  - {id: r1, verdict: APP, title: t, when: &a [*a]}\n",
}


@pytest.mark.parametrize("faute", FAUTES)
def test_un_fichier_de_regles_fautif_est_une_erreur_en_une_phrase(
        tmp_path, capsys, fixtures, faute):
    contenu = FAUTES[faute]
    if isinstance(contenu, dict):
        f = _fichier(tmp_path, contenu)
    else:
        f = tmp_path / "regles.yaml"
        f.write_bytes(contenu if isinstance(contenu, bytes) else contenu.encode())
    for commande in (["analyze", str(fixtures["slow_app"])], ["rules"]):
        assert main([*commande, "--rules", str(f)]) == 2
        sortie = capsys.readouterr()
        assert sortie.out == ""
        assert sortie.err.startswith("Error in the rules: ")
        assert sortie.err.count("\n") == 1


def test_un_fichier_de_regles_absent_dit_lequel(tmp_path, capsys, fixtures):
    for chemin in (tmp_path / "absent.yaml", tmp_path):
        assert main(["analyze", str(fixtures["clean"]), "--rules", str(chemin)]) == 2
        assert str(chemin) in capsys.readouterr().err


def test_ce_qui_etait_accepte_le_reste(tmp_path, capsys, fixtures):
    """Un id numerique (a la Wazuh) reste un nombre dans le JSON, un titre lu
    comme un nombre s'affiche, une priorite entre guillemets se lit."""
    f = _fichier(tmp_path, _regle(id=100200, title=404, priority="99",
                                  evidence=["{rtt_ms_p50:.1f} ms, {client}"],
                                  remediation=None, unless="", title_en="",
                                  evidence_en={}, remediation_en=None))
    assert main(["analyze", str(fixtures["clean"]), "--rules", str(f), "--json"]) == 1
    m = json.loads(capsys.readouterr().out)["flows"][0]["matches"][0]
    assert (m["rule"], m["title"], m["remediation"]) == (100200, "404", "")
    assert main(["analyze", str(fixtures["clean"]), "--rules", str(f)]) == 1
    assert "404" in capsys.readouterr().out


@pytest.mark.parametrize(("ecrit", "rendu"), [
    ("2026-12-27", "2026-12-27"), ("no", "False"), (".nan", "nan"), ("1.5", 1.5),
    pytest.param(str(10 ** 400), 10 ** 400, id="401 chiffres")])
def test_un_id_que_yaml_ne_lit_pas_comme_du_texte(tmp_path, capsys, fixtures, ecrit, rendu):
    """Sans guillemets, une date cassait --json (trace, code 1), et .nan le
    rendait illisible."""
    f = tmp_path / "regles.yaml"
    f.write_text(f"rules:\n  - {{id: {ecrit}, verdict: APP, title: t, when: [pkts_total >= 1]}}\n")
    assert main(["analyze", str(fixtures["clean"]), "--rules", str(f), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["flows"][0]["matches"][0]["rule"] == rendu
    assert main(["rules", "--rules", str(f)]) == 0
    assert str(rendu) in capsys.readouterr().out


@pytest.mark.parametrize("vide", ["", "# rien\n", "[]\n", "rules:\n", "rules: []\n", "rules: {}\n", 'rules: ""\n'])
def test_un_fichier_sans_regle_n_est_pas_une_faute(tmp_path, capsys, fixtures, vide):
    f = tmp_path / "regles.yaml"
    f.write_text(vide)
    assert main(["analyze", str(fixtures["clean"]), "--rules", str(f)]) == 0


# ------------------------------------------------------------------ compare

@pytest.mark.parametrize("rang", [0, 1], ids=["amont", "aval"])
def test_compare_dit_quelle_capture_ne_se_lit_pas(tmp_path, capsys, fixtures, rang):
    bonne = fixtures["clean"]
    coupee = tmp_path / "coupee.pcap"
    # Coupee dans l'en-tete du dernier enregistrement (54 octets de trame).
    coupee.write_bytes(bonne.read_bytes()[:-54 - 7])
    texte = tmp_path / "notes.txt"
    texte.write_text("rien d'une capture ici")
    for mauvaise in (coupee, texte, tmp_path, tmp_path / "absente.pcap"):
        paire = [str(bonne), str(bonne)]
        paire[rang] = str(mauvaise)
        assert main(["compare", *paire]) == 2
        sortie = capsys.readouterr()
        assert sortie.out == "" and sortie.err.count("\n") == 1
        assert str(mauvaise) in sortie.err


# ------------------------------------------------------------------ options

@pytest.mark.parametrize("ligne", [
    ["analyze", "x.pcap", "--top=-1"],
    ["compare", "a.pcap", "b.pcap", "--top=-1"],
    ["capture", "--duration", "0"],
    ["capture", "--duration=-5"],
    ["capture", "--duration", "abc"],
])
def test_un_nombre_absurde_est_refuse(monkeypatch, capsys, ligne):
    monkeypatch.setattr(subprocess, "call", lambda *a, **k: pytest.fail("capture lancee"))
    with pytest.raises(SystemExit) as e:
        main(ligne)
    assert e.value.code == 2
    assert "--top" in (err := capsys.readouterr().err) or "--duration" in err


def test_le_refus_suit_la_langue(monkeypatch, capsys):
    monkeypatch.setenv("NETVERDICT_LANG", "fr")
    with pytest.raises(SystemExit):
        main(["capture", "--duration=-5"])
    assert "-5 est trop petit (minimum 1)" in capsys.readouterr().err


@pytest.mark.parametrize(("rendu", "attendu"), [(0, 0), (1, 2), (2, 2), (127, 2), (-15, 2)])
def test_capture_rend_0_ou_2(monkeypatch, rendu, attendu):
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr(subprocess, "call", lambda *a, **k: rendu)
    assert main(["capture"]) == attendu


# ---------------------------------------------------------------- --explain

def _faux_sdk(monkeypatch, envoi, a_la_creation=None):
    """Le SDK anthropic n'est pas installe avec les essais : un module qui a
    les memes erreurs, et dont la requete fait `envoi()`."""
    sdk = types.ModuleType("anthropic")
    sdk.demandes = []
    sdk.AnthropicError = type("AnthropicError", (Exception,), {})
    sdk.APIStatusError = type("APIStatusError", (sdk.AnthropicError,), {})
    sdk.AuthenticationError = type("AuthenticationError", (sdk.APIStatusError,), {})
    sdk.APIConnectionError = type("APIConnectionError", (sdk.AnthropicError,), {})

    class Anthropic:
        def __init__(self):
            if a_la_creation:
                raise a_la_creation(sdk)
            messages = types.SimpleNamespace(
                create=lambda **k: sdk.demandes.append(k) or envoi(sdk))
            self.beta = types.SimpleNamespace(messages=messages)

    sdk.Anthropic = Anthropic
    monkeypatch.setitem(sys.modules, "anthropic", sdk)
    return sdk


def _leve(erreur):
    def envoi(sdk):
        raise erreur(sdk)
    return envoi


SANS_CLE = ('"Could not resolve authentication method. Expected one of api_key, auth_token, '
            'or credentials to be set. Or for the `Authorization` header to be explicitly omitted"')


@pytest.mark.parametrize(("envoi", "creation", "phrase"), [
    (_leve(lambda s: TypeError(SANS_CLE)), None, "ANTHROPIC_API_KEY"),
    (_leve(lambda s: s.AnthropicError("profil expire")), None, "profil expire"),
    (None, lambda s: s.AnthropicError("profil introuvable"), "profil introuvable"),
], ids=["sans identifiant", "a l'envoi", "a la creation"])
def test_explain_en_panne_garde_le_rapport_et_son_code(
        monkeypatch, capsys, fixtures, envoi, creation, phrase):
    _faux_sdk(monkeypatch, envoi, creation)
    assert main(["analyze", str(fixtures["clean"]), "--explain", "--json"]) == 0
    sortie = capsys.readouterr()
    assert json.loads(sortie.out)["flows"]
    assert sortie.err.startswith("[--explain unavailable]") and phrase in sortie.err


def test_un_autre_type_error_ne_passe_pas_pour_un_identifiant_absent(monkeypatch, fixtures):
    _faux_sdk(monkeypatch, _leve(lambda s: TypeError("unexpected keyword argument 'betas'")))
    with pytest.raises(TypeError):
        main(["analyze", str(fixtures["clean"]), "--explain", "--json"])


def test_avec_json_l_explication_sort_a_part(monkeypatch, capsys, fixtures):
    bloc = types.SimpleNamespace(type="text", text="Le chemin est sain.")
    _faux_sdk(monkeypatch, lambda sdk: types.SimpleNamespace(stop_reason="end_turn", content=[bloc]))
    assert main(["analyze", str(fixtures["clean"]), "--explain", "--json"]) == 0
    sortie = capsys.readouterr()
    assert json.loads(sortie.out)["flows"]          # du JSON, et rien derriere
    assert sortie.err == "Le chemin est sain.\n\n"
    assert main(["analyze", str(fixtures["clean"]), "--explain"]) == 0
    assert capsys.readouterr().out.endswith("Le chemin est sain.\n\n")


def test_la_demande_passe_avec_le_plus_vieux_sdk_accepte(monkeypatch, capsys, fixtures):
    """`anthropic>=0.60` : un parametre que ce SDK ne connait pas serait un
    TypeError. Les parametres recents passent donc par extra_body, et la limite
    reste sous celle au-dela de laquelle le SDK exige le streaming."""
    bloc = types.SimpleNamespace(type="text", text="Le chemin est sain.")
    sdk = _faux_sdk(monkeypatch, lambda s: types.SimpleNamespace(stop_reason="end_turn", content=[bloc]))
    assert main(["analyze", str(fixtures["clean"]), "--explain", "--json"]) == 0
    [demande] = sdk.demandes
    assert set(demande) == {"model", "max_tokens", "betas", "system", "messages", "extra_body"}
    assert demande["max_tokens"] <= 128_000 * 10 // 60
    # L'effort se pose : son defaut change d'un modele a l'autre.
    assert demande["extra_body"]["output_config"] == {"effort": "medium"}
    assert demande["extra_body"]["fallbacks"] == "default"


def test_une_reponse_sans_texte_se_dit(monkeypatch, capsys, fixtures):
    """La reflexion compte dans max_tokens : si elle prend tout, il ne reste
    pas un mot de synthese, et une ligne vide ne dit rien au lecteur."""
    pensee = types.SimpleNamespace(type="thinking", thinking="", signature="x")
    _faux_sdk(monkeypatch, lambda s: types.SimpleNamespace(stop_reason="max_tokens", content=[pensee]))
    assert main(["analyze", str(fixtures["clean"]), "--explain", "--json"]) == 0
    sortie = capsys.readouterr()
    assert json.loads(sortie.out)["flows"]
    assert sortie.err.startswith("[--explain unavailable] The model returned no text.")


# ------------------------------------------------------------------- sortie

def _lance(fixtures, *options, **kw):
    return subprocess.Popen(
        [sys.executable, "-m", "netverdict.cli", *options], cwd=RACINE,
        stderr=subprocess.PIPE, **kw)


@pytest.mark.parametrize("options", [("clean", "--json"), ("clean",), ("slow_app", "--json"),
                                     ("slow_app",), ("slow_app", "--help")],
                         ids=lambda o: " ".join(o))
def test_une_sortie_coupee_ne_laisse_ni_trace_ni_verdict(fixtures, options):
    """`netverdict analyze … | head` : le lecteur part avant la fin."""
    nom, *options = options
    p = _lance(fixtures, "analyze", str(fixtures[nom]), *options, stdout=subprocess.PIPE)
    p.stdout.close()
    err = p.stderr.read()
    p.stderr.close()
    assert (p.wait(60), err) == (2, b"")


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="/dev/full est propre a Linux")
@pytest.mark.parametrize("options", [("--json",), ()], ids=["json", "ecran"])
def test_un_disque_plein_se_dit(fixtures, options):
    with open("/dev/full", "wb") as plein:
        p = _lance(fixtures, "analyze", str(fixtures["clean"]), *options, stdout=plein)
        err = p.stderr.read().decode()
        p.stderr.close()
    assert p.wait(60) == 2
    assert err.startswith("Stopped: ") and err.count("\n") == 1


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="/dev/full est propre a Linux")
@pytest.mark.parametrize("options", [("--version",), ("analyze",), ("analyze", "absente"), ("analyze", "clean"),
                                     ("compare", "clean", "clean", "--json")], ids=" ".join)
def test_un_disque_plein_jusqu_aux_erreurs_rend_2(fixtures, options):
    """`> journal 2>&1` : l'erreur elle-meme ne s'ecrit pas."""
    with open("/dev/full", "wb") as plein:
        assert subprocess.call([sys.executable, "-m", "netverdict.cli",
                                *(str(fixtures.get(o, o)) for o in options)],
                               cwd=RACINE, stdout=plein, stderr=plein, timeout=60) == 2


def test_zero_colonne_n_efface_pas_le_rapport(monkeypatch, capsys, fixtures):
    monkeypatch.setenv("COLUMNS", "0")
    assert main(["analyze", str(fixtures["slow_app"])]) == 1
    zero = capsys.readouterr().out
    monkeypatch.setenv("COLUMNS", "80")
    assert main(["analyze", str(fixtures["slow_app"])]) == 1
    assert "10.0.0.42" in zero and zero == capsys.readouterr().out
    monkeypatch.setenv("COLUMNS", "0")
    assert main(["compare", str(fixtures["clean"]), str(fixtures["clean"])]) == 0
    assert "10.0.0.42" in capsys.readouterr().out
