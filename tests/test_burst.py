"""Detection des rafales de journaux (burst.py).

Ce que ces tests protegent, dans l'ordre de ce que ca couterait :

  1. Le NON-declenchement. Une section « rafale » qui s'allume sur un serveur
     normal serait pire qu'absente : l'admin apprendrait a l'ignorer, et elle
     ne servirait plus le jour ou elle a raison. D'ou autant de tests de
     silence que de tests de detection.
  2. Le compte et l'attribution. Une rafale attribuee au mauvais hote ou au
     mauvais programme envoie enqueter sur une machine saine.
  3. La fusion. Trois minutes de hurlement sont UN incident ; les compter
     trois fois ferait du « nombre de rafales » un artefact du decoupage.
"""

import io
import json
import runpy
from datetime import datetime, timezone
from pathlib import Path

import pytest
from rich.console import Console

from netverdict.burst import BurstEvent, detect_bursts
from netverdict.cli import main
from netverdict.pcap import read_capture
from netverdict.report import render_console, to_json
from netverdict.sources import syslog as syslog_src
from netverdict.timeline import SourceStats, Timeline, TimelineEvent

FIXTURES_DIR = Path(__file__).parent / "fixtures"
LAB_DIR = Path(__file__).resolve().parent.parent / "lab"

# Aligne sur une frontiere de minute : les seaux sont calcules sur l'epoch,
# un T0 quelconque ferait tomber « une minute de lignes » a cheval sur deux
# seaux et rendrait les comptes attendus dependants du choix de T0.
T0 = 1_800_000_000.0
assert T0 % 60 == 0


def _ev(ts: float, host: str = "srv-app01", ident: str = "app",
        message: str = "ORA-00060: deadlock detected",
        tz_known: bool = True) -> TimelineEvent:
    return TimelineEvent(ts=ts, source="syslog", host=host, category="error",
                         severity=2, ident=ident, message=message,
                         tz_known=tz_known)


def _rafale(n: int, seau: int = 0, **kw) -> list[TimelineEvent]:
    """`n` lignes reparties dans le seau de 60 s numero `seau`."""
    return [_ev(T0 + seau * 60 + (i * 59.0 / max(n - 1, 1)), **kw)
            for i in range(n)]


def _calme(par_minute: int, minutes: int, **kw) -> list[TimelineEvent]:
    return [e for m in range(minutes) for e in _rafale(par_minute, seau=m, **kw)]


# --- 1. Les silences : ce qui ne doit JAMAIS declencher ---------------------

def test_liste_vide():
    assert detect_bursts([]) == []


def test_un_seul_evenement():
    """Un evenement isole n'a ni rythme ni base : conclure quoi que ce soit
    a partir de lui serait de la divination."""
    assert detect_bursts([_ev(T0)]) == []


def test_rythme_regulier_sur_une_heure():
    """5 lignes/min pendant 60 min : c'est un serveur qui va bien. La base
    vaut 5, mais le plancher absolu de 200 lignes/min tient quand meme."""
    assert detect_bursts(_calme(5, 60)) == []


def test_juste_sous_le_plancher_ne_declenche_pas():
    """190 lignes en une minute face a une base de 10 : le ratio est atteint
    (19x), pas le plancher. Les deux conditions sont exigees ENSEMBLE, sinon
    un hote silencieux declencherait a 20 lignes."""
    evs = _calme(10, 30) + _rafale(190, seau=40)
    assert detect_bursts(evs) == []


def test_juste_au_dessus_du_plancher_declenche():
    """Le pendant du test precedent : a 250 lignes, les deux conditions sont
    remplies. Sans cette paire, le test du dessus passerait aussi avec une
    detection cassee qui ne trouve jamais rien."""
    evs = _calme(10, 30) + _rafale(250, seau=40)
    rafales = detect_bursts(evs)
    assert len(rafales) == 1
    assert rafales[0].lines == 250


def test_demon_bavard_ne_declenche_pas_au_plancher():
    """300 lignes/min en PERMANENCE, c'est un collecteur verbeux, pas une
    rafale : le ratio de 20 sur la base l'exige, et la base est ici de 300."""
    assert detect_bursts(_calme(300, 30)) == []


# --- 2. La detection, le compte et l'attribution ----------------------------

def test_une_rafale_sur_un_hote_pendant_qu_un_autre_est_calme():
    evs = (_rafale(900) + _calme(3, 60, host="srv-db01", ident="cron"))
    rafales = detect_bursts(evs)
    assert len(rafales) == 1
    r = rafales[0]
    assert (r.host, r.ident) == ("srv-app01", "app")
    assert r.peak_per_min == 900
    assert r.lines == 900
    assert r.ts == T0 and r.end == T0 + 60
    assert (r.category, r.severity, r.source) == ("burst", 2, "syslog")
    assert r.message == ("900 lines in 60 s (peak 900/min, baseline 0/min): "
                         "ORA-00060: deadlock detected")


def test_deux_programmes_en_rafale_donnent_deux_evenements():
    """Le regroupement est par (hote, programme) : deux applications qui
    hurlent sur la meme machine sont deux incidents a instruire."""
    evs = _rafale(900, ident="app") + _rafale(400, ident="worker")
    rafales = detect_bursts(evs)
    assert [r.ident for r in rafales] == ["app", "worker"]
    assert [r.lines for r in rafales] == [900, 400]


def test_seaux_consecutifs_fusionnes_en_un_evenement():
    """Trois minutes de rafale = UN evenement, avec la bonne fin."""
    evs = _calme(2, 20)
    evs += _rafale(300, seau=30) + _rafale(300, seau=31) + _rafale(300, seau=32)
    rafales = detect_bursts(evs)
    assert len(rafales) == 1
    r = rafales[0]
    assert r.ts == T0 + 30 * 60
    assert r.end == T0 + 33 * 60          # fin du TROISIEME seau
    assert r.end - r.ts == 180
    assert r.lines == 900
    assert r.peak_per_min == 300          # le pic reste par minute, pas cumule
    assert "900 lines in 180 s" in r.message


def test_seaux_non_consecutifs_restent_deux_evenements():
    """Non-comportement du test precedent : deux rafales separees par une
    minute calme ne se fusionnent pas."""
    evs = _calme(2, 20) + _rafale(300, seau=30) + _rafale(300, seau=32)
    assert len(detect_bursts(evs)) == 2


def test_extrait_pris_dans_la_rafale_et_tronque():
    """L'extrait doit etre la ligne QUI SE REPETE, pas le bruit de fond du
    programme : c'est elle qui explique la rafale."""
    long_message = "ORA-00060: deadlock detected while waiting for resource " \
                   "on segment PK_ORDERS_2026 in tablespace USERS"
    evs = _rafale(50, message="Started session for user svc_app")
    evs += _rafale(880, message=long_message)
    evs += _rafale(2, seau=1) + _rafale(2, seau=2)
    r = detect_bursts(evs)[0]
    assert r.sample == long_message[:80]
    assert len(r.sample) == 80


def test_tz_known_false_est_propage():
    """Un syslog RFC3164 sans --syslog-tz date a la louche : la rafale doit
    porter le meme doute, sinon le rapport affiche une minute qu'il ne tient
    pas."""
    r = detect_bursts(_rafale(900, tz_known=False))[0]
    assert r.tz_known is False
    assert detect_bursts(_rafale(900))[0].tz_known is True


def test_un_seul_evenement_mal_date_rend_toute_la_rafale_approximative():
    evs = _rafale(899) + [_ev(T0 + 30.5, tz_known=False)]
    assert detect_bursts(evs)[0].tz_known is False


def test_bucket_s_absurde_leve():
    with pytest.raises(ValueError):
        detect_bursts([_ev(T0)], bucket_s=0)


def test_horodatage_negatif_ne_melange_pas_les_seaux():
    """Les pcap synthetiques du projet vivent a l'epoch 0 : une division
    entiere qui tronquerait vers zero rangerait -30 s et +30 s dans le meme
    seau."""
    evs = [_ev(-30.0 + i * 0.03) for i in range(900)]
    r, = detect_bursts(evs)
    assert (r.ts, r.end) == (-30.0, evs[-1].ts + 1.0)
    # -30 s et +30 s : deux minutes, 150 lignes chacune, sous le seuil.
    assert detect_bursts([_ev(s) for s in (-30.0, 30.0)] * 150) == []


# --- 2 bis. L'heure de la rafale : celle de ses lignes, pas de sa minute ----

def _serre(debut: float, n: int, par_seconde: int = 50, **kw) -> list[TimelineEvent]:
    """`n` lignes a partir de T0 + `debut`, datees a la seconde comme un syslog."""
    return [_ev(T0 + debut + i // par_seconde, **kw) for i in range(n)]


def test_la_rafale_est_datee_de_ses_lignes_et_non_de_sa_minute():
    """Datee de la minute ronde, une rafale venue 41 s apres la fin d'un scan
    sortait « commencee pendant le scan »."""
    r, = detect_bursts(_serre(45, 600))
    assert (r.ts, r.end, r.lines) == (T0 + 45, T0 + 57, 600)
    assert r.message.startswith("600 lines in 12 s (peak 600/min")


def test_tout_dans_la_meme_seconde_dure_une_seconde():
    r, = detect_bursts([_ev(T0 + 45)] * 200)
    assert (r.ts, r.end, r.lines) == (T0 + 45, T0 + 46, 200)


def test_le_bruit_de_fond_de_la_minute_n_avance_pas_la_rafale():
    """Le cas ordinaire : le programme ecrit deja, puis s'emballe. Sa premiere
    ligne de la minute n'est pas la premiere de la rafale."""
    fond = _calme(10, 30)
    r, = detect_bursts(fond + _serre(20 * 60 + 45, 600))
    assert (r.ts, r.end) == (T0 + 20 * 60 + 45, T0 + 20 * 60 + 57)
    # Les lignes de fond tombees dans ces 12 s en font partie, pas les autres.
    assert 600 <= r.lines <= 602
    assert (r.peak_per_min, r.baseline_per_min) == (610, 10)


def test_une_rafale_a_cheval_commence_avant_la_minute_qui_la_revele():
    """100 lignes a la fin d'une minute, sous le seuil, puis 1 200 : c'est la
    premiere des 1 300 qui date la rafale."""
    r, = detect_bursts(_calme(2, 40) + _serre(30 * 60 + 58, 1300))
    assert (r.ts, r.end) == (T0 + 30 * 60 + 58, T0 + 30 * 60 + 84)
    assert 1300 <= r.lines <= 1302


def test_une_minute_au_rythme_habituel_n_avance_pas_la_rafale():
    """Dix lignes ecrites d'un coup toutes les minutes, dont un lot 10 s avant
    l'incident : si serrees, elles passaient pour le debut de la rafale."""
    lots = [_ev(T0 + 60 * m + 50) for m in range(20) for _ in range(10)]
    r, = detect_bursts(lots + _serre(20 * 60, 600))
    assert (r.ts, r.lines) == (T0 + 20 * 60, 600)


def test_un_silence_dans_la_rafale_ne_la_raccourcit_pas():
    r, = detect_bursts(_serre(5, 150) + _serre(55, 150))
    assert (r.ts, r.end, r.lines) == (T0 + 5, T0 + 58, 300)


def test_deux_rafales_ne_se_partagent_pas_les_lignes_qui_les_separent():
    """La minute du milieu reste sous le seuil et touche les deux. Ses lignes
    vont a celle qu'elles prolongent, ou a aucune (ici, a une seconde pres)."""
    lentes = _rafale(300, seau=40) + _rafale(150, seau=41) + _rafale(300, seau=42)
    a, b = detect_bursts(_calme(2, 20) + lentes)
    assert (a.ts, a.end, a.lines) == (T0 + 2400, T0 + 2461, 301)
    assert (b.ts, b.end, b.lines) == (T0 + 2519, T0 + 2580, 301)
    # 50 s de silence, puis une seconde rafale qui commence avant sa minute.
    a, b = detect_bursts(_calme(2, 5) + _serre(410, 210, 21)
                         + _serre(470, 100, 10) + _serre(480, 200, 20))
    assert (a.ts, a.end, a.lines) == (T0 + 410, T0 + 420, 210)
    assert (b.ts, b.end, b.lines) == (T0 + 470, T0 + 490, 300)


@pytest.mark.parametrize("n", [45, 160])
def test_des_lignes_suivies_d_un_long_silence_ne_sont_pas_la_rafale(n):
    """Quelques lignes, 40 s sans rien, puis 210 erreurs : datee des premieres,
    la rafale passait pour contemporaine d'un scan fini depuis 25 s."""
    r, = detect_bursts(_calme(2, 5) + _serre(315, n) + _serre(360, 210, 42))
    assert (r.ts, r.end, r.lines) == (T0 + 360, T0 + 365, 210)


def test_une_rafale_ne_prend_pas_le_debut_de_la_suivante():
    """La seconde commence si fort, 30 s apres la premiere, que le tout reste
    au-dessus du rythme du seuil malgre le silence."""
    a, b = detect_bursts(_calme(2, 5) + _serre(410, 210, 21) + _serre(450, 180, 12)
                         + _serre(465, 15, 1) + _serre(480, 210, 21))
    assert (a.ts, a.end, a.lines) == (T0 + 410, T0 + 420, 210)
    assert (b.ts, b.end, b.lines) == (T0 + 450, T0 + 490, 405)


def test_un_bruit_de_fond_regulier_n_est_pas_la_rafale():
    """Un extrait de deux minutes : trop court pour connaitre le rythme
    habituel, mais une ligne par seconde n'en fait pas une."""
    r, = detect_bursts(_serre(0, 105, 1) + _serre(105, 200, 20))
    # A une seconde pres : celle d'avant peut etre le debut de la rafale.
    assert (r.ts, r.end, r.lines) == (T0 + 104, T0 + 115, 201)


def test_une_premiere_seconde_a_peine_entamee_compte():
    """La rafale part a la fin d'une seconde et finit au debut d'une autre."""
    r, = detect_bursts([_ev(T0 + 9), *_serre(10, 600, 20), _ev(T0 + 40)])
    assert (r.ts, r.end, r.lines) == (T0 + 9, T0 + 41, 602)


def test_une_minute_a_peine_au_dessus_du_seuil_garde_toutes_ses_lignes():
    """Sans son bruit de fond, il ne resterait pas de quoi faire une rafale."""
    r, = detect_bursts(_serre(3, 5, 1) + _serre(40, 197))
    assert (r.ts, r.end, r.lines) == (T0 + 3, T0 + 44, 202)


@pytest.mark.parametrize(("pic", "fin", "lignes"), [(200, 31, 200), (190, 60, 200)])
def test_une_minute_n_est_pas_coupee_des_deux_cotes_sous_le_seuil(pic, fin, lignes):
    """Chaque bord se retire sans passer sous le seuil, mais pas les deux."""
    r, = detect_bursts(_serre(0, 10) + _serre(30, pic, 1000) + _serre(59, 10))
    assert (r.ts, r.end, r.lines) == (T0 + 30, T0 + fin, lignes)


@pytest.mark.parametrize("debut", [45, 29])
def test_une_rafale_de_deux_minutes_se_date_a_ses_deux_bouts(debut):
    """600 lignes, dont moins de 200 dans la premiere minute, ou la derniere :
    c'est toute la rafale qui doit depasser le seuil, pas chaque minute."""
    r, = detect_bursts(_calme(10, 25) + _serre(20 * 60 + debut, 600, 13))
    assert (r.ts, r.end) == (T0 + 20 * 60 + debut, T0 + 20 * 60 + debut + 47)


# --- 3. Non-regression sur le corpus de demonstration -----------------------

def test_le_corpus_du_lab_ne_produit_aucune_rafale(tmp_path, monkeypatch):
    """10 002 lignes reelles, 6 h, 400 erreurs reparties : c'est le corpus de
    la demo. S'il sortait une rafale, le seuil serait faux — et la demo
    mentirait avant meme d'etre montree."""
    import sys

    lab = LAB_DIR / "gen_syslog_corpus.py"
    monkeypatch.chdir(tmp_path)
    # Le script fait parse_args() : sans ce sys.argv, il verrait celui de
    # pytest et refuserait de tourner. C'est voulu, cf. son commentaire.
    monkeypatch.setattr(sys, "argv", [str(lab)])
    mod = runpy.run_path(str(lab), run_name="__main__")
    corpus = tmp_path / "central.log"
    ancre = datetime.fromtimestamp(mod["T0"], timezone.utc)
    evs, st = syslog_src.parse(corpus, now=ancre, tz=timezone.utc)
    assert st.total_lines == 10002
    assert detect_bursts(evs) == []


# --- 4. Restitution : JSON et console ---------------------------------------

def _timeline_avec(evs: list[TimelineEvent]) -> Timeline:
    tl = Timeline(windowed=True)
    rafales = detect_bursts(evs)
    stats = SourceStats(total_lines=len(evs), parsed=len(evs),
                        bursts=len(rafales))
    tl.add_source("syslog:central.log", evs + rafales, stats)
    return tl


def test_le_json_porte_les_rafales():
    cap = read_capture(FIXTURES_DIR / "clean.pcap")
    tl = _timeline_avec(_rafale(900))
    out = json.loads(to_json(cap, [], timeline=tl))
    assert len(out["bursts"]) == 1
    b = out["bursts"][0]
    assert b["host"] == "srv-app01" and b["program"] == "app"
    assert b["lines"] == 900 and b["peak_per_min"] == 900
    assert b["end"] - b["start"] == 60
    assert b["baseline_per_min"] == 0 and b["tz_known"] is True
    assert b["sample"].startswith("ORA-00060")
    assert out["timeline"]["stats"]["syslog:central.log"]["bursts"] == 1


def test_le_json_porte_une_liste_vide_quand_il_n_y_a_rien():
    """« Aucune rafale » et « cette version ne sait pas les compter » ne
    doivent pas se ressembler pour un consommateur machine."""
    cap = read_capture(FIXTURES_DIR / "clean.pcap")
    out = json.loads(to_json(cap, [], timeline=_timeline_avec(_calme(5, 60))))
    assert out["bursts"] == []


def _console(tl: Timeline, lang: str) -> str:
    cap = read_capture(FIXTURES_DIR / "clean.pcap")
    buf = io.StringIO()
    render_console(cap, [], timeline=tl, console=Console(file=buf, width=100),
                   lang=lang)
    return buf.getvalue()


def test_la_console_affiche_la_section_quand_il_y_a_une_rafale():
    sortie = _console(_timeline_avec(_rafale(900)), "en")
    assert "Log bursts:" in sortie
    assert "900 lines in 60 s" in sortie
    assert "srv-app01" in sortie
    sortie_fr = _console(_timeline_avec(_rafale(900)), "fr")
    assert "Rafales de journaux :" in sortie_fr
    assert "900 lignes en 60 s" in sortie_fr


def test_la_console_ne_dit_rien_quand_il_n_y_a_pas_de_rafale():
    """Une section vide de plus noierait celles qui parlent."""
    sortie = _console(_timeline_avec(_calme(5, 60)), "en")
    assert "Log bursts" not in sortie
    assert "Rafales" not in sortie


def test_la_rafale_n_est_pas_comptee_comme_une_erreur_de_plus():
    """La rafale a sa section ; la compter aussi dans « erreurs hors
    changement » ferait compter deux fois le meme fait."""
    sortie = _console(_timeline_avec(_rafale(900)), "en")
    assert "901 error(s)" not in sortie
    assert "900 error(s)" in sortie      # les lignes brutes, elles, restent


def test_le_cli_detecte_une_rafale_de_bout_en_bout(tmp_path, capsys):
    """Le seul test qui traverse le branchement de cli.py. Sans lui, tous les
    autres resteraient verts avec une detection jamais appelee : la panne la
    plus silencieuse possible pour cet etage — l'outil dirait « rien a
    signaler » sur un serveur qui hurle."""
    log = tmp_path / "central.log"
    log.write_text("\n".join(
        f"<30>Jan  1 00:00:{i % 60:02d} srv-app01 app[7]: "
        f"ORA-00060: deadlock detected" for i in range(250)) + "\n",
        encoding="utf-8")
    main(["analyze", str(FIXTURES_DIR / "clean.pcap"), "--syslog", str(log),
          "--syslog-tz", "UTC", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert len(out["bursts"]) == 1
    b = out["bursts"][0]
    assert (b["host"], b["program"], b["lines"]) == ("srv-app01", "app", 250)
    assert b["tz_known"] is True          # --syslog-tz UTC a ete honore
    assert out["timeline"]["stats"]["syslog:central.log"]["bursts"] == 1
    # La rafale voyage AUSSI comme evenement de timeline, categorie fermee.
    assert [e["category"] for e in out["timeline"]["events"]
            if e["category"] == "burst"] == ["burst"]


def test_la_rafale_reste_hors_des_changements_d_infra():
    """« burst » n'est pas dans CHANGE_CATEGORIES : une application bavarde
    n'a rien change a l'infra, et elle ne doit pas polluer la liste des
    suspects (elle y entrera par correlate.py, autrement)."""
    tl = _timeline_avec(_rafale(900))
    assert any(isinstance(e, BurstEvent) for e in tl.events)
    assert tl.changes() == []
