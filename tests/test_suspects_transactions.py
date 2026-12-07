"""Changements suspects sur les resolutions DNS et les conversations UDP."""

import io
import json
from dataclasses import replace

import pytest
from rich.console import Console

from netverdict.burst import BurstEvent
from netverdict.cli import main
from netverdict.correlate import suspects_for_dns, suspects_for_udp
from netverdict.i18n import t
from netverdict.pcap import Capture
from netverdict.report import render_console, to_json
from netverdict.rules.engine import (DnsVerdict, UdpVerdict, evaluate_udp,
                                     load_dns_rules, load_udp_rules)
from netverdict.timeline import SourceStats, Timeline, TimelineEvent
from netverdict.udp import UdpSignals
from test_dns import _ecrire_pcap, _udp53, _verdict, msg
from test_scan import _balayage
from test_udp import CLIENT, SERVEUR, icmp_pour_udp, udp, verdicts


def _event(ts, category="change", *, tz_known=True):
    return TimelineEvent(ts=ts, source="intune", host="lab", category=category,
                         severity=1, ident="policy", message="Policy applied",
                         tz_known=tz_known)


def _console(timeline, *, dns=(), udp=(), lang="en"):
    output = io.StringIO()
    render_console(Capture(), [], timeline=timeline, lang=lang,
                   dns_verdicts=list(dns), udp_verdicts=list(udp),
                   console=Console(file=output, width=240, color_system=None))
    return output.getvalue()


@pytest.fixture(scope="module")
def dns_reseau():
    dv, = _verdict([msg(1000), msg(1000.125, response=True, tc=True)],
                   load_dns_rules(), capture_end=1008)
    assert dv.primary.rule.id == "dns-truncated-no-tcp-retry"
    return dv


@pytest.fixture
def udp_app(tmp_path):
    uv, = verdicts(tmp_path, [
        udp(1000, CLIENT, SERVEUR, 40000, 1812),
        udp(1004.5, CLIENT, SERVEUR, 40000, 1812, ident=2),
        icmp_pour_udp(1004.75, code=3),
    ], load_udp_rules())
    assert uv.primary.rule.id == "udp-port-unreachable"
    return uv


@pytest.mark.parametrize(("repondue", "fin"), [(True, 0.125), (False, 8.0)])
def test_dns_fin_incluse_a_la_reponse_ou_en_fin_de_capture(repondue, fin):
    messages = [msg(0)]
    if repondue:
        messages.append(msg(0.125, response=True, tc=True))
    dv, = _verdict(messages, load_dns_rules(), capture_end=8)
    assert dv.verdict == "RESEAU"
    tl = Timeline(events=[_event(0), _event(fin), _event(fin + 0.015625)])
    data = json.loads(to_json(Capture(), [], timeline=tl, dns_verdicts=[dv]))
    assert [(s["ts"], s["delay_s"], s["during_flow"], s["affinity"])
            for s in data["dns"][0]["suspects"]] == [
        (0, 0, False, True), (fin, -fin, True, True),
    ]


def test_udp_fin_au_dernier_datagramme_et_delai_signe(udp_app):
    # L'ICMP est a 1004.75, apres le dernier datagramme de la conversation.
    tl = Timeline(events=[_event(958), _event(1004.5), _event(1004.625)])
    report = json.loads(to_json(Capture(), [], timeline=tl, udp_verdicts=[udp_app]))
    suspects = report["udp"][0]["suspects"]
    assert [(s["delay_s"], s["during_flow"]) for s in suspects] == [
        (-4.5, True), (42, False),
    ]
    assert suspects[1] == {
        "ts": 958, "delay_s": 42, "during_flow": False, "affinity": True,
        "tz_known": True, "source": "intune", "host": "lab", "category": "change",
        "ident": "policy", "message": "Policy applied",
    }
    panel = _console(tl, udp=[udp_app])
    assert t("report.suspects_header", "en") in panel
    assert "42 s before the flow" in panel
    assert t("report.suspects_legend", "en") in panel


def test_ras_et_absence_de_verdict_sans_suspect():
    dv, = _verdict([msg(1000), msg(1000.125, response=True)], load_dns_rules(),
                   capture_end=1008)
    uv, = evaluate_udp([UdpSignals(t_first=1000, answered=True)], load_udp_rules())
    assert (dv.primary.rule.id, uv.primary.rule.id) == ("dns-clean", "udp-exchange-ok")
    dns = [dv, DnsVerdict(dv.signals)]
    udp = [uv, UdpVerdict(uv.signals)]
    tl = Timeline(events=[_event(999)])
    report = json.loads(to_json(Capture(), [], timeline=tl, dns_verdicts=dns,
                                udp_verdicts=udp))
    for section in ("dns", "udp"):
        assert [row["verdict"] for row in report[section]] == ["RAS", None]
        assert all("suspects" not in row for row in report[section])
    assert t("report.suspects_header", "en") not in _console(tl, dns=dns, udp=udp)


def test_fenetre_inclut_300_secondes_et_exclut_au_dela(dns_reseau):
    tl = Timeline(events=[_event(699.875), _event(700)])
    assert [s.delay_s for s in suspects_for_dns(dns_reseau, tl)] == [300]


def test_limite_aux_trois_meilleurs_suspects(udp_app):
    tl = Timeline(events=[_event(ts) for ts in (995, 996, 997, 998, 999)])
    assert [s.delay_s for s in suspects_for_udp(udp_app, tl)] == [1, 2, 3]


def test_tri_par_affinite_puis_distance_au_debut(dns_reseau):
    tl = Timeline(events=[_event(1000.03125, "power"), _event(1000.125, "network"),
                          _event(999.9375, "change"), _event(1000, "info")])
    assert [(s.event.category, s.affinity, s.delay_s)
            for s in suspects_for_dns(dns_reseau, tl)] == [
        ("change", True, 0.0625), ("network", True, -0.125), ("power", False, -0.03125),
    ]


def test_fuseau_incertain_dans_le_json_et_le_panneau_dns(dns_reseau):
    tl = Timeline(events=[_event(862, tz_known=False)])
    report = json.loads(to_json(Capture(), [], timeline=tl, dns_verdicts=[dns_reseau]))
    suspect, = report["dns"][0]["suspects"]
    assert suspect["tz_known"] is False
    assert suspect["delay_s"] == 138
    panel = _console(tl, dns=[dns_reseau], lang="fr")
    assert t("report.suspects_header", "fr") in panel
    assert "environ 2 min (heure source approximative) avant le flux" in panel
    assert "138 s" not in panel
    assert t("report.suspects_legend", "fr") in panel


def test_rafale_udp_datee_par_son_debut(udp_app):
    burst = BurstEvent(ts=910, end=970, source="syslog", host="db", ident="app",
                       category="burst", severity=2, message="Warnings", lines=420)
    # La seconde rafale chevauche la conversation mais a commence trop tot.
    tl = Timeline(events=[replace(burst, ts=699, end=1001), burst])
    suspect, = suspects_for_udp(udp_app, tl)
    assert suspect.event is burst
    assert (suspect.delay_s, suspect.affinity, suspect.during_flow) == (90, True, False)
    assert ("burst from app on db: 420 lines in 60 s, 90 s before the flow's first packet"
            in _console(tl, udp=[udp_app]))


def test_scan_du_pcap_seul_preserve_les_panneaux(dns_reseau, udp_app):
    tl = Timeline(events=[_balayage(990)], windowed=True)
    for source_fournie in (False, True):
        if source_fournie:
            tl.add_source("syslog:test", [], SourceStats())
        report = json.loads(to_json(Capture(), [], timeline=tl, dns_verdicts=[dns_reseau],
                                    udp_verdicts=[udp_app]))
        assert len(report["scans"]) == 1
        for section in ("dns", "udp"):
            record = report[section][0]
            if source_fournie:
                assert [s["category"] for s in record["suspects"]] == ["scan"]
            else:
                assert "suspects" not in record
        panel = _console(tl, dns=[dns_reseau], udp=[udp_app])
        assert panel.count(t("report.suspects_header", "en")) == (2 if source_fournie else 0)


def test_cli_strategie_intune_sur_deux_resolutions_et_temoin(tmp_path, capsys):
    # Horaires synthetiques UTC. Les trois questions sont dans la meme fenetre.
    packets = []
    for ts, qtype, nom, tronquee in ((48436, 1, "microsoft.com", True),
                                     (48496, 28, "microsoft.com", True),
                                     (48500, 1, "temoin.example", False)):
        packets.append(_udp53(ts, False, qtype=qtype, qname=nom))
        packets.append(_udp53(ts + 0.125, True, qtype=qtype, qname=nom, tc=tronquee))
    capture = _ecrire_pcap(tmp_path / "dns.pcap", packets)
    changes = tmp_path / "intune.jsonl"
    changes.write_text(json.dumps({"ts": "1970-01-01T13:24:16Z", "source": "intune",
                                   "category": "change", "ident": "policy",
                                   "message": "TCP/53 policy"}) + "\n", encoding="utf-8")
    args = ["analyze", str(capture), "--lang", "en", "--json"]
    assert main(args) == 1
    sans_source = json.loads(capsys.readouterr().out)
    assert main([*args, "--changes", str(changes)]) == 1
    rapport = json.loads(capsys.readouterr().out)
    a, aaaa, temoin = rapport["dns"]
    assert [v["qname"] for v in (a, aaaa, temoin)] == [
        "microsoft.com", "microsoft.com", "temoin.example"]
    assert [v["verdict"] for v in (a, aaaa, temoin)] == ["RESEAU", "RESEAU", "RAS"]
    for row, delay in ((a, 180), (aaaa, 240)):
        suspect, = row.pop("suspects")
        assert suspect == {
            "ts": 48256, "delay_s": delay, "during_flow": False, "affinity": True,
            "tz_known": True, "source": "intune", "host": "", "category": "change",
            "ident": "policy", "message": "TCP/53 policy", "source_file": "changes:intune.jsonl",
        }
    assert "suspects" not in temoin
    for section in ("dns", "udp", "flows", "stats"):
        assert rapport[section] == sans_source[section]
