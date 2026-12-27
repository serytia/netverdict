"""Changements suspects sur les resolutions DNS et les conversations UDP."""

import io
import json
from dataclasses import replace
from datetime import datetime

import dpkt
import pytest
from dpkt.tcp import TH_ACK, TH_PUSH, TH_SYN
from rich.console import Console

from netverdict import correlate as correlation
from netverdict.burst import BurstEvent
from netverdict.cli import main
from netverdict.i18n import t
from netverdict.pcap import Capture
from netverdict.report import render_console, to_json
from netverdict.rules.engine import (DnsVerdict, UdpVerdict, evaluate_udp,
                                     load_dns_rules, load_udp_rules)
from netverdict.timeline import SourceStats, Timeline, TimelineEvent
from netverdict.udp import UdpSignals
from test_dns import (CLIENT as DNS_CLIENT, RESOLVER, _ecrire_pcap, _eth_ip, _tcp,
                      _udp53, _verdict, msg)
from test_dns_tcp_coupe import _connexion4, _dns, _tcp_dns
from test_scan import _balayage
from test_udp import CLIENT, SERVEUR, icmp_pour_udp, udp, verdicts


def _event(ts, category="change", *, tz_known=True):
    return TimelineEvent(ts=ts, source="intune", host="lab", category=category,
                         severity=1, ident="policy", message="Policy applied",
                         tz_known=tz_known)


def _console(timeline, *, dns=None, udp=None, lang="en"):
    output = io.StringIO()
    render_console(Capture(), [], timeline=timeline, lang=lang,
                   dns_verdicts=dns, udp_verdicts=udp,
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


@pytest.mark.parametrize(("repondue", "fin", "apres"), [
    (True, 0.125, 0.140625), (False, 3.5, 3.515625), (False, 3.5, 603.5),
])
def test_dns_fin_a_la_reponse_ou_derniere_tentative(tmp_path, capsys, repondue, fin, apres):
    packets = [_udp53(0, False), _udp53(fin, repondue, tc=repondue),
               udp(700, CLIENT, SERVEUR, 40000, 514)]
    capture = _ecrire_pcap(tmp_path / "longue.pcap", packets)
    changes = tmp_path / "dates.json"
    changes.write_text(json.dumps([{"ts": ts, "message": "Policy"} for ts in (0, fin, apres)]))
    assert main(["analyze", str(capture), "--changes", str(changes), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    resolution, = data["dns"]
    assert resolution["verdict"] == "RESEAU"
    assert resolution["signals"]["observed_ms"] == (125 if repondue else 700000)
    assert resolution["signals"]["attempts"] == (1 if repondue else 2)
    assert "t_last_attempt" not in resolution["signals"]
    assert [(s["ts"], s["delay_s"], s["during_flow"], s["affinity"])
            for s in resolution["suspects"]] == [
        (0, 0, False, True), (fin, -fin, True, True),
    ]


def test_dns_muette_appel_direct_derniere_tentative_absente_ou_a_zero():
    dv, = _verdict([msg(-1), msg(0)], load_dns_rules(), capture_end=700)
    tl = Timeline(events=[_event(-1), _event(0), _event(0.125)])
    assert [s.event.ts for s in correlation.suspects_for_dns(dv, tl)] == [-1]
    date = replace(dv, t_last_attempt=0.0)
    assert [s.event.ts for s in correlation.suspects_for_dns(date, tl)] == [-1, 0]


def _rapport_dns_tcp(tmp_path, capsys, echanges):
    debut = echanges[0][0]
    heures = [debut - 1, debut - 0.875, debut - 0.75]  # ouverture TCP
    messages = []
    for ts, txid, nom, rcode in echanges:
        question = _tcp_dns(_dns(txid, nom))
        reponse = _tcp_dns(_dns(txid, nom, reponse=True, rcode=rcode,
                                adresse="192.0.2.1" if rcode == 0 else None))
        messages.append((question, [reponse]))
        heures.extend([ts, ts + 0.25, ts + 0.375])  # question, reponse, ACK
    fin = echanges[-1][0] + 1
    heures.extend([fin, fin + 0.125, fin + 0.25])
    trames = _connexion4(messages, fin_a=fin)
    trames_datees = [(ts, paquet) for ts, (_, paquet) in zip(heures, trames, strict=True)]
    dates = [("trop-ancien", 705), ("borne-300", 710), ("avant", 1000.125),
             ("reponse", 1010.25), ("apres", 1010.5)]
    return _analyse_dns_tcp(tmp_path, capsys, trames_datees, dates)


def _analyse_dns_tcp(tmp_path, capsys, trames, dates):
    capture = _ecrire_pcap(tmp_path / "dns-tcp.pcap", trames)
    changes = tmp_path / "dates.json"
    changes.write_text(json.dumps([{"ts": ts, "ident": nom, "message": nom}
                                   for nom, ts in dates]), encoding="utf-8")
    assert main(["analyze", str(capture), "--changes", str(changes), "--json"]) == 1
    rapport = json.loads(capsys.readouterr().out)
    assert len(rapport["flows"]) == 1
    assert rapport["stats"]["dns_tcp_cut"] == 0
    assert [(e["ident"], e["ts"]) for e in rapport["timeline"]["events"]] == dates
    assert all("tcp_ts_inherited" not in row["signals"] for row in rapport["dns"])
    return rapport["dns"]


def test_dns_tcp_deux_questions_sur_la_meme_connexion(tmp_path, capsys):
    premier, second = _rapport_dns_tcp(tmp_path, capsys, [
        (1000, 1, "premier.example", 0), (1010, 2, "second.example", 2)])
    assert (premier["qname"], premier["matches"][0]["rule"]) == ("premier.example", "dns-clean")
    assert (second["qname"], second["matches"][0]["rule"]) == ("second.example", "dns-servfail")
    assert second["signals"]["t_first"] == 1000  # heure heritee du premier message
    assert "suspects" not in premier and "suspects" not in second


def test_dns_tcp_echange_unique_sur_connexion_neuve(tmp_path, capsys):
    seul, = _rapport_dns_tcp(tmp_path, capsys, [(1010, 2, "second.example", 2)])
    assert seul["matches"][0]["rule"] == "dns-servfail"
    assert seul["signals"]["t_first"] == 1010
    assert [(s["ident"], s["delay_s"], s["during_flow"]) for s in seul["suspects"]] == [
        ("reponse", -0.25, True), ("avant", 9.875, False), ("borne-300", 300, False)]


def test_dns_tcp_premier_segment_capture_hors_ordre(tmp_path, capsys):
    qa = _tcp_dns(_dns(1, "a.example"))
    qb = _tcp_dns(_dns(2, "b.example"))
    ra = _tcp_dns(_dns(1, "a.example", reponse=True, rcode=2))
    vers_dns = (DNS_CLIENT, RESOLVER, 54321, 53)
    vers_client = (RESOLVER, DNS_CLIENT, 53, 54321)
    seq_a, seq_reponse = 1001, 5001
    seq_b = seq_a + len(qa)
    fin_client = seq_b + len(qb)
    donnees = TH_ACK | TH_PUSH
    trames = [
        _tcp(999, *vers_dns, TH_SYN, seq_a - 1, 0),
        _tcp(999.125, *vers_client, TH_SYN | TH_ACK, seq_reponse - 1, seq_a),
        _tcp(999.25, *vers_dns, TH_ACK, seq_a, seq_reponse),
        _tcp(1000, *vers_dns, donnees, seq_b, seq_reponse, qb),
        _tcp(1010, *vers_dns, donnees, seq_a, seq_reponse, qa),
        _tcp(1011, *vers_client, donnees, seq_reponse, fin_client, ra),
        _tcp(1011.125, *vers_dns, TH_ACK, fin_client, seq_reponse + len(ra)),
    ]
    dns = _analyse_dns_tcp(tmp_path, capsys, trames, [("hors-fenetre", 705), ("avant-A", 1005)])
    assert sorted((r["qname"], r["matches"][0]["rule"]) for r in dns) == [
        ("a.example", "dns-servfail"), ("b.example", "dns-no-answer")]
    assert all("suspects" not in r for r in dns)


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
    assert "42 s before the transaction" in panel
    assert t("report.suspects_legend", "en") in panel


def test_udp_duree_negative_ramenee_a_zero(udp_app):
    uv = replace(udp_app, signals=replace(udp_app.signals, duration_s=-1))
    tl = Timeline(events=[_event(1000), _event(1000.125)])
    assert [s.delay_s for s in correlation.suspects_for_udp(uv, tl)] == [0]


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
    assert [s.delay_s for s in correlation.suspects_for_dns(dns_reseau, tl)] == [300]


def test_limite_aux_trois_meilleurs_suspects(udp_app):
    tl = Timeline(events=[_event(ts) for ts in (995, 996, 997, 998, 999)])
    assert [s.delay_s for s in correlation.suspects_for_udp(udp_app, tl)] == [1, 2, 3]


def test_tri_par_affinite_puis_distance_au_debut(dns_reseau):
    tl = Timeline(events=[_event(1000.03125, "power"), _event(1000.125, "network"),
                          _event(999.9375, "change"), _event(1000, "info")])
    assert [(s.event.category, s.affinity, s.delay_s)
            for s in correlation.suspects_for_dns(dns_reseau, tl)] == [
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
    assert "environ 2 min (heure source approximative) avant la transaction" in panel
    assert "138 s" not in panel
    assert t("report.suspects_legend", "fr") in panel


def test_rafale_udp_datee_par_son_debut(udp_app):
    burst = BurstEvent(ts=910, end=970, source="syslog", host="db", ident="app",
                       category="burst", severity=2, message="Warnings", lines=420)
    # La seconde rafale chevauche la conversation mais a commence trop tot.
    tl = Timeline(events=[replace(burst, ts=699, end=1001), burst])
    suspect, = correlation.suspects_for_udp(udp_app, tl)
    assert suspect.event is burst
    assert (suspect.delay_s, suspect.affinity, suspect.during_flow) == (90, True, False)
    assert ("burst from app on db: 420 lines in 60 s, 90 s before the transaction"
            in _console(tl, udp=[udp_app]))


def test_scan_du_pcap_seul_suspect_dns_et_udp(dns_reseau, udp_app):
    tl = Timeline(events=[_balayage(990)], windowed=True)
    report = json.loads(to_json(Capture(), [], timeline=tl, dns_verdicts=[dns_reseau],
                                udp_verdicts=[udp_app]))
    assert len(report["scans"]) == 1
    for section in ("dns", "udp"):
        suspect, = report[section][0]["suspects"]
        assert (suspect["category"], suspect["affinity"], suspect["delay_s"]) == ("scan", True, 10)
    panel = _console(tl, dns=[dns_reseau], udp=[udp_app])
    assert panel.count(t("report.suspects_header", "en")) == 2


def test_correlate_mixte_et_parite_du_schema_tcp(analyze, dns_reseau, udp_app):
    _, flux = analyze("syn_no_answer")
    flux = replace(flux, signals=replace(flux.signals, t_first=1000))
    tl = Timeline(events=[_event(998)])
    tl.add_source("changes:controle.jsonl", [_event(999)], SourceStats(parsed=1, total_lines=1))
    table = correlation.correlate([udp_app, flux, DnsVerdict(dns_reseau.signals), dns_reseau], tl)
    assert set(table) == {0, 1, 3}
    report = json.loads(to_json(Capture(), [flux], timeline=tl, dns_verdicts=[dns_reseau],
                                udp_verdicts=[udp_app]))
    tcp = report["flows"][0]["suspects"]
    assert [s["delay_s"] for s in tcp] == [1, 2]
    assert tcp[0]["source_file"] == "changes:controle.jsonl"
    assert "source_file" not in tcp[1]
    assert report["dns"][0]["suspects"] == report["udp"][0]["suspects"] == tcp


@pytest.mark.parametrize(("lang", "avant", "pendant"), [
    ("en", "before the transaction", "during the transaction"),
    ("fr", "avant la transaction", "pendant la transaction"),
])
def test_meme_suspect_dans_le_bon_panneau_apres_tri(dns_reseau, udp_app, lang, avant, pendant):
    dns = [replace(dns_reseau, signals=replace(dns_reseau.signals, qname=name, t_first=ts))
           for name, ts in (("tard.example", 1100), ("tot.example", 100))]
    udp = [replace(udp_app, signals=replace(udp_app.signals, cport=port, t_first=ts))
           for port, ts in ((41002, 3100), (41001, 2100))]
    rows = [("DNS tot.example", 100.0625, "dns-1", pendant),
            ("DNS tard.example", 1098, "dns-2", avant),
            (f"UDP {CLIENT}:41001", 2101, "udp-1", pendant),
            (f"UDP {CLIENT}:41002", 3098, "udp-2", avant)]
    tl = Timeline(events=[replace(_event(ts), message=tag) for _, ts, tag, _ in rows])
    panel = _console(tl, dns=dns, udp=udp, lang=lang)
    for title, _, tag, position in rows:
        before_fix = panel.split(title, 1)[1].split(t("report.fix_header", lang), 1)[0]
        assert t("report.suspects_header", lang) in before_fix
        assert t("report.suspects_legend", lang) in before_fix
        assert tag in before_fix and position in before_fix
        assert all(other not in before_fix for _, _, other, _ in rows if other != tag)


@pytest.mark.parametrize("section_absente", ["dns", "udp"])
def test_section_optionnelle_a_none(dns_reseau, udp_app, section_absente):
    dns = None if section_absente == "dns" else [dns_reseau]
    udp = None if section_absente == "udp" else [udp_app]
    tl = Timeline(events=[_event(999)])
    report = json.loads(to_json(Capture(), [], timeline=tl, dns_verdicts=dns, udp_verdicts=udp))
    assert section_absente not in report
    autre = "udp" if section_absente == "dns" else "dns"
    assert report[autre][0]["suspects"][0]["ts"] == 999
    assert _console(tl, dns=dns, udp=udp).count(t("report.suspects_header", "en")) == 1


def test_double_verdict_dns_udp_sur_le_port_53(tmp_path, capsys):
    question = _udp53(1000, False)
    original = dpkt.ethernet.Ethernet(question[1]).data
    icmp = dpkt.icmp.ICMP(type=3, code=3, data=dpkt.icmp.ICMP.Unreach(data=original))
    capture = _ecrire_pcap(tmp_path / "port53.pcap", [
        question, (1000.125, _eth_ip(RESOLVER, DNS_CLIENT, dpkt.ip.IP_PROTO_ICMP, icmp)),
        _udp53(1002, False),
    ])
    changes = tmp_path / "service.json"
    changes.write_text('{"ts":999,"message":"Service stopped","category":"service"}')
    assert main(["analyze", str(capture), "--changes", str(changes), "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    for section, rule, affinity in (("dns", "dns-no-answer", False),
                                    ("udp", "udp-port-unreachable", True)):
        row, = report[section]
        assert row["matches"][0]["rule"] == rule
        suspect, = row["suspects"]
        assert (suspect["message"], suspect["delay_s"], suspect["affinity"]) == (
            "Service stopped", 1, affinity)


@pytest.mark.parametrize(("dates", "avertir"), [
    ([-86400.25, 87000.25], True), ([-86400], False), ([87000], False),
    ([599, 87001], False), ([], False),
])
@pytest.mark.parametrize(("lang", "message"), [
    ("fr", "Capture et changements à plus de 24 h d'écart. "
           "Aucun de ces changements d'infrastructure ne peut être rattaché."),
    ("en", "Capture and changes are over 24 hours apart. "
           "None of these infrastructure changes can be linked."),
])
def test_horloge_compare_le_changement_le_plus_proche_avant_fenetrage(
        tmp_path, capsys, monkeypatch, dates, avertir, lang, message):
    monkeypatch.setenv("COLUMNS", "160")
    # La capture va de 0 a 600, en desordre sur disque. Le seul TCP est a 10.
    capture = _ecrire_pcap(tmp_path / "horloges.pcap", [
        udp(600, CLIENT, SERVEUR, 40000, 514),
        _udp53(0, False), _udp53(0.125, True, tc=True),
        _tcp(10, CLIENT, SERVEUR, 40123, 80, dpkt.tcp.TH_SYN, 10, 0),
    ])
    changes = tmp_path / "horloges.json"
    records = [{"ts": ts, "message": "Policy"} for ts in dates]
    records.append({"ts": 10, "category": "info", "message": "Context"})
    changes.write_text(json.dumps(records))
    args = ["analyze", str(capture), "--lang", lang, "--changes", str(changes)]
    assert main([*args, "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    # Fenetre : de 15 min avant le premier paquet (0) au dernier (600).
    dedans = ["Policy" for ts in dates if -900 <= ts <= 600]
    assert [e["message"] for e in report["timeline"]["events"]] == ["Context", *dedans]
    if avertir:
        assert report["clock_warning"] == message
    else:
        assert "clock_warning" not in report
    assert main(args) == 1
    assert capsys.readouterr().out.count(message) == int(avertir)


def test_un_syn_isole_ne_coupe_pas_la_chronologie_d_une_panne_udp(tmp_path, capsys):
    """La fenetre s'arretait au dernier paquet TCP : un seul SYN, un quart
    d'heure avant la panne, faisait disparaitre le changement qui l'explique."""
    changes = tmp_path / "service.json"
    changes.write_text(json.dumps([
        {"ts": 990, "message": "Service arrete", "category": "service"},
        {"ts": 1000.5, "message": "Trop tard", "category": "service"}]))
    panne = [udp(1000, CLIENT, SERVEUR, 40000, 1812), icmp_pour_udp(1000.25, code=3)]
    syn = _tcp(10, CLIENT, SERVEUR, 40123, 80, dpkt.tcp.TH_SYN, 10, 0)
    for trames, fenetree in (([syn, *panne], True), (panne, False)):
        capture = _ecrire_pcap(tmp_path / "mixte.pcap", trames)
        assert main(["analyze", str(capture), "--changes", str(changes), "--json"]) == 1
        report = json.loads(capsys.readouterr().out)
        assert [s["message"] for s in report["udp"][0]["suspects"]] == ["Service arrete"]
        assert report["timeline"]["windowed"] is fenetree
        assert [e["message"] for e in report["timeline"]["events"]] == (
            ["Service arrete"] if fenetree else ["Service arrete", "Trop tard"])


def test_un_paquet_tcp_seul_apres_une_heure_de_silence_ferme_la_fenetre(tmp_path, capsys):
    """Une connexion muette, puis un RST : ce qui l'a precede l'explique. Date
    aussi loin des autres, un paquet qui n'est pas TCP passe pour mal date."""
    changes = tmp_path / "pare-feu.json"
    changes.write_text(json.dumps([{"ts": 8990, "message": "Regle rechargee"}]))
    session = [_tcp(1000 + i, CLIENT, SERVEUR, 40123, 5432, TH_PUSH | TH_ACK, 10 + i, 1, b"x")
               for i in range(3)]
    rst = _tcp(9000, SERVEUR, CLIENT, 5432, 40123, dpkt.tcp.TH_RST, 1, 0)
    for dernier, attendu in ((rst, ["Regle rechargee"]), (udp(9000, CLIENT, SERVEUR, 1, 2), [])):
        capture = _ecrire_pcap(tmp_path / "c.pcap", [*session, dernier])
        main(["analyze", str(capture), "--changes", str(changes), "--json"])
        report = json.loads(capsys.readouterr().out)
        assert [e["message"] for e in report["timeline"]["events"]] == attendu


def test_cli_strategie_intune_sur_deux_resolutions_et_temoin(tmp_path, capsys):
    # Reconstitution synthetique du cas TXT du lab. Le temoin est lui aussi
    # dans la fenetre, donc seule sa sante explique l'absence de suspects.
    question = datetime.fromisoformat("2026-12-07T12:27:17+00:00").timestamp()
    policy = "2026-12-07T12:24:16.143045Z"
    packets = []
    for ts, qtype, nom, tronquee in ((question, 16, "microsoft.com", True),
                                     (question + 1, 1, "microsoft.com", True),
                                     (question + 4, 1, "temoin.example", False)):
        packets.append(_udp53(ts, False, qtype=qtype, qname=nom))
        packets.append(_udp53(ts + 0.125, True, qtype=qtype, qname=nom, tc=tronquee))
    capture = _ecrire_pcap(tmp_path / "dns.pcap", packets)
    changes = tmp_path / "intune.jsonl"
    changes.write_text(json.dumps({"ts": policy, "source": "intune",
                                   "category": "change", "ident": "policy",
                                   "message": "TCP/53 policy"}) + "\n", encoding="utf-8")
    args = ["analyze", str(capture), "--lang", "en", "--json"]
    assert main(args) == 1
    sans_source = json.loads(capsys.readouterr().out)
    assert main([*args, "--changes", str(changes)]) == 1
    rapport = json.loads(capsys.readouterr().out)
    txt, a, temoin = rapport["dns"]
    assert [v["qname"] for v in (txt, a, temoin)] == [
        "microsoft.com", "microsoft.com", "temoin.example"]
    assert [v["verdict"] for v in (txt, a, temoin)] == ["RESEAU", "RESEAU", "RAS"]
    assert "clock_warning" not in rapport
    for row, delay in ((txt, 180.856955), (a, 181.856955)):
        assert row["matches"][0]["rule"] == "dns-truncated-no-tcp-retry"
        suspect, = row.pop("suspects")
        assert suspect == {
            "ts": datetime.fromisoformat(policy).timestamp(),
            "delay_s": pytest.approx(delay, rel=0, abs=1e-6), "during_flow": False, "affinity": True,
            "tz_known": True, "source": "intune", "host": "", "category": "change",
            "ident": "policy", "message": "TCP/53 policy", "source_file": "changes:intune.jsonl",
        }
    assert "suspects" not in temoin
    for section in ("dns", "udp", "flows", "stats"):
        assert rapport[section] == sans_source[section]

    raw = _ecrire_pcap(tmp_path / "horloge-vm.pcap",
                       [(ts - 1_796_636_467.4, packet) for ts, packet in packets])
    assert main(["analyze", str(raw), "--lang", "en", "--changes", str(changes), "--json"]) == 1
    rapport = json.loads(capsys.readouterr().out)
    assert rapport["clock_warning"] == t("report.clock_warning", "en")
    assert all("suspects" not in row for section in ("dns", "udp", "flows") for row in rapport[section])
