"""Point d'entree CLI : netverdict analyze | capture | rules."""

from __future__ import annotations

import argparse
import errno
import os
import platform
import subprocess
import sys
from pathlib import Path

from . import __version__
from .i18n import LANGS, resolve_lang, t


def _propre(message: str) -> str:
    """Un message d'erreur cite un nom de fichier, parfois choisi par un tiers :
    une sequence de terminal n'y passe pas plus que dans le rapport."""
    from .timeline import clean_changes_text
    return clean_changes_text(message)


def _erreur(message: str) -> None:
    print(_propre(message), file=sys.stderr)


class _Arguments(argparse.ArgumentParser):
    """argparse recopie tel quel l'argument en trop : un nom de fichier, quand
    le shell a developpe un `*`."""

    def error(self, message: str):
        super().error(_propre(message))


def _lire_capture(chemin: str, lang: str, *, nomme: bool = False):
    """La capture, ou None quand elle ne se lit pas : la raison est alors dite
    sur la sortie d'erreur, et la commande rend 2. Un seul chemin pour analyze
    et compare : le second n'avait pas les deux derniers filets, et une capture
    coupee y sortait en trace avec le code 1, celui d'un verdict.

    `nomme` : dire de quel fichier on parle quand la commande en lit deux."""
    from .pcap import read_capture
    try:
        return read_capture(chemin, lang)
    except FileNotFoundError:
        message = t("err.file_not_found", lang, path=chemin)
    except ValueError as e:
        message = f"{chemin}: {e}" if nomme else f"{e}"
    except OSError as e:
        # Repertoire passe a la place d'un fichier, droits insuffisants,
        # peripherique disparu... Sans cette branche : traceback nu et code
        # retour 1, c'est-a-dire le code de « des verdicts ont ete trouves ».
        message = t("err.capture_unreadable", lang, path=chemin, e=e)
    except Exception as e:
        # Filet volontairement large, et uniquement ICI : une capture peut
        # etre coupee en plein bloc (transfert interrompu, disque plein), et
        # dpkt leve alors NeedData depuis les entrailles du lecteur. Le
        # contrat publie est « 2 = erreur » : un pcap illisible ne doit jamais
        # ressortir avec le code d'un verdict (revue du 16/08/2026).
        message = t("err.capture_corrupt", lang, path=chemin,
                    e=type(e).__name__)
    _erreur(message)
    return None


def cmd_analyze(args: argparse.Namespace) -> int:
    from .pcap import MAX_TCP_PAYLOAD_KEPT
    from .flows import build_flows
    from .signals import compute_signals
    from .rules.engine import (load_rules, load_dns_rules, load_udp_rules,
                               evaluate, evaluate_dns, evaluate_udp, RuleError)
    from .report import capture_clock_mismatch, render_console, to_json
    from .dns import (MDNS_PORT, build_resolutions, compute_dns_signals,
                      link_flows, messages_tcp_non_lus, parse_dns_over_tcp,
                      reassemble_stream, sequences_relatives)
    from .udp import build_udp_conversations, compute_udp_signals
    from .hostsnap import HostSnapshot

    # Resolue AVANT tout : le premier message d'erreur possible doit deja
    # sortir dans la bonne langue.
    lang = resolve_lang(args.lang)

    try:
        rules = load_rules(args.rules)
        dns_rules = load_dns_rules(args.rules)
        udp_rules = load_udp_rules(args.rules)
    except RuleError as e:
        _erreur(t("err.rules", lang, e=e))
        return 2

    cap = _lire_capture(args.capture, lang)
    if cap is None:
        return 2

    flows = build_flows(cap)
    signals = [compute_signals(fl, cap.t_fin_fiable) for fl in flows]

    # Etage DNS. Les flux TCP vers le port 53 sont passes au constructeur de
    # resolutions : ils repondent a la question « le client a-t-il rejoue sa
    # question en TCP apres une reponse tronquee ? », qui n'a pas de reponse
    # dans les datagrammes UDP seuls.
    # `established_seen` et non la simple existence du flux : au lab, un repli
    # TCP/53 reduit a deux SYN jetes par un pare-feu passait pour un repli
    # reussi, et le verdict disparaissait dans le cas meme qu'il vise.
    tcp53 = [(s.t_first, s.client, s.server, s.established_seen)
             for s in signals if s.sport == 53]
    # Messages DNS transportes par TCP/53 : ils s'ajoutent aux datagrammes,
    # dans la meme liste. Une reponse tronquee puis rejouee en TCP forme ainsi
    # UNE resolution, et son aboutissement est visible au lieu d'etre suppose.
    msgs = list(cap.dns_msgs)
    # Compter une fois chaque flux oriente vers le port serveur 53 si
    # l'estimation indique des messages DNS possiblement manquants dans
    # au moins un sens. Le compte porte sur les flux reconstruits.
    dns_tcp_coupees = 0
    for fl in flows:
        if fl.sport != 53:
            continue
        coupee = False
        for du_client in (True, False):
            paquets = [op.pkt for op in fl.pkts if op.from_client is du_client]
            sens = list(zip(sequences_relatives(p.seq for p in paquets), paquets))
            # L'estimation de charge tiree du record est reservee a l'alerte.
            # La lecture DNS ci-dessous continue a utiliser la charge capturee.
            coupee |= messages_tcp_non_lus(
                [(seq, p.payload_len if p.payload_len_trame is None
                  else p.payload_len_trame, p.payload) for seq, p in sens],
                MAX_TCP_PAYLOAD_KEPT)
            segments = [(seq, p) for seq, p in sens if p.payload]
            if not segments:
                continue
            seq_premier, premier = segments[0]
            flux, complet = reassemble_stream((seq, p.payload) for seq, p in segments)
            # Le flux reassemble commence a la sequence minimale, meme si elle arrive plus tard.
            tcp_ts_inherited = seq_premier != min(seq for seq, _ in segments)
            src, dst = ((fl.client, fl.server) if du_client
                        else (fl.server, fl.client))
            sp, dp = ((fl.cport, fl.sport) if du_client
                      else (fl.sport, fl.cport))
            msgs.extend(parse_dns_over_tcp(premier.ts, src, dst, sp, dp, flux, complet,
                                           tcp_ts_inherited=tcp_ts_inherited))
        dns_tcp_coupees += coupee
    # `orphelines` recueille les messages DNS lus mais rattachables a aucune
    # resolution. Les ignorer en silence faisait affirmer « le serveur ne
    # repond pas » alors que sa reponse etait dans la capture.
    dns_orphelines: list = []
    # `t_fin_fiable` et non t_last_seen : un paquet isole date des annees plus
    # loin (horloge folle, captures concatenees) faisait calculer « aucune
    # reponse en 31536000000 ms » ici, pendant que le rapport avertissait de
    # l'aberration sans que l'etage DNS en tienne compte (backlog 0.8.1).
    resolutions = build_resolutions(msgs, cap.t_fin_fiable, tcp53,
                                    orphelines=dns_orphelines)
    dns_links = link_flows(
        resolutions,
        [(i, s.server, s.t_first, s.client) for i, s in enumerate(signals)])

    # Etage UDP. Il couvre TOUT l'UDP, DNS compris, mais se tait sur les
    # conversations dont l'etage DNS a su tirer une resolution : ses verdicts
    # y sont plus precis. L'inverse aurait laisse un trou - un DNS dont le nom
    # est illisible (snaplen) ne produit aucune resolution, et personne
    # n'aurait alors rien dit du silence de son resolveur.
    # La cle porte le PORT SERVEUR et TOUS les resolveurs essayes. Sans le
    # port, une simple resolution entre deux machines suffisait a marquer
    # `dns_handled` sur TOUTE conversation UDP entre ces deux machines - le
    # NTP, le RADIUS ou le syslog vers le meme serveur devenaient muets. Sans
    # la totalite des resolveurs, un client a deux nameservers ne voyait
    # couvert que le premier (revue du 15/08/2026).
    conversations = build_udp_conversations(cap)
    # La cle porte AUSSI le port source du client. Sans lui, une seule
    # resolution saine musellait TOUTE conversation UDP/53 entre les deux
    # machines : trois questions restees sans reponse sur un autre port
    # ephemere disparaissaient du rapport, avec un code retour 0 - alors que
    # le port 53 figure justement dans la liste des services qui repondent
    # (revue du 16/08/2026). Et TOUS les ports sources de la resolution, pas
    # seulement celui de la premiere tentative : une reemission depuis un
    # second socket laissait la conversation de ce socket non couverte, et
    # l'etage UDP sortait un panneau AMBIGU redondant sur la meme panne
    # (backlog 0.8.1).
    couvert_par_dns = {(r.client, srv, port, a.sport)
                       for r in resolutions
                       for a in r.attempts
                       for srv in r.resolvers
                       for port in (53, MDNS_PORT)}
    # Les trois etages ensemble, sous le meme filet : une regle est eprouvee au
    # chargement, mais si elle casse malgre tout ici, c'est une erreur (2) et
    # non une trace avec le code d'un verdict.
    try:
        verdicts = evaluate(signals, rules, lang)
        dns_verdicts = evaluate_dns(
            [compute_dns_signals(r, cap.t_fin_fiable) for r in resolutions],
            dns_rules, lang,
            last_attempts=(r.t_last_attempt for r in resolutions))
        udp_verdicts = evaluate_udp(
            [compute_udp_signals(
                c, dns_handled=(c.client, c.server, c.sport, c.cport)
                              in couvert_par_dns)
             for c in conversations],
            udp_rules, lang)
    except RuleError as e:
        _erreur(t("err.rules", lang, e=e))
        return 2

    snapshot = None
    if args.snapshot:
        # Protege comme --events / --syslog / --audit le sont deja. Sans cela,
        # une faute de frappe sur --snapshot rendait un traceback et le code 1,
        # et `--json` ecrivait un fichier de ZERO octet : un script appelant ne
        # pouvait pas distinguer « rapport perdu » de « verdicts trouves ».
        try:
            snapshot = HostSnapshot.load(args.snapshot, lang)
        except (ValueError, OSError) as e:
            _erreur(f"--snapshot {args.snapshot}: {e}")
            return 2

    # Fuseau valide AVANT toute lecture : une faute de frappe doit se dire
    # tout de suite, pas apres avoir parse trois fichiers.
    syslog_tz = None
    if args.syslog_tz:
        if not args.syslog:
            # Sans --syslog, l'option ne s'applique a rien. Le silence ferait
            # croire a un decalage corrige alors que rien n'a bouge.
            print(t("err.syslog_tz_needs_syslog", lang), file=sys.stderr)
            return 2
        from .sources.syslog import parse_tz
        try:
            syslog_tz = parse_tz(args.syslog_tz, lang)
        except ValueError as e:
            _erreur(f"--syslog-tz: {e}")
            return 2

    timeline = None
    if args.events or args.syslog or args.audit or args.changes:
        from .timeline import Timeline
        timeline = Timeline()
        # OSError attrape aussi : un chemin --events/--syslog invalide doit
        # produire le meme message propre qu'un format invalide, pas un
        # traceback (les deux parseurs n'ont pas la meme convention interne,
        # le CLI unifie).
        for path in args.events:
            from .sources import evtx
            try:
                evs, st = evtx.parse(path, lang)
            except (ValueError, OSError) as e:
                _erreur(f"--events {path}: {e}")
                return 2
            timeline.add_source(f"events:{Path(path).name}", evs, st)
        # Ancre de datation RFC3164 = la capture, pas l'horloge du poste :
        # un bundle archive (log de fevrier analyse en juillet) resterait
        # sinon date de l'annee courante et sortirait de la fenetre.
        syslog_anchor = None
        # `is not None` et non la veracite : l'epoch 0 est une VALEUR (pcap
        # synthetique ou anonymise), pas une absence. Un simple `if`
        # retombait alors sur l'horloge du POSTE pour dater les lignes RFC3164,
        # sans le moindre signal — meme panne muette que celle corrigee dans
        # correlate.py, et elle deplace les evenements de plusieurs decennies.
        # Tous protocoles : une capture DNS ou UDP seule a une date, elle aussi.
        fin_capture = cap.t_fin_journaux
        if fin_capture is not None:
            from datetime import datetime as _dt, timezone as _tz
            try:
                # Ancre AWARE en UTC, jamais naive locale : sous Windows
                # fromtimestamp() sans fuseau leve pour un instant local
                # anterieur a l'epoch (poste a l'ouest de Greenwich + capture
                # proche de 0), et le repli du parseur syslog relisait alors
                # l'ancre comme de l'UTC — l'annee de reference basculait de
                # 1970 a 1969, les lignes RFC3164 sortaient de la fenetre et
                # le rapport affirmait « aucun changement detecte ». Avec un
                # fuseau explicite, fromtimestamp n'appelle jamais localtime
                # et le calcul est de l'arithmetique pure (audit du 26/07).
                syslog_anchor = _dt.fromtimestamp(fin_capture, _tz.utc)
            except (OSError, OverflowError, ValueError):
                syslog_anchor = None
        for path in args.syslog:
            from .sources import syslog as syslog_src
            try:
                evs, st = syslog_src.parse(path, now=syslog_anchor,
                                           tz=syslog_tz, lang=lang)
            except (ValueError, OSError) as e:
                _erreur(f"--syslog {path}: {e}")
                return 2
            # Rafales : detectees ICI et non dans syslog.parse(), qui doit
            # rester un pur etage decoder (contrat de timeline.py) et dont les
            # stats comptent des LIGNES lues, pas des evenements synthetises.
            # Detectees par FICHIER : deux syslog centraux differents n'ont
            # aucune raison de melanger leurs rythmes de reference.
            from .burst import detect_bursts
            rafales = detect_bursts(evs)
            st.bursts = len(rafales)
            timeline.add_source(f"syslog:{Path(path).name}", evs + rafales, st)
        for path in args.audit:
            from .sources import auditd
            try:
                evs, st = auditd.parse(path, lang)
            except (ValueError, OSError) as e:
                _erreur(f"--audit {path}: {e}")
                return 2
            timeline.add_source(f"audit:{Path(path).name}", evs, st)
        for path in args.changes:
            from .sources import changes
            try:
                evs, st = changes.parse(path, lang)
            except (ValueError, OSError) as e:
                _erreur(f"--changes: {e}")
                return 2
            timeline.add_source(f"changes:{Path(path).name}", evs, st)
    # Balayages de ports : lus dans la CAPTURE, donc disponibles meme sans
    # aucune source de journaux. Quand il y en a un et qu'aucune source n'a ete
    # fournie, on cree la timeline pour lui : taire un scan present dans le
    # pcap parce que l'admin n'a pas passe --syslog serait exactement la panne
    # muette que cet outil traque.
    from .flows import detect_scans
    from .timeline import Timeline
    balayages = detect_scans(flows)
    if balayages:
        if timeline is None:
            timeline = Timeline()
        # Pas de add_source : la capture n'est pas une SOURCE de journaux, ses
        # paquets sont deja comptes dans cap.stats. Lui inventer un SourceStats
        # ferait afficher « 0 entrees lues sur 0 » sous la timeline, c'est-a-dire
        # une ligne de comptabilite fausse a cote d'un fait vrai.
        timeline.events.extend(balayages)
        timeline.events.sort(key=lambda e: e.ts)
    # Comparer les heures avant que la fenetre retire les changements.
    clock_mismatch = capture_clock_mismatch(cap, timeline)
    if timeline is not None and cap.tcp_packets:
        # Fenetre : les changements des 15 min qui precedent la capture ;
        # rien apres sa fin ne peut expliquer ce qu'elle contient. Ses bornes
        # sont celles de TOUS les paquets : un seul SYN avant une panne UDP
        # arretait la chronologie a ce SYN, et le changement qui l'expliquait
        # n'etait plus propose.
        timeline = timeline.window(cap.t_first_seen, cap.t_fin_journaux)

    # UN seul rendu JSON, partage entre --json et --explain. Deux appels
    # separes avaient deja diverge une fois : celui d'--explain omettait le
    # compte d'orphelins, et la synthese narrative relisait un rapport
    # different de celui affiche a l'utilisateur (backlog 0.8.1). Construit
    # une fois, il ne peut plus diverger.
    rapport_json = None
    if args.json or args.explain:
        rapport_json = to_json(cap, verdicts, snapshot, timeline, lang,
                               dns_verdicts=dns_verdicts, dns_links=dns_links,
                               udp_verdicts=udp_verdicts,
                               dns_orphelines=len(dns_orphelines),
                               dns_tcp_coupees=dns_tcp_coupees,
                               clock_mismatch=clock_mismatch)
    if args.json:
        print(rapport_json)
    else:
        render_console(cap, verdicts, snapshot, top=args.top,
                       timeline=timeline, lang=lang,
                       dns_verdicts=dns_verdicts, dns_links=dns_links,
                       udp_verdicts=udp_verdicts,
                       dns_orphelines=len(dns_orphelines),
                       dns_tcp_coupees=dns_tcp_coupees,
                       clock_mismatch=clock_mismatch)

    if args.explain:
        from .explain import explain, ExplainUnavailable
        try:
            # Le MEME rapport que celui rendu a l'utilisateur, etages DNS,
            # UDP et orphelins compris : sans eux, la synthese narrative
            # expliquerait une capture dont elle ignore une partie - et elle
            # le ferait avec aplomb.
            #
            # Avec --json, elle part sur la sortie d'erreur : a la suite du
            # JSON, elle le rendait illisible pour le script qui l'attend.
            print(explain(rapport_json, lang) + "\n",
                  file=sys.stderr if args.json else sys.stdout)
        except ExplainUnavailable as e:
            _erreur(t("explain.unavailable", lang, e=e))

    # Code retour utilisable en script : 0 = rien d'anormal, 1 = au moins un
    # verdict non-RAS (meme convention que grep : "trouve" vs "rien trouve").
    # Les verdicts DNS comptent AUTANT que ceux des flux : une resolution de
    # 2,4 s devant des connexions saines rendait 0, et toute supervision
    # branchee sur ce code lisait « rien d'anormal » pendant que l'utilisateur
    # attendait. Le silence en console avait ete corrige ; celui-ci, plus
    # discret encore, ne se voit que d'un script.
    problematic = (any(fv.primary and fv.verdict != "RAS" for fv in verdicts)
                   or any(dv.primary and dv.verdict != "RAS"
                          for dv in dns_verdicts)
                   or any(uv.primary and uv.verdict != "RAS"
                          for uv in udp_verdicts))
    return 1 if problematic else 0


def cmd_capture(args: argparse.Namespace) -> int:
    """Delegue au script de capture assistee de la plateforme courante.

    Le script fait deux choses en parallele : capture reseau ciblee (pktmon
    sur Windows — natif, zero install ; tcpdump sur Linux) + snapshot de
    l'etat hote (sockets/PID/process, CPU, disque) au meme moment.
    """
    # DANS le paquet, jamais a cote : `parent.parent / "capture"` visait la
    # racine du depot, qui n'existe pas apres un `pip install` — le dossier
    # cible devenait site-packages/capture et la sous-commande sortait en
    # erreur 2 pour TOUT utilisateur installe, alors qu'elle est annoncee dans
    # l'aide (verifie sur le wheel 0.3.0 le 25/07/2026).
    # Refuser explicitement plutot que de lancer le script Linux sur un OS
    # qui n'en a aucune des briques : sur macOS, capture.sh echoue sur `ss`
    # (inexistant), /proc/loadavg (inexistant) et `tcpdump -i any` (pas de
    # pseudo-interface `any` en BSD), en laissant un tcpdump orphelin en train
    # d'ecrire. Mieux vaut un message honnete (audit du 26/07).
    lang = resolve_lang(args.lang)
    systeme = platform.system()
    if systeme not in ("Windows", "Linux"):
        print(t("err.capture_unsupported_os", lang,
                systeme=systeme or t("err.capture_os_unknown", lang)),
              file=sys.stderr)
        return 2
    here = Path(__file__).parent / "capture"
    if systeme == "Windows":
        script = here / "capture.ps1"
        cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
               "-File", str(script)]
        if args.duration:
            cmd += ["-DurationSec", str(args.duration)]
        if args.out:
            cmd += ["-OutDir", str(args.out)]
    else:
        script = here / "capture.sh"
        cmd = ["bash", str(script)]
        if args.duration:
            cmd += ["-d", str(args.duration)]
        if args.out:
            cmd += ["-o", str(args.out)]
    if not script.exists():
        print(t("err.capture_script_missing", lang, path=script),
              file=sys.stderr)
        return 2
    try:
        # 0 ou 2, rien d'autre : 1 est le code d'un verdict, et bash comme
        # powershell le rendent a la moindre erreur du script.
        return 0 if subprocess.call(cmd) == 0 else 2
    except FileNotFoundError:
        # bash absent (Alpine/busybox, image distroless) ou powershell hors
        # du PATH : un traceback nu n'aide personne.
        print(t("err.interpreter_missing", lang, cmd=cmd[0]), file=sys.stderr)
        return 2


def cmd_compare(args: argparse.Namespace) -> int:
    """Compare deux captures du meme trafic prises en deux points."""
    from rich.text import Text

    from .compare import comparer_captures
    from .report import Ecran

    lang = resolve_lang(args.lang)

    captures = []
    for chemin in (args.amont, args.aval):
        cap = _lire_capture(chemin, lang, nomme=True)
        if cap is None:
            return 2
        captures.append(cap)
    resultats, diag = comparer_captures(*captures, lang)

    # En mode --json, RIEN d'autre ne doit sortir sur stdout : une seule
    # ligne de contexte suffit a rendre la sortie non parsable par le script
    # appelant. Les avertissements partent alors sur stderr.
    con = Ecran(file=sys.stderr if args.json else None)
    con.print()
    con.print(Text(t("compare.diag", lang, a=diag["flux_a"], b=diag["flux_b"],
                     communs=diag["flux_communs"]), style="dim"))
    if diag["nat_probable"]:
        con.print(Text(t("compare.nat", lang), style="bold red"))
        return 2
    if not resultats:
        con.print(Text(t("compare.no_common", lang), style="bold red"))
        return 2

    if args.json:
        import json
        print(json.dumps({
            "netverdict_compare": 1,
            "diagnostic": diag,
            "flux": [{
                "flow": str(c.cle),
                "verdict": c.verdict(lang)[0],
                "explication": c.verdict(lang)[1],
                "offset_horloge_s": c.offset_horloge_s,
                "latence_reseau_ms": c.latence_reseau_ms,
                "note": c.note,
                "sens": [{"sens": e.sens, "emis": e.segments_amont,
                          "retrouves": e.segments_aval, "perdus": e.perdus,
                          "taux_perte": round(e.taux_perte, 4)}
                         for e in c.ecarts],
            } for c in resultats],
        }, indent=2, ensure_ascii=False))
        return 1 if any(c.verdict(lang)[0] == "RESEAU" for c in resultats) else 0

    from .report import verdict_label
    couleurs = {"RESEAU": "bold red", "RAS": "bold green", "AMBIGU": "bold cyan"}
    for c in resultats[:args.top]:
        verdict, phrase = c.verdict(lang)
        con.print()
        con.print(Text(f" {verdict_label(verdict, lang)} ",
                       style=couleurs.get(verdict, "bold")),
                  Text(f"— {c.cle}"))
        con.print(Text(f"  {phrase}"))
        for e in c.ecarts:
            con.print(Text(t("compare.direction_line", lang, sens=e.sens,
                             amont=e.segments_amont, aval=e.segments_aval)
                           + (t("compare.lost", lang, n=e.perdus,
                                taux=e.taux_perte) if e.perdus else "")))
        if c.latence_reseau_ms is not None:
            con.print(Text(t("compare.latency", lang, ms=c.latence_reseau_ms),
                           style="dim"))
        if c.offset_horloge_s:
            con.print(Text(t("compare.clock_offset", lang,
                             s=c.offset_horloge_s), style="dim"))
        if c.note:
            con.print(Text(f"  ! {c.note}", style="yellow"))
    if len(resultats) > args.top:
        con.print(Text(t("compare.more_flows", lang,
                         n=len(resultats) - args.top), style="dim"))
    con.print()
    return 1 if any(c.verdict(lang)[0] == "RESEAU" for c in resultats) else 0


def cmd_rules(args: argparse.Namespace) -> int:
    from .rules.engine import (load_rules, load_dns_rules, load_udp_rules,
                               RuleError)
    lang = resolve_lang(args.lang)
    try:
        # LES TROIS contrats, pas seulement les flux TCP. Cette commande sert a
        # ecrire des regles : n'en montrer qu'un tiers cachait l'existence des
        # scopes dns et udp, et surtout ne VALIDAIT pas les regles utilisateur
        # portant ces scopes - un `--rules` fautif restait donc muet ici avant
        # d'exploser au milieu d'une analyse (revue du 15/08/2026).
        rules = (load_rules(args.rules) + load_dns_rules(args.rules)
                 + load_udp_rules(args.rules))
    except RuleError as e:
        _erreur(t("err.rules", lang, e=e))
        return 2
    # Le JETON de verdict est garde tel quel ici, et non son libelle : cette
    # sortie sert a ecrire des regles (--rules), donc a manipuler des
    # identifiants. Seul le titre suit la langue.
    for r in sorted(rules, key=lambda x: (x.scope, -x.priority)):
        print(f"{r.scope:<5} {r.priority:>3}  {r.verdict:<7} {r.id:<30} "
              f"{r.title_for(lang)}")
    return 0


def _au_moins(minimum: int, lang: str):
    """Un entier avec un plancher, pour argparse, qui sort alors en 2.
    `--duration -5` capturait zero seconde et annoncait un bundle pret."""
    def entier(texte: str) -> int:
        n = int(texte)
        if n < minimum:
            raise argparse.ArgumentTypeError(
                t("err.too_small", lang, n=n, minimum=minimum))
        return n
    entier.__name__ = "int"        # le nom qu'argparse cite pour « abc »
    return entier


def _abandonne(flux) -> None:
    """L'interpreteur vide ses sorties en se fermant : sur une sortie coupee ou
    pleine, il y laisserait une trace et le code 120."""
    try:
        nulle_part = os.open(os.devnull, os.O_WRONLY)
        os.dup2(nulle_part, flux.fileno())
        os.close(nulle_part)
    except (OSError, ValueError, AttributeError):
        pass                       # sortie remplacee par un test, ou fermee


def main(argv: list[str] | None = None) -> int:
    # Sortie en UTF-8, quelle que soit la console. Sans ca, sous Windows, un
    # stdout redirige encode en cp1252 : une donnee LINUX parfaitement banale
    # (hostname non latin-1, message syslog, proctitle auditd) faisait lever
    # UnicodeEncodeError en plein print. Le JSON etant emis en UN SEUL print,
    # le fichier de sortie faisait 0 OCTET et le process rendait 1 — le meme
    # code que « des verdicts ont ete trouves » : un script appelant ne pouvait
    # pas distinguer un probleme trouve d'un rapport perdu (audit du 26/07).
    # errors="replace" plutot que strict : mieux vaut un caractere de
    # remplacement qu'un rapport perdu.
    for flux in (sys.stdout, sys.stderr):
        try:
            flux.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass          # flux remplace par un test ou non reconfigurable
    # L'aide elle-meme suit $NETVERDICT_LANG : argparse construit ses textes
    # AVANT de lire --lang, donc l'option ne peut pas traduire sa propre aide.
    # La variable d'environnement, elle, est lisible tout de suite.
    hlang = resolve_lang()
    p = _Arguments(
        prog="netverdict",
        description=t("help.description", hlang),
    )
    p.add_argument("--version", action="version", version=f"netverdict {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def add_lang(parser):
        # Sur CHAQUE sous-commande plutot qu'en global : `netverdict analyze
        # x.pcap --lang en` est l'ordre qu'on tape naturellement, et un
        # argument global devrait se placer avant la sous-commande.
        parser.add_argument("--lang", choices=list(LANGS), default=None,
                            help=t("help.lang", hlang))

    pa = sub.add_parser("analyze", help=t("help.analyze", hlang))
    pa.add_argument("capture", help=t("help.capture_arg", hlang))
    pa.add_argument("--snapshot", help=t("help.snapshot", hlang))
    pa.add_argument("--events", action="append", default=[],
                    help=t("help.events", hlang))
    pa.add_argument("--syslog", action="append", default=[],
                    help=t("help.syslog", hlang))
    pa.add_argument("--audit", action="append", default=[],
                    help=t("help.audit", hlang))
    pa.add_argument("--changes", action="append", default=[],
                    metavar=t("help.changes_metavar", hlang),
                    help=t("help.changes", hlang))
    pa.add_argument("--syslog-tz", metavar=t("help.syslog_tz_metavar", hlang),
                    help=t("help.syslog_tz", hlang))
    pa.add_argument("--rules", action="append", default=[],
                    help=t("help.rules", hlang))
    pa.add_argument("--json", action="store_true", help=t("help.json", hlang))
    pa.add_argument("--top", type=_au_moins(0, hlang), default=10,
                    help=t("help.top", hlang))
    pa.add_argument("--explain", action="store_true",
                    help=t("help.explain", hlang))
    add_lang(pa)
    pa.set_defaults(func=cmd_analyze)

    pc = sub.add_parser("capture", help=t("help.capture", hlang))
    pc.add_argument("--duration", type=_au_moins(1, hlang),
                    help=t("help.duration", hlang))
    pc.add_argument("--out", help=t("help.out", hlang))
    add_lang(pc)
    pc.set_defaults(func=cmd_capture)

    pcmp = sub.add_parser("compare", help=t("help.compare", hlang))
    pcmp.add_argument("amont", help=t("help.amont", hlang))
    pcmp.add_argument("aval", help=t("help.aval", hlang))
    pcmp.add_argument("--json", action="store_true",
                      help=t("help.compare_json", hlang))
    pcmp.add_argument("--top", type=_au_moins(0, hlang), default=10,
                      help=t("help.compare_top", hlang))
    add_lang(pcmp)
    pcmp.set_defaults(func=cmd_compare)

    pr = sub.add_parser("rules", help=t("help.rules_cmd", hlang))
    pr.add_argument("--rules", action="append", default=[],
                    help=t("help.rules", hlang))
    add_lang(pr)
    pr.set_defaults(func=cmd_rules)

    langue = None
    try:
        try:
            args = p.parse_args(argv)
            langue = args.lang
            return args.func(args)
        finally:
            # ICI, et pas a la fermeture de l'interpreteur, ou plus personne ne
            # peut choisir le code retour. L'aide et les erreurs d'argparse y
            # passent aussi : il les ecrit, puis sort.
            for flux in (sys.stdout, sys.stderr):
                if flux is not None:
                    flux.flush()
    except OSError as e:
        # Les fichiers lus ont deja leurs filets : ce qui arrive ici est la
        # sortie qui ne s'ecrit plus. Elle rendait une trace, avec le code 1
        # d'un verdict ou le 120 de l'interpreteur.
        _abandonne(sys.stdout)
        try:
            # Lecteur parti (`| head`) : il a ce qu'il voulait, rien a dire.
            # Windows le signale par EINVAL.
            if not (isinstance(e, BrokenPipeError)
                    or (os.name == "nt" and e.errno == errno.EINVAL)):
                _erreur(t("err.stopped", resolve_lang(langue), e=e))
            sys.stderr.flush()
        except (OSError, AttributeError):
            # `> journal 2>&1` sur un disque plein : nulle part ou le dire.
            _abandonne(sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
