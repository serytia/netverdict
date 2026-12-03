"""Quatre verdicts faux lies a la CAPTURE elle-meme (revue du 03/12/2026).

Aucun ne venait du reseau observe : tous venaient de la facon dont la capture
est prise par le script livre (`tcpdump -i any -s 96`) ou du moment ou elle
demarre.

  A1  port ephemere recycle, premiere connexion commencee avant la capture ;
  A2  datagrammes UDP et DNS vus deux fois (pont + `-i any`) ;
  A3  nom DNS coupe par le snaplen ;
  A4  dedoublonnage TCP qui jetait des ACK distincts (IPv6 surtout).

Chaque cas porte son temoin : la meme capture sans le piege.
"""
import json
import socket
import struct

import dpkt
from dpkt.tcp import TH_ACK, TH_FIN, TH_PUSH, TH_SYN

from make_fixtures import CLIENT, SERVER, _handshake, _tcp, write_pcap
from netverdict.cli import main
from netverdict.flows import build_flows
from netverdict.pcap import read_capture
from netverdict.rules.engine import evaluate, load_rules
from netverdict.signals import compute_signals

PA = TH_PUSH | TH_ACK
RESOLVEUR = "10.0.0.53"
C6, S6 = "2001:db8::42", "2001:db8::5"
MAC_A, MAC_B = b"\x02" * 6, b"\x04" * 6
NOM_LONG = "orders-db.prod.eu-west-1.rds.amazonaws.com"      # 42 caracteres


# ------------------------------------------------------------------ fabriques
def _udp4(ts, src, dst, sport, dport, charge, ip_id):
    u = dpkt.udp.UDP(sport=sport, dport=dport, data=charge)
    u.ulen = 8 + len(charge)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst),
                    p=dpkt.ip.IP_PROTO_UDP, ttl=64, id=ip_id)
    ip.data = u
    ip.len = 20 + u.ulen
    return (ts, bytes(dpkt.ethernet.Ethernet(
        src=MAC_A, dst=MAC_B, type=dpkt.ethernet.ETH_TYPE_IP, data=ip)))


def _udp6(ts, src, dst, sport, dport, charge):
    u = dpkt.udp.UDP(sport=sport, dport=dport, data=charge)
    u.ulen = 8 + len(charge)
    ip = dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, src),
                      dst=socket.inet_pton(socket.AF_INET6, dst),
                      nxt=dpkt.ip.IP_PROTO_UDP, hlim=64, plen=u.ulen)
    ip.data = u
    return (ts, bytes(dpkt.ethernet.Ethernet(
        src=MAC_A, dst=MAC_B, type=dpkt.ethernet.ETH_TYPE_IP6, data=ip)))


def _dns(txid, nom, reponse=False, rcode=0, adresse=None):
    q = b"".join(bytes([len(x)]) + x.encode() for x in nom.split("."))
    q += b"\x00" + struct.pack(">HH", 1, 1)
    drapeaux = (0x8180 | rcode) if reponse else 0x0100
    an = 1 if (reponse and adresse) else 0
    corps = struct.pack(">HHHHHH", txid, drapeaux, 1, an, 0, 0) + q
    if an:
        corps += (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4)
                  + socket.inet_aton(adresse))
    return corps


def _tcp6(ts, du_client, flags, seq, ack, charge=b"", win=65535, opts=b"",
          cport=56003, sport=443):
    seg = dpkt.tcp.TCP(sport=cport if du_client else sport,
                       dport=sport if du_client else cport,
                       flags=flags, seq=seq, ack=ack, win=win)
    seg.opts = opts
    seg.off = (20 + len(opts)) // 4
    seg.data = charge
    src, dst = (C6, S6) if du_client else (S6, C6)
    ip = dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, src),
                      dst=socket.inet_pton(socket.AF_INET6, dst),
                      nxt=dpkt.ip.IP_PROTO_TCP, hlim=64,
                      plen=20 + len(opts) + len(charge))
    ip.data = seg
    return (ts, bytes(dpkt.ethernet.Ethernet(
        src=MAC_A, dst=MAC_B, type=dpkt.ethernet.ETH_TYPE_IP6, data=ip)))


def _sack(gauche, droite):
    return bytes([1, 1, 5, 10]) + struct.pack(">II", gauche, droite)


def _ecrit(tmp_path, nom, pkts, snaplen=None):
    chemin = tmp_path / f"{nom}.pcap"
    pkts = sorted(pkts, key=lambda p: p[0])
    if snaplen is None:
        write_pcap(chemin, pkts)
        return chemin
    # Ecriture a la main : chaque trame coupee a `snaplen`, comme tcpdump -s.
    with open(chemin, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, 1))
        for ts, buf in pkts:
            sec = int(ts)
            pris = buf[:snaplen]
            f.write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)),
                                len(pris), len(buf)) + pris)
    return chemin


def _json(capsys, chemin):
    capsys.readouterr()
    code = main(["analyze", str(chemin), "--json"])
    return code, json.loads(capsys.readouterr().out)


def _ids(entree):
    out = []
    for m in entree.get("matches", []):
        for cle in ("id", "rule", "rule_id"):
            if cle in m:
                v = m[cle]
                out.append(v.get("id") if isinstance(v, dict) else v)
                break
    return out


def _flux(chemin):
    regles = load_rules()
    res = []
    for fl in build_flows(read_capture(chemin)):
        sig = compute_signals(fl)
        res.append((fl, sig, evaluate([sig], regles, lang="en")[0]))
    return res


def _session(cport, t, c, s, avec_syn, deux_sens=True, n=6):
    """Une session saine, sans aucune perte, close proprement."""
    pkts = []
    if avec_syn:
        pkts += _handshake(t, cport, 443, cseq=c - 1, sseq=s - 1)
        t += 0.01
    for _ in range(n):
        pkts.append(_tcp(t, CLIENT, SERVER, cport, 443, PA, seq=c, ack=s,
                         payload=b"q" * 100))
        c += 100
        if deux_sens:
            pkts.append(_tcp(t + 0.010, SERVER, CLIENT, 443, cport, PA, seq=s,
                             ack=c, payload=b"r" * 500))
            s += 500
            pkts.append(_tcp(t + 0.011, CLIENT, SERVER, cport, 443, TH_ACK,
                             seq=c, ack=s))
        else:
            pkts.append(_tcp(t + 0.002, SERVER, CLIENT, 443, cport, TH_ACK,
                             seq=s, ack=c))
        t += 0.08
    pkts.append(_tcp(t, CLIENT, SERVER, cport, 443, TH_FIN | TH_ACK, seq=c, ack=s))
    pkts.append(_tcp(t + 0.001, SERVER, CLIENT, 443, cport, TH_FIN | TH_ACK,
                     seq=s, ack=c + 1))
    pkts.append(_tcp(t + 0.002, CLIENT, SERVER, cport, 443, TH_ACK,
                     seq=c + 1, ack=s + 1))
    return pkts


# ------------------------------------------------------------------ A1
class TestPortRecycleSansSynInitial:
    """La capture demarre au milieu d'une connexion ; le port est repris."""

    def _deux_sessions(self, deux_sens, premiere_avec_syn=False):
        return (_session(51201, 0.0, 3_000_000, 4_000_000, premiere_avec_syn, deux_sens)
                + _session(51201, 5.0, 1001, 2001, True, deux_sens))

    def test_deux_sens_deux_flux_sans_perte(self, tmp_path):
        res = _flux(_ecrit(tmp_path, "recycle2", self._deux_sessions(True)))
        assert len(res) == 2
        for _fl, sig, fv in res:
            assert sig.retrans_total == 0
            assert fv.verdict != "RESEAU"
        # La seconde connexion, complete, est jugee saine.
        assert res[1][2].primary.rule.id == "clean"

    def test_un_sens_deux_flux_sans_perte(self, tmp_path):
        res = _flux(_ecrit(tmp_path, "recycle1", self._deux_sessions(False)))
        assert len(res) == 2
        assert all(sig.retrans_total == 0 for _fl, sig, _fv in res)

    def test_temoin_avec_syn_initial_inchange(self, tmp_path):
        res = _flux(_ecrit(tmp_path, "temoin", self._deux_sessions(True, True)))
        assert len(res) == 2
        assert all(sig.retrans_total == 0 for _fl, sig, _fv in res)

    def test_synack_lu_avant_son_syn_reste_dans_le_meme_flux(self, tmp_path):
        # Capture sur plusieurs interfaces : le SYN/ACK peut preceder son SYN
        # de quelques microsecondes dans le fichier.
        pkts = [_tcp(0.000000, SERVER, CLIENT, 443, 51300, TH_SYN | TH_ACK,
                     seq=2000, ack=1001),
                _tcp(0.000005, CLIENT, SERVER, 51300, 443, TH_SYN, seq=1000),
                _tcp(0.001, CLIENT, SERVER, 51300, 443, TH_ACK, seq=1001, ack=2001),
                _tcp(0.010, CLIENT, SERVER, 51300, 443, PA, seq=1001, ack=2001,
                     payload=b"q" * 100),
                _tcp(0.011, SERVER, CLIENT, 443, 51300, TH_ACK, seq=2001, ack=1101)]
        chemin = tmp_path / "ordre.pcap"
        write_pcap(chemin, pkts)                    # ordre du fichier conserve
        assert len(build_flows(read_capture(chemin))) == 1

    def test_syn_lu_apres_les_paquets_de_sa_connexion(self, tmp_path):
        # Deux captures fusionnees aux horloges decalees, ou `-i any` qui
        # rend les interfaces dans le desordre : le SYN arrive apres le
        # SYN/ACK, l'ACK et la premiere donnee de SA connexion. Son numero
        # le designe (le flux porte deja ISN+1) : on ne coupe pas.
        pkts = [_tcp(0.000, SERVER, CLIENT, 443, 51302, TH_SYN | TH_ACK,
                     seq=2000, ack=1001),
                _tcp(0.001, CLIENT, SERVER, 51302, 443, TH_ACK, seq=1001, ack=2001),
                _tcp(0.002, CLIENT, SERVER, 51302, 443, PA, seq=1001, ack=2001,
                     payload=b"q" * 100),
                _tcp(0.003, CLIENT, SERVER, 51302, 443, TH_SYN, seq=1000),
                _tcp(0.004, SERVER, CLIENT, 443, 51302, TH_ACK, seq=2001, ack=1101)]
        assert len(build_flows(read_capture(_ecrit(tmp_path, "tard", pkts)))) == 1

    def test_syn_renvoye_sans_reponse_reste_un_flux(self, tmp_path):
        pkts = [_tcp(t, CLIENT, SERVER, 51301, 443, TH_SYN, seq=1000)
                for t in (0.0, 1.0, 3.0)]
        assert len(build_flows(read_capture(_ecrit(tmp_path, "syn3", pkts)))) == 1


# ------------------------------------------------------------------ A2
class TestDoublonsUdpEtDns:
    Q = _dns(0x1234, "api.corp.local")
    R = _dns(0x1234, "api.corp.local", reponse=True, adresse="10.0.0.80")

    def test_doublon_de_capture_n_est_pas_une_reemission(self, tmp_path, capsys):
        pkts = [_udp4(1.0, CLIENT, RESOLVEUR, 54321, 53, self.Q, 100),
                _udp4(1.00002, CLIENT, RESOLVEUR, 54321, 53, self.Q, 100),
                _udp4(1.005, RESOLVEUR, CLIENT, 53, 54321, self.R, 200),
                _udp4(1.00502, RESOLVEUR, CLIENT, 53, 54321, self.R, 200)]
        code, d = _json(capsys, _ecrit(tmp_path, "dup", pkts))
        assert code == 0
        assert [_ids(e) for e in d["dns"]] == [["dns-clean"]]
        assert d["dns"][0]["signals"]["attempts"] == 1
        assert d["stats"]["udp_dup_capture_skipped"] == 2
        assert d["stats"]["dns_orphelins"] == 0

    def test_temoin_sans_doublon(self, tmp_path, capsys):
        pkts = [_udp4(1.0, CLIENT, RESOLVEUR, 54321, 53, self.Q, 100),
                _udp4(1.005, RESOLVEUR, CLIENT, 53, 54321, self.R, 200)]
        code, d = _json(capsys, _ecrit(tmp_path, "sain", pkts))
        assert code == 0
        assert d["stats"]["udp_dup_capture_skipped"] == 0

    def test_vraie_reemission_reste_comptee(self, tmp_path, capsys):
        pkts = [_udp4(1.0, CLIENT, RESOLVEUR, 54321, 53, self.Q, 100),
                _udp4(1.3, CLIENT, RESOLVEUR, 54321, 53, self.Q, 101),
                _udp4(1.305, RESOLVEUR, CLIENT, 53, 54321, self.R, 200)]
        code, d = _json(capsys, _ecrit(tmp_path, "retry", pkts))
        assert code == 1
        assert d["dns"][0]["signals"]["attempts"] == 2
        assert _ids(d["dns"][0]) == ["dns-answered-after-retry"]
        assert d["stats"]["udp_dup_capture_skipped"] == 0

    def test_meme_charge_autre_identifiant_ip_n_est_pas_un_doublon(self, tmp_path, capsys):
        # Deux envois reels, meme charge, a 50 us : l'identifiant IP differe.
        pkts = [_udp4(1.0, CLIENT, RESOLVEUR, 54321, 53, self.Q, 100),
                _udp4(1.00005, CLIENT, RESOLVEUR, 54321, 53, self.Q, 101),
                _udp4(1.005, RESOLVEUR, CLIENT, 53, 54321, self.R, 200)]
        _code, d = _json(capsys, _ecrit(tmp_path, "deux", pkts))
        assert d["stats"]["udp_dup_capture_skipped"] == 0
        assert d["dns"][0]["signals"]["attempts"] == 2

    def test_doublon_udp_hors_dns(self, tmp_path, capsys):
        charge = b"\x23" + b"\x00" * 47                       # forme d'une question NTP
        pkts = [_udp4(1.0, CLIENT, SERVER, 40000, 123, charge, 300),
                _udp4(1.00003, CLIENT, SERVER, 40000, 123, charge, 300),
                _udp4(9.0, CLIENT, SERVER, 40001, 9999, b"x", 301)]
        _code, d = _json(capsys, _ecrit(tmp_path, "ntp", pkts))
        ntp = [e for e in d["udp"] if e["signals"]["sport"] == 123]
        assert ntp and ntp[0]["signals"]["pkts_c2s"] == 1
        assert d["stats"]["udp_dup_capture_skipped"] == 1

    def test_doublon_en_ipv6_sans_identifiant_ip(self, tmp_path):
        charge = b"etat=ok"
        pkts = [_udp6(1.0, C6, S6, 40000, 9999, charge),
                _udp6(1.00002, C6, S6, 40000, 9999, charge),
                _udp6(1.00004, C6, S6, 40000, 9999, b"etat=ko")]
        cap = read_capture(_ecrit(tmp_path, "v6", pkts))
        assert cap.stats.udp_dup_capture == 1
        assert len(cap.udp_packets) == 2


# ------------------------------------------------------------------ A3
class TestNomDnsCoupeParLeSnaplen:
    def _paire(self, rcode, txid=0x2222, cport=54400, nom=NOM_LONG, t=0.0, ip_id=300):
        adresse = "10.0.0.80" if rcode == 0 else None
        return [_udp4(t, CLIENT, RESOLVEUR, cport, 53, _dns(txid, nom), ip_id),
                _udp4(t + 0.015, RESOLVEUR, CLIENT, 53, cport,
                      _dns(txid, nom, reponse=True, rcode=rcode, adresse=adresse),
                      ip_id + 1)]

    def test_la_question_est_bien_coupee_a_96_octets(self):
        # 14 (Ethernet) + 20 (IP) + 8 (UDP) + 12 (en-tete DNS) = 54 ; il reste
        # 42 octets, le nom en demande 44 sur le fil.
        assert len(self._paire(2)[0][1]) > 96

    def test_servfail_reste_un_servfail(self, tmp_path, capsys):
        code, d = _json(capsys, _ecrit(tmp_path, "s96", self._paire(2), snaplen=96))
        assert code == 1
        assert [_ids(e) for e in d["dns"]] == [["dns-servfail"]]
        sig = d["dns"][0]["signals"]
        assert sig["qname_truncated"] is True
        assert sig["qname"].endswith("...") and sig["qname"].startswith("orders-db.prod")
        assert sig["qtype"] == "?"
        assert 14 <= sig["latency_ms"] <= 16
        # L'etage UDP ne juge plus l'echange a la place de l'etage DNS.
        assert not any("udp-exchange-ok" in _ids(e) for e in d["udp"])
        assert d["stats"]["dns_orphelins"] == 0

    def test_le_rapport_dit_que_le_nom_est_coupe(self, tmp_path, capsys):
        # La remediation cite le nom dans une commande (`dig ... {qname}`) :
        # un debut de nom presente comme le nom ferait interroger le
        # resolveur sur un hote qui n'existe pas.
        chemin = _ecrit(tmp_path, "s96", self._paire(2), snaplen=96)
        for lang, attendu in (("en", "name cut by the capture snaplen"),
                              ("fr", "nom coupe par le snaplen")):
            capsys.readouterr()
            assert main(["analyze", str(chemin), "--lang", lang]) == 1
            # Les bordures du panneau tombent ou la largeur du terminal les
            # met : on les retire avant de chercher la phrase.
            brut = capsys.readouterr().out
            sortie = " ".join("".join(
                c if c.isalnum() or c in ".:-'()" else " " for c in brut).split())
            assert attendu in sortie
            assert "orders-db.prod" in sortie
            assert NOM_LONG not in sortie

    def test_temoin_capture_entiere(self, tmp_path, capsys):
        code, d = _json(capsys, _ecrit(tmp_path, "entier", self._paire(2)))
        assert code == 1
        assert [_ids(e) for e in d["dns"]] == [["dns-servfail"]]
        assert d["dns"][0]["signals"]["qname"] == NOM_LONG
        assert d["dns"][0]["signals"]["qname_truncated"] is False

    def test_resolution_saine_coupee_reste_saine(self, tmp_path, capsys):
        code, d = _json(capsys, _ecrit(tmp_path, "ok96", self._paire(0), snaplen=96))
        assert code == 0
        assert [_ids(e) for e in d["dns"]] == [["dns-clean"]]

    def test_deux_noms_coupes_ne_se_melangent_pas(self, tmp_path, capsys):
        autre = "billing-api.prod.eu-west-1.elb.amazonaws.com"
        pkts = (self._paire(2, txid=0x1111, cport=54410)
                + self._paire(0, txid=0x1112, cport=54411, nom=autre, t=0.002, ip_id=400))
        code, d = _json(capsys, _ecrit(tmp_path, "deux96", pkts, snaplen=96))
        assert code == 1
        assert sorted(_ids(e)[0] for e in d["dns"]) == ["dns-clean", "dns-servfail"]

    def test_question_coupee_sans_reponse(self, tmp_path, capsys):
        q = _dns(0x3333, NOM_LONG)
        pkts = [_udp4(t, CLIENT, RESOLVEUR, 54420, 53, q, 500 + i)
                for i, t in enumerate((0.0, 1.0, 3.0))]
        pkts.append(_udp4(20.0, CLIENT, SERVER, 40001, 9999, b"x", 600))
        code, d = _json(capsys, _ecrit(tmp_path, "muet96", pkts, snaplen=96))
        assert code == 1
        assert [_ids(e) for e in d["dns"]] == [["dns-no-answer"]]
        assert d["dns"][0]["signals"]["attempts"] == 3

    def test_port_53_illisible_jamais_sans_erreur(self, tmp_path, capsys):
        # Moins de 12 octets : meme l'en-tete DNS manque, l'etage DNS ne peut
        # rien dire. L'etage UDP ne doit pas en conclure « echange sans erreur ».
        pkts = [_udp4(0.0, CLIENT, RESOLVEUR, 54430, 53, b"\x12\x34\x01", 700),
                _udp4(0.010, RESOLVEUR, CLIENT, 53, 54430, b"\x12\x34\x81", 701)]
        _code, d = _json(capsys, _ecrit(tmp_path, "illisible", pkts))
        assert not any("udp-exchange-ok" in _ids(e) for e in d["udp"])

    def test_temoin_echange_udp_hors_port_53(self, tmp_path, capsys):
        pkts = [_udp4(0.0, CLIENT, SERVER, 54431, 9999, b"ping", 710),
                _udp4(0.010, SERVER, CLIENT, 9999, 54431, b"pong", 711)]
        code, d = _json(capsys, _ecrit(tmp_path, "echo", pkts))
        assert code == 0
        assert [_ids(e) for e in d["udp"]] == [["udp-exchange-ok"]]


# ------------------------------------------------------------------ A4
class TestDedoublonnageTcp:
    def _ouverture(self):
        return [_tcp6(0.0, True, TH_SYN, 1000, 0),
                _tcp6(0.001, False, TH_SYN | TH_ACK, 2000, 1001),
                _tcp6(0.002, True, TH_ACK, 1001, 2001)]

    def test_fenetre_rouverte_en_ipv6_n_est_pas_un_doublon(self, tmp_path):
        pkts = self._ouverture() + [
            _tcp6(0.005, True, PA, 1001, 2001, b"G" * 100),
            _tcp6(0.006, False, PA, 2001, 1101, b"D" * 1448),
            _tcp6(0.010000, True, TH_ACK, 1101, 3449, win=0),
            _tcp6(0.010040, True, TH_ACK, 1101, 3449, win=65535),
            _tcp6(0.510, False, PA, 3449, 1101, b"D" * 1448),
            _tcp6(0.511, True, TH_ACK, 1101, 4897),
            _tcp6(0.520, True, TH_FIN | TH_ACK, 1101, 4897),
            _tcp6(0.521, False, TH_FIN | TH_ACK, 4897, 1102),
            _tcp6(0.522, True, TH_ACK, 1102, 4898)]
        (fl, sig, fv), = _flux(_ecrit(tmp_path, "fen6", pkts))
        assert fl.dup_capture_skipped == 0
        assert sig.zw_max_ms_from_client < 1.0
        assert "zero-window-client" not in [m.rule.id for m in fv.matches]

    def _perte_et_renvoi_rapide(self, avec_sack):
        pkts = self._ouverture() + [
            _tcp6(0.010, True, PA, 1001, 2001, b"G" * 100),
            _tcp6(0.011, False, TH_ACK, 2001, 1101)]
        s = 2001
        for tour in range(6):
            base = 0.020 + tour * 0.05
            if tour != 3:
                for k in range(4):
                    pkts.append(_tcp6(base + k * 0.000015, False, TH_ACK,
                                      s + 1448 * k, 1101, b"D" * 1448))
                s += 1448 * 4
                pkts.append(_tcp6(base + 0.001, True, TH_ACK, 1101, s))
                continue
            # Le segment `s` se perd : seuls les trois suivants arrivent.
            for k in (1, 2, 3):
                pkts.append(_tcp6(base + k * 0.000015, False, TH_ACK,
                                  s + 1448 * k, 1101, b"D" * 1448))
            for k, dt in zip((1, 2, 3), (0.000050, 0.000080, 0.000125)):
                opts = _sack(s + 1448, s + 1448 * (k + 1)) if avec_sack else b""
                pkts.append(_tcp6(base + dt, True, TH_ACK, 1101, s, opts=opts))
            pkts.append(_tcp6(base + 0.000625, False, TH_ACK, s, 1101, b"D" * 1448))
            s += 1448 * 4
            pkts.append(_tcp6(base + 0.000700, True, TH_ACK, 1101, s))
        return pkts

    def test_ack_dupliques_avec_sack_en_ipv6_restent_trois(self, tmp_path):
        (fl, sig, _fv), = _flux(_ecrit(tmp_path, "sack6",
                                       self._perte_et_renvoi_rapide(True)))
        assert fl.dup_capture_skipped == 0
        assert sig.dup_ack_bursts_from_client == 1
        assert sig.retrans_total == 1

    def test_limite_assumee_ack_dupliques_sans_sack_en_ipv6(self, tmp_path):
        # Identiques au bit pres, a moins de 100 us, sans identifiant IP : rien
        # ne les distingue d'un doublon de capture. Limite ecrite au README.
        (fl, _sig, _fv), = _flux(_ecrit(tmp_path, "nosack6",
                                        self._perte_et_renvoi_rapide(False)))
        assert fl.dup_capture_skipped == 2

    def test_vrai_doublon_de_capture_reste_ecarte(self, tmp_path):
        # IPv6 : la meme trame, deux fois, a 20 us.
        trame = _tcp6(0.010, True, PA, 1001, 2001, b"G" * 100)
        copie = (trame[0] + 0.00002, trame[1])
        pkts6 = self._ouverture() + [trame, copie,
                                     _tcp6(0.011, False, TH_ACK, 2001, 1101)]
        (fl6, sig6, _), = _flux(_ecrit(tmp_path, "dup6", pkts6))
        assert fl6.dup_capture_skipped == 1 and sig6.retrans_total == 0
        # IPv4 : idem, meme identifiant IP.
        seg = _tcp(0.010, CLIENT, SERVER, 51400, 443, PA, seq=1001, ack=2001,
                   payload=b"G" * 100, ip_id=777)
        pkts4 = _handshake(0.0, 51400, 443) + [
            seg, (seg[0] + 0.00002, seg[1]),
            _tcp(0.011, SERVER, CLIENT, 443, 51400, TH_ACK, seq=2001, ack=1101)]
        (fl4, sig4, _), = _flux(_ecrit(tmp_path, "dup4", pkts4))
        assert fl4.dup_capture_skipped == 1 and sig4.retrans_total == 0

    def test_syn_au_mss_reecrit_reste_un_doublon_en_ipv6(self, tmp_path):
        # Un routeur qui borne le MSS montre le meme SYN avec deux options
        # differentes sur ses deux interfaces : c'est la meme trame, pas un
        # SYN renvoye.
        mss = lambda v: bytes([2, 4]) + struct.pack(">H", v)
        pkts = [_tcp6(0.000000, True, TH_SYN, 1000, 0, opts=mss(1440)),
                _tcp6(0.000020, True, TH_SYN, 1000, 0, opts=mss(1380)),
                _tcp6(0.001, False, TH_SYN | TH_ACK, 2000, 1001),
                _tcp6(0.002, True, TH_ACK, 1001, 2001)]
        (fl, sig, _), = _flux(_ecrit(tmp_path, "mss6", pkts))
        assert fl.dup_capture_skipped == 1
        assert sig.syn_count == 1

    def test_ipv4_options_reecrites_meme_identifiant_reste_un_doublon(self, tmp_path):
        # En IPv4 l'identifiant IP suffit : la meme trame vue de part et
        # d'autre d'un equipement qui reecrit les horodatages TCP reste un
        # doublon, comme avant.
        def seg(ts, tsval):
            t, brut = _tcp(ts, CLIENT, SERVER, 51402, 443, PA, seq=1001,
                           ack=2001, payload=b"G" * 100, ip_id=4242)
            eth = dpkt.ethernet.Ethernet(brut)
            tcp = eth.data.data
            tcp.opts = bytes([1, 1, 8, 10]) + struct.pack(">II", tsval, 0)
            tcp.off = 8
            eth.data.len += 12
            return (t, bytes(eth))
        pkts = _handshake(0.0, 51402, 443) + [
            seg(0.010000, 111), seg(0.010020, 999),
            _tcp(0.011, SERVER, CLIENT, 443, 51402, TH_ACK, seq=2001, ack=1101)]
        (fl, sig, _), = _flux(_ecrit(tmp_path, "ts4", pkts))
        assert fl.dup_capture_skipped == 1 and sig.retrans_total == 0

    def test_ipv4_identifiant_nul_ack_differents_gardes(self, tmp_path):
        # Paquets IPv4 « atomiques » a identifiant 0 (RFC 6864) : meme piege
        # qu'en IPv6.
        pkts = _handshake(0.0, 51401, 443) + [
            _tcp(0.010, CLIENT, SERVER, 51401, 443, PA, seq=1001, ack=2001,
                 payload=b"G" * 100),
            _tcp(0.011, SERVER, CLIENT, 443, 51401, PA, seq=2001, ack=1101,
                 payload=b"D" * 1448),
            _tcp(0.011010, SERVER, CLIENT, 443, 51401, PA, seq=3449, ack=1101,
                 payload=b"D" * 1448),
            _tcp(0.012000, CLIENT, SERVER, 51401, 443, TH_ACK, seq=1101, ack=3449,
                 ip_id=0),
            _tcp(0.012030, CLIENT, SERVER, 51401, 443, TH_ACK, seq=1101, ack=4897,
                 ip_id=0)]
        (fl, _sig, _), = _flux(_ecrit(tmp_path, "id0", pkts))
        assert fl.dup_capture_skipped == 0
