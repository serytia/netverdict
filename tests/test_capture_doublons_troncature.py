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
from dpkt.tcp import TH_ACK, TH_FIN, TH_PUSH, TH_RST, TH_SYN

from make_fixtures import CLIENT, SERVER, _handshake, _tcp, write_pcap
from netverdict.cli import main
from netverdict.dns import parse_dns_datagram
from netverdict.flows import build_flows
from netverdict.pcap import _empreinte_sack, read_capture
from netverdict.rules.engine import evaluate, load_rules
from netverdict.signals import compute_signals

PA = TH_PUSH | TH_ACK
RESOLVEUR = "10.0.0.53"
C6, S6 = "2001:db8::42", "2001:db8::5"
MAC_A, MAC_B = b"\x02" * 6, b"\x04" * 6
NOM_LONG = "orders-db.prod.eu-west-1.rds.amazonaws.com"      # 42 caracteres


# ------------------------------------------------------------------ fabriques
def _udp4(ts, src, dst, sport, dport, charge, ip_id, somme=0):
    # somme=0 : dpkt calcule la vraie somme de controle UDP a l'ecriture.
    u = dpkt.udp.UDP(sport=sport, dport=dport, data=charge, sum=somme)
    u.ulen = 8 + len(charge)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst),
                    p=dpkt.ip.IP_PROTO_UDP, ttl=64, id=ip_id)
    ip.data = u
    ip.len = 20 + u.ulen
    return (ts, bytes(dpkt.ethernet.Ethernet(
        src=MAC_A, dst=MAC_B, type=dpkt.ethernet.ETH_TYPE_IP, data=ip)))


def _udp6(ts, src, dst, sport, dport, charge, somme=0):
    # somme=0 : dpkt calcule la vraie somme de controle UDP a l'ecriture.
    u = dpkt.udp.UDP(sport=sport, dport=dport, data=charge, sum=somme)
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


def _horodatages(val, echo=1):
    return bytes([1, 1, 8, 10]) + struct.pack(">II", val, echo)


def _vlan(trame, vid=100):
    """La meme trame avec un tag 802.1Q : quatre octets d'en-tete de plus."""
    ts, buf = trame
    return (ts, buf[:12] + b"\x81\x00" + struct.pack(">H", vid) + buf[12:])


def _plus(trame, dt):
    return (trame[0] + dt, trame[1])


def _sll2(trame, ifindex=2):
    """La meme trame sous l'en-tete de `tcpdump -i any` (LINUX_SLL2, 20 octets)."""
    ts, buf = trame
    proto = struct.unpack(">H", buf[12:14])[0]
    return (ts, struct.pack(">HHIHBB8s", proto, 0, ifindex, 1, 0, 6,
                            MAC_A + b"\x00\x00") + buf[14:])


def _ecrit(tmp_path, nom, pkts, snaplen=None, linktype=1):
    chemin = tmp_path / f"{nom}.pcap"
    pkts = sorted(pkts, key=lambda p: p[0])
    if snaplen is None and linktype == 1:
        write_pcap(chemin, pkts)
        return chemin
    # Ecriture a la main : chaque trame coupee a `snaplen`, comme tcpdump -s.
    snaplen = snaplen or 262144
    with open(chemin, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype))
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
        # La lecture trie par horodatage : ce sont les 5 us qui placent le
        # SYN/ACK devant son SYN, pas l'ordre d'ecriture.
        assert len(build_flows(read_capture(_ecrit(tmp_path, "ordre", pkts)))) == 1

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
        trame = self._paire(2)[0][1]
        assert len(trame) > 96
        dns_capture = trame[:96][42:]
        msg = parse_dns_datagram(0.0, CLIENT, RESOLVEUR, 54400, 53, dns_capture,
                                 declared_len=len(trame) - 42)
        assert msg.qname is None and msg.capture_truncated
        assert msg.qname_partial.startswith("orders-db.prod")
        assert msg.qname_partial.endswith("...")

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
        par_nom = {e["signals"]["qname"][:11]: _ids(e)[0] for e in d["dns"]}
        assert par_nom == {"orders-db.p": "dns-servfail", "billing-api": "dns-clean"}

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
        code, d = _json(capsys, _ecrit(tmp_path, "illisible", pkts))
        assert code == 0 and len(d["udp"]) == 1 and d["dns"] == []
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


# ------------------------------------------------- retours de relecture
# Chaque cas ci-dessous a d'abord ete un verdict faux que le premier jet du
# correctif introduisait ou laissait passer (relecture du 03/12/2026).
class TestDecoupageCasLimites:
    def test_syn_fast_open_reste_avec_sa_connexion(self, tmp_path):
        # RFC 7413 : le SYN porte 100 octets, le SYN/ACK acquitte ISN+1+100.
        # Lu apres son SYN/ACK, ce SYN doit quand meme etre reconnu.
        pkts = [_tcp(0.000000, SERVER, CLIENT, 443, 51303, TH_SYN | TH_ACK,
                     seq=2000, ack=1101),
                _tcp(0.000005, CLIENT, SERVER, 51303, 443, TH_SYN, seq=1000,
                     payload=b"q" * 100),
                _tcp(0.001, CLIENT, SERVER, 51303, 443, TH_ACK, seq=1101, ack=2001),
                _tcp(0.010, SERVER, CLIENT, 443, 51303, PA, seq=2001, ack=1101,
                     payload=b"r" * 200),
                _tcp(0.011, CLIENT, SERVER, 51303, 443, TH_ACK, seq=1101, ack=2201)]
        (fl, sig, fv), = _flux(_ecrit(tmp_path, "tfo", pkts))
        assert sig.retrans_total == 0 and fv.primary.rule.id == "clean"

    def test_syn_fast_open_lu_tard_ne_fabrique_pas_un_refus(self, tmp_path):
        # Le serveur a repondu 200 octets puis coupe : c'est un RST en cours
        # de session, pas « rien n'ecoute sur ce port ».
        pkts = [_tcp(0.000, SERVER, CLIENT, 443, 51304, TH_SYN | TH_ACK,
                     seq=2000, ack=1101),
                _tcp(0.001, CLIENT, SERVER, 51304, 443, TH_ACK, seq=1101, ack=2001),
                _tcp(0.002, SERVER, CLIENT, 443, 51304, PA, seq=2001, ack=1101,
                     payload=b"r" * 200),
                _tcp(0.003, CLIENT, SERVER, 51304, 443, TH_SYN, seq=1000,
                     payload=b"q" * 100),
                _tcp(0.004, SERVER, CLIENT, 443, 51304, TH_RST | TH_ACK,
                     seq=2201, ack=1101)]
        (fl, sig, fv), = _flux(_ecrit(tmp_path, "tfo_tard", pkts))
        assert sig.rst_to_syn is False
        assert "rst-to-syn" not in [m.rule.id for m in fv.matches]

    def test_syn_reconnu_par_les_seuls_paquets_du_client(self, tmp_path):
        # Aucun SYN/ACK dans le flux : seul le numero des paquets du client
        # (ISN+1) designe ce SYN comme le leur.
        pkts = [_tcp(0.001, CLIENT, SERVER, 51305, 443, TH_ACK, seq=1001, ack=2001),
                _tcp(0.002, CLIENT, SERVER, 51305, 443, PA, seq=1001, ack=2001,
                     payload=b"q" * 100),
                _tcp(0.003, CLIENT, SERVER, 51305, 443, TH_SYN, seq=1000),
                _tcp(0.004, SERVER, CLIENT, 443, 51305, TH_ACK, seq=2001, ack=1101)]
        assert len(build_flows(read_capture(_ecrit(tmp_path, "client", pkts)))) == 1

    def test_vieux_synack_ne_retient_pas_la_connexion_suivante(self, tmp_path):
        # Le SYN/ACK acquitte un AUTRE numero : reste d'une connexion d'avant
        # la capture. Fusionne avec les SYN suivants, il les faisait passer
        # pour « repondus » et une connexion sans reponse ne disait rien.
        pkts = [_tcp(0.0, SERVER, CLIENT, 443, 51310, TH_SYN | TH_ACK,
                     seq=7000, ack=9999)]
        pkts += [_tcp(t, CLIENT, SERVER, 51310, 443, TH_SYN, seq=5000)
                 for t in (1.0, 2.0, 4.0, 8.0)]
        res = _flux(_ecrit(tmp_path, "vieux_synack", pkts))
        assert len(res) == 2
        assert res[1][1].syn_count == 4
        assert res[1][2].primary.rule.id == "syn-no-answer"


class TestDoublonsUdpCasLimites:
    @staticmethod
    def _typee(txid, nom, qtype, reponse=False, adresse=None):
        corps = bytearray(_dns(txid, nom, reponse, 0, adresse))
        fin_question = 12 + len(nom) + 2
        corps[fin_question:fin_question + 2] = struct.pack(">H", qtype)
        return bytes(corps)

    def test_copies_entrelacees_de_a_et_aaaa(self, tmp_path, capsys):
        # glibc envoie A et AAAA dans le meme appel, sur le meme socket : sur
        # un pont, les copies arrivent entrelacees (A, AAAA, A', AAAA').
        nom = "api.example.com"
        qa = _udp4(0.000000, CLIENT, RESOLVEUR, 54500, 53, self._typee(0x1111, nom, 1), 800)
        q4 = _udp4(0.000008, CLIENT, RESOLVEUR, 54500, 53, self._typee(0x1112, nom, 28), 801)
        ra = _udp4(0.004000, RESOLVEUR, CLIENT, 53, 54500,
                   self._typee(0x1111, nom, 1, True, "10.1.2.3"), 950)
        r4 = _udp4(0.004009, RESOLVEUR, CLIENT, 53, 54500,
                   self._typee(0x1112, nom, 28, True), 951)
        pkts = [qa, q4, _plus(qa, 20e-6), _plus(q4, 20e-6),
                ra, r4, _plus(ra, 20e-6), _plus(r4, 20e-6)]
        code, d = _json(capsys, _ecrit(tmp_path, "entrelace", pkts))
        assert code == 0
        assert [_ids(e) for e in d["dns"]] == [["dns-clean"], ["dns-clean"]]
        assert [e["signals"]["attempts"] for e in d["dns"]] == [1, 1]
        assert d["stats"]["udp_dup_capture_skipped"] == 4

    def test_copies_coupees_a_quatre_octets_d_ecart(self, tmp_path, capsys):
        # Sous-interface VLAN et `-i any -s 96` : la question sort sans tag
        # puis avec, la reponse entre avec tag puis sans. Les deux copies ne
        # sont pas coupees au meme octet.
        nom = "orders-db.prod.eu-west-1.internal.corp"            # 38 caracteres
        q = _udp4(0.000, CLIENT, RESOLVEUR, 54400, 53, _dns(0x2222, nom), 700)
        r = _udp4(0.005, RESOLVEUR, CLIENT, 53, 54400,
                  _dns(0x2222, nom, True, 0, "10.1.2.3"), 900)
        pkts = [q, _vlan(_plus(q, 10e-6)), _vlan(r), _plus(r, 10e-6)]
        code, d = _json(capsys, _ecrit(tmp_path, "vlan96", pkts, snaplen=96))
        assert code == 0
        assert [_ids(e) for e in d["dns"]] == [["dns-clean"]]
        assert d["dns"][0]["signals"]["attempts"] == 1
        assert d["dns"][0]["signals"]["qname"] == nom
        assert d["stats"]["udp_dup_capture_skipped"] == 2
        assert d["stats"]["dns_orphelins"] == 0

    def test_vraie_reemission_en_ipv6_reste_comptee(self, tmp_path):
        # Sans identifiant IP, seul le delai separe une reemission (300 ms)
        # d'un doublon de capture (quelques dizaines de microsecondes).
        q = _dns(0x4444, "api.corp.local")
        pkts = [_udp6(1.0, C6, S6, 54321, 53, q), _udp6(1.3, C6, S6, 54321, 53, q)]
        cap = read_capture(_ecrit(tmp_path, "retry6", pkts))
        assert cap.stats.udp_dup_capture == 0 and len(cap.udp_packets) == 2

    ENTETE_SIP = b"INVITE sip:support@voice-gw.prod.eu-west-1.corp.example SIP/2.0\r\n"

    def _deux_invite(self, somme=0):
        un = self.ENTETE_SIP + b"Call-ID: aaa\r\n" + b"x" * 300
        deux = self.ENTETE_SIP + b"Call-ID: bbb\r\n" + b"x" * 300
        return [_udp6(1.000000, C6, S6, 5060, 5060, un, somme),
                _udp6(1.000050, C6, S6, 5060, 5060, deux, somme)]

    def test_la_somme_de_controle_separe_deux_datagrammes_coupes(self, tmp_path, capsys):
        # Deux requetes DISTINCTES, de meme longueur, a 50 us, sans
        # identifiant IP, qui ne different qu'au-dela des octets captures.
        # L'en-tete UDP, lui, est toujours la : leurs sommes different.
        chemin = _ecrit(tmp_path, "sip96", self._deux_invite(), snaplen=96)
        cap = read_capture(chemin)
        assert (cap.stats.udp_dup_capture, len(cap.udp_packets)) == (0, 2)
        code, d = _json(capsys, chemin)
        assert code == 1
        assert [_ids(e) for e in d["udp"]] == [["udp-known-service-silent"]]

    def test_limite_assumee_datagrammes_indiscernables_a_s96(self, tmp_path):
        # Meme cas capture SUR l'hote emetteur : la carte calcule la somme
        # apres la capture, le champ ne porte qu'une valeur d'attente, la
        # meme pour deux datagrammes de meme longueur. Plus rien ne les
        # separe dans les octets captures. Limite ecrite au README ; la
        # capture entiere les compte tous deux.
        pkts = self._deux_invite(somme=0x1c3f)
        coupe = read_capture(_ecrit(tmp_path, "sip96_offload", pkts, snaplen=96))
        entier = read_capture(_ecrit(tmp_path, "sip_offload", pkts))
        assert (coupe.stats.udp_dup_capture, len(coupe.udp_packets)) == (1, 1)
        assert (entier.stats.udp_dup_capture, len(entier.udp_packets)) == (0, 2)

    def test_une_vue_plus_longue_complete_la_premiere(self, tmp_path, capsys):
        # Deux requetes distinctes a 10 us, meme somme d'attente (hote
        # emetteur), vues avec tag puis sans. A `-s 96` les vues taguees
        # s'arretent quatre octets plus tot, juste avant l'octet qui separe
        # les deux requetes ; les vues sans tag le montrent. Comparee a la
        # seule vue courte, la seconde requete passait pour une troisieme
        # copie de la premiere et l'alerte « service muet » disparaissait.
        tete = b"OPTIONS sip:gw.example SIP/2.0\r\nCSeq: 101 OPTIONS\r\n"
        assert len(tete) == 51
        un, deux = tete + b"A" + b"x" * 40, tete + b"B" + b"x" * 40
        a = _udp4(1.000000, CLIENT, SERVER, 5060, 5060, un, 0, somme=0x1c3f)
        c = _udp4(1.000010, CLIENT, SERVER, 5060, 5060, deux, 0, somme=0x1c3f)
        pkts = [_vlan(a), _vlan(c), _plus(a, 20e-6), _plus(c, 20e-6)]
        for nom, snaplen in (("vues", None), ("vues96", 96)):
            chemin = _ecrit(tmp_path, nom, pkts, snaplen=snaplen)
            cap = read_capture(chemin)
            assert (cap.stats.udp_dup_capture, len(cap.udp_packets)) == (2, 2), nom
            code, d = _json(capsys, chemin)
            assert code == 1, nom
            assert [_ids(e) for e in d["udp"]] == [["udp-known-service-silent"]], nom


class TestNomDnsCoupeCasLimites:
    NOM38 = "orders-db.prod.eu-west-1.internal.corp"

    def _echange(self, question_avec_tag):
        q = _udp4(0.000, CLIENT, RESOLVEUR, 54400, 53, _dns(0x2222, self.NOM38), 700)
        r = _udp4(0.005, RESOLVEUR, CLIENT, 53, 54400,
                  _dns(0x2222, self.NOM38, True, 0, "10.1.2.3"), 900)
        fin = [_udp4(6.0, CLIENT, SERVER, 40001, 9999, b"x", 701)]
        return ([_vlan(q), r] if question_avec_tag else [q, _vlan(r)]) + fin

    def test_question_coupee_reponse_lue_en_entier(self, tmp_path, capsys):
        # Quatre octets d'en-tete de plus d'un cote : la question est coupee
        # dans le nom, la reponse le porte en entier. Sans appariement, la
        # resolution sortait « le serveur DNS ne repond pas », RESEAU.
        code, d = _json(capsys, _ecrit(tmp_path, "q_coupee", self._echange(True),
                                       snaplen=96))
        assert code == 0
        assert [_ids(e) for e in d["dns"]] == [["dns-clean"]]
        sig = d["dns"][0]["signals"]
        assert (sig["qname"], sig["qname_truncated"]) == (self.NOM38, False)
        assert d["stats"]["dns_orphelins"] == 0

    def test_question_lue_en_entier_reponse_coupee(self, tmp_path, capsys):
        code, d = _json(capsys, _ecrit(tmp_path, "r_coupee", self._echange(False),
                                       snaplen=96))
        assert code == 0
        assert [_ids(e) for e in d["dns"]] == [["dns-clean"]]
        assert d["dns"][0]["signals"]["qname"] == self.NOM38
        assert d["stats"]["dns_orphelins"] == 0

    def test_un_autre_nom_sur_le_meme_socket_ne_s_apparie_pas(self, tmp_path, capsys):
        # Meme port, meme identifiant, mais la reponse porte un nom qui ne
        # commence pas comme la question : ce n'est pas sa reponse.
        q = _vlan(_udp4(0.000, CLIENT, RESOLVEUR, 54400, 53, _dns(0x2222, self.NOM38), 700))
        r = _udp4(0.005, RESOLVEUR, CLIENT, 53, 54400,
                  _dns(0x2222, "billing-api.prod.eu-west-1.internal.io", True, 0,
                       "10.1.2.3"), 900)
        fin = [_udp4(6.0, CLIENT, SERVER, 40001, 9999, b"x", 701)]
        code, d = _json(capsys, _ecrit(tmp_path, "autre_nom", [q, r] + fin, snaplen=96))
        assert code == 1
        assert [_ids(e) for e in d["dns"]] == [["dns-no-answer"]]
        assert d["stats"]["dns_orphelins"] == 1

    def _deux_resolveurs(self, rcode):
        # Deux noms differents, meme socket, meme identifiant, deux serveurs.
        second = "10.0.0.54"
        autre = "billing-api.prod.eu-west-1.elb.amazonaws.com"
        return [_udp4(0.000, CLIENT, RESOLVEUR, 51234, 53, _dns(0x4567, NOM_LONG), 740),
                _udp4(0.001, CLIENT, second, 51234, 53, _dns(0x4567, autre), 741),
                _udp4(0.004, RESOLVEUR, CLIENT, 53, 51234,
                      _dns(0x4567, NOM_LONG, True, rcode,
                           "10.1.2.3" if rcode == 0 else None), 940),
                _udp4(0.005, second, CLIENT, 53, 51234,
                      _dns(0x4567, autre, True, 0, "10.1.2.4"), 941)]

    def test_deux_noms_coupes_meme_socket_meme_identifiant(self, tmp_path, capsys):
        # Sans le debut du nom dans la cle, la reponse du second serveur
        # fermait la question posee au premier : « reponse apres
        # reemission », RESEAU, pour deux resolutions saines.
        code, d = _json(capsys, _ecrit(tmp_path, "deux_res96", self._deux_resolveurs(0),
                                       snaplen=96))
        assert code == 0
        assert [_ids(e) for e in d["dns"]] == [["dns-clean"], ["dns-clean"]]
        assert [e["signals"]["attempts"] for e in d["dns"]] == [1, 1]
        assert d["stats"]["dns_orphelins"] == 0

    def test_le_servfail_du_premier_resolveur_n_est_pas_efface(self, tmp_path, capsys):
        code, d = _json(capsys, _ecrit(tmp_path, "deux_res_ko96", self._deux_resolveurs(2),
                                       snaplen=96))
        assert code == 1
        par_nom = {e["signals"]["qname"][:11]: _ids(e)[0] for e in d["dns"]}
        assert par_nom == {"orders-db.p": "dns-servfail", "billing-api": "dns-clean"}

    def test_reemission_coupee_au_nouvel_identifiant_comme_en_entier(self, tmp_path, capsys):
        # Meme socket, nouvel identifiant apres une seconde de silence : une
        # seule resolution lente, deux tentatives, coupee ou non.
        pkts = [_udp4(0.000, CLIENT, RESOLVEUR, 51234, 53, _dns(0x4001, NOM_LONG), 750),
                _udp4(1.000, CLIENT, RESOLVEUR, 51234, 53, _dns(0x4002, NOM_LONG), 751),
                _udp4(1.005, RESOLVEUR, CLIENT, 53, 51234,
                      _dns(0x4002, NOM_LONG, True, 0, "10.1.2.3"), 950)]
        vus = []
        for nom, snaplen in (("reessai", None), ("reessai96", 96)):
            code, d = _json(capsys, _ecrit(tmp_path, nom, pkts, snaplen=snaplen))
            vus.append((code, [_ids(e) for e in d["dns"]],
                        [e["signals"]["attempts"] for e in d["dns"]]))
        assert vus[0] == vus[1]
        assert vus[0][0] == 1 and vus[0][2] == [2]

    def test_a_et_aaaa_coupes_sur_le_meme_socket(self, tmp_path, capsys):
        # musl et glibc : deux questions du meme nom, meme socket, deux
        # identifiants. Coupees, elles restent deux resolutions repondues.
        pkts = []
        for i, txid in enumerate((0x5551, 0x5552)):
            pkts += [_udp4(i * 1e-5, CLIENT, RESOLVEUR, 54440, 53,
                           _dns(txid, NOM_LONG), 720 + i),
                     _udp4(0.004 + i * 1e-5, RESOLVEUR, CLIENT, 53, 54440,
                           _dns(txid, NOM_LONG, True, 0, "10.1.2.3"), 920 + i)]
        code, d = _json(capsys, _ecrit(tmp_path, "paire96", pkts, snaplen=96))
        assert code == 0
        assert [_ids(e) for e in d["dns"]] == [["dns-clean"], ["dns-clean"]]
        assert [e["signals"]["attempts"] for e in d["dns"]] == [1, 1]

    COURT = "api.prod.example"
    LONG = COURT + ".backend.eu-west.services.example.test"

    def _lues(self, capsys, tmp_path, nom, pkts):
        """La meme capture lue en entier puis a `-s 96` : code retour,
        regles et tentatives de chaque resolution, reponses orphelines."""
        vus = []
        for suffixe, snaplen in (("", None), ("96", 96)):
            code, d = _json(capsys, _ecrit(tmp_path, nom + suffixe, pkts, snaplen=snaplen))
            vus.append((code,
                        sorted((_ids(e)[0], e["signals"]["attempts"]) for e in d["dns"]),
                        d["stats"]["dns_orphelins"]))
        return vus

    def test_reponse_a_un_nom_plus_long_ne_ferme_pas_le_nom_court(self, tmp_path, capsys):
        # La question se lit en entier. Une reponse tardive, meme port et
        # meme identifiant, porte un nom qui COMMENCE pareil mais continue,
        # et dont la fin est coupee. Un nom lu jusqu'au bout n'est le debut
        # de rien : la question reste sans reponse, comme en capture entiere.
        for i, repondeur in enumerate((RESOLVEUR, "10.0.0.54")):
            pkts = [_udp4(0.000, CLIENT, RESOLVEUR, 54400, 53, _dns(0x4311, self.COURT), 700),
                    _udp4(0.006, repondeur, CLIENT, 53, 54400,
                          _dns(0x4311, self.LONG, True, 0, "10.1.2.3"), 900),
                    _udp4(6.0, CLIENT, SERVER, 40001, 9999, b"x", 701)]
            entier, coupe = self._lues(capsys, tmp_path, f"plus_long{i}", pkts)
            assert entier == coupe == (1, [("dns-no-answer", 1)], 1), repondeur

    def test_deux_sockets_au_meme_debut_de_nom_restent_deux_resolutions(self, tmp_path, capsys):
        # Deux processus, deux noms qui ne different qu'apres la coupure,
        # deux sockets, deux identifiants, 600 ms d'ecart. L'ecart d'un
        # timeout ne suffit pas a en faire une reemission : le SERVFAIL du
        # premier disparaissait derriere une « reponse apres reemission ».
        un = "orders-db.prod.eu-west-1.internal.corp.example.net"
        deux = "orders-db.prod.eu-west-1.internal.corp.example.org"
        second = "10.0.0.54"
        pkts = [_udp4(0.000, CLIENT, RESOLVEUR, 51001, 53, _dns(0x4001, un), 760),
                _udp4(0.600, CLIENT, second, 52002, 53, _dns(0x4002, deux), 761),
                _udp4(0.605, second, CLIENT, 53, 52002,
                      _dns(0x4002, deux, True, 0, "10.1.2.4"), 960),
                _udp4(0.900, RESOLVEUR, CLIENT, 53, 51001, _dns(0x4001, un, True, 2), 961)]
        entier, coupe = self._lues(capsys, tmp_path, "deux_sockets", pkts)
        assert entier == coupe == (1, [("dns-clean", 1), ("dns-servfail", 1)], 0)

    def test_a_et_aaaa_coupes_dont_une_reponse_perdue(self, tmp_path, capsys):
        # Le cas de terrain des noms longs : A et AAAA partent du meme
        # socket, la reponse AAAA se perd, la libc renvoie LES DEUX
        # questions cinq secondes plus tard avec les memes identifiants.
        # Coupee ou non, la capture dit la meme chose : A repondue deux fois
        # sans attendre, AAAA repondue apres reemission.
        typee = TestDoublonsUdpCasLimites._typee
        q_a, q_4 = typee(0x6001, NOM_LONG, 1), typee(0x6002, NOM_LONG, 28)
        r_a = typee(0x6001, NOM_LONG, 1, True, "10.1.2.3")
        r_4 = typee(0x6002, NOM_LONG, 28, True)
        pkts = [_udp4(0.00000, CLIENT, RESOLVEUR, 54600, 53, q_a, 770),
                _udp4(0.00001, CLIENT, RESOLVEUR, 54600, 53, q_4, 771),
                _udp4(0.00400, RESOLVEUR, CLIENT, 53, 54600, r_a, 970),
                _udp4(5.00000, CLIENT, RESOLVEUR, 54600, 53, q_a, 772),
                _udp4(5.00001, CLIENT, RESOLVEUR, 54600, 53, q_4, 773),
                _udp4(5.00400, RESOLVEUR, CLIENT, 53, 54600, r_a, 971),
                _udp4(5.00401, RESOLVEUR, CLIENT, 53, 54600, r_4, 972)]
        entier, coupe = self._lues(capsys, tmp_path, "course", pkts)
        assert entier == coupe
        assert [n for _regle, n in entier[1]] == [1, 1, 2] and entier[2] == 0
        assert [r for r, n in entier[1] if n == 1] == ["dns-clean", "dns-clean"]

    def _repli_tcp(self, nom_tcp, nom_udp=NOM_LONG):
        tc = bytearray(_dns(0x2222, nom_udp, True, 0, None))
        tc[2] |= 0x02                                          # TC=1
        qt = _dns(0x2223, nom_tcp)
        rt = _dns(0x2223, nom_tcp, True, 0, "10.1.2.3")
        return [
            # Connexion TCP/53 ouverte bien avant : le resolveur la reutilise.
            _tcp(0.0000, CLIENT, RESOLVEUR, 55000, 53, TH_SYN, seq=1000),
            _tcp(0.0003, RESOLVEUR, CLIENT, 53, 55000, TH_SYN | TH_ACK, seq=2000, ack=1001),
            _tcp(0.0006, CLIENT, RESOLVEUR, 55000, 53, TH_ACK, seq=1001, ack=2001),
            _udp4(5.000, CLIENT, RESOLVEUR, 54400, 53, _dns(0x2222, nom_udp), 710),
            _udp4(5.010, RESOLVEUR, CLIENT, 53, 54400, bytes(tc), 910),
            _tcp(5.012, CLIENT, RESOLVEUR, 55000, 53, PA, seq=1001, ack=2001,
                 payload=struct.pack(">H", len(qt)) + qt),
            _tcp(5.020, RESOLVEUR, CLIENT, 53, 55000, PA, seq=2001,
                 ack=1003 + len(qt), payload=struct.pack(">H", len(rt)) + rt),
            _tcp(5.021, CLIENT, RESOLVEUR, 55000, 53, TH_ACK, seq=1003 + len(qt),
                 ack=2003 + len(rt)),
        ]

    def test_repli_tcp_d_un_nom_coupe_sur_connexion_reutilisee(self, tmp_path, capsys):
        # En TCP l'en-tete est plus long : le MEME nom est coupe plus tot
        # qu'en UDP. Les deux debuts se comparent, ils ne sont pas egaux.
        code, d = _json(capsys, _ecrit(tmp_path, "repli96", self._repli_tcp(NOM_LONG),
                                       snaplen=96))
        assert code == 0
        assert not any("dns-truncated-no-tcp-retry" in _ids(e) for e in d["dns"])

    def test_repli_tcp_d_un_autre_nom_ne_compte_pas(self, tmp_path, capsys):
        autre = "billing-api.prod.eu-west-1.elb.amazonaws.com"
        code, d = _json(capsys, _ecrit(tmp_path, "repli_autre96", self._repli_tcp(autre),
                                       snaplen=96))
        assert code == 1
        assert any("dns-truncated-no-tcp-retry" in _ids(e) for e in d["dns"])

    def test_repli_tcp_d_un_nom_plus_long_ne_compte_pas(self, tmp_path, capsys):
        # Le nom UDP se lit en entier. La seule question qui passe ensuite
        # sur la connexion TCP porte un nom qui commence pareil et continue :
        # ce n'est pas son repli. Le vrai repli, lui, reste reconnu.
        vus = []
        for i, nom_tcp in enumerate((self.COURT, self.LONG)):
            code, d = _json(capsys, _ecrit(tmp_path, f"repli_court{i}",
                                           self._repli_tcp(nom_tcp, self.COURT), snaplen=96))
            vus.append((code, any("dns-truncated-no-tcp-retry" in _ids(e) for e in d["dns"])))
        assert vus == [(0, False), (1, True)]

    def test_nom_illisible_sans_coupure_n_est_pas_dit_coupe(self, tmp_path, capsys):
        # Datagramme capture en entier dont la question commence par un
        # pointeur de compression : illisible, mais pas « coupe par la
        # capture ». Il reste hors des resolutions, comme avant.
        tordu = struct.pack(">HHHHHH", 0x7777, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
        pkts = [_udp4(0.0, CLIENT, RESOLVEUR, 54450, 53, tordu, 730)]
        _code, d = _json(capsys, _ecrit(tmp_path, "tordu", pkts))
        assert d["dns"] == []
        assert d["stats"]["dns_orphelins"] == 1


class TestDedoublonnageTcpCasLimites:
    def test_empreinte_des_blocs_sack(self):
        ts = _horodatages(100)
        assert _empreinte_sack(b"", 0) == 0
        assert _empreinte_sack(ts, 12) == 0
        un, deux = _sack(3000, 4000), _sack(3000, 5000)
        assert _empreinte_sack(ts + un, 24) > 0
        assert _empreinte_sack(ts + un, 24) != _empreinte_sack(ts + deux, 24)
        # Les horodatages ne comptent pas : seuls les blocs SACK decident.
        assert _empreinte_sack(_horodatages(900) + un, 24) == _empreinte_sack(ts + un, 24)
        # Coupe au milieu des blocs, ou avant qu'on sache s'il y en a.
        assert _empreinte_sack((ts + un)[:16], 24) == -1
        assert _empreinte_sack((ts + un)[:22], 24) == -1
        assert _empreinte_sack(ts, 24) == -1
        assert _empreinte_sack(ts[:7], 12) == -1

    def test_fenetre_rouverte_en_ipv4_a_identifiant_ip_fixe(self, tmp_path):
        # Une pile qui emet tous ses paquets avec le meme identifiant IP non
        # nul : la fenetre rouverte 40 us apres sa fermeture n'est pas une
        # copie, sa fenetre differe.
        def c(t, flags, seq, ack, charge=b"", win=65535):
            return _tcp(t, CLIENT, SERVER, 51410, 443, flags, seq=seq, ack=ack,
                        win=win, payload=charge, ip_id=77)

        def s(t, flags, seq, ack, charge=b""):
            return _tcp(t, SERVER, CLIENT, 443, 51410, flags, seq=seq, ack=ack,
                        payload=charge)

        pkts = _handshake(0.0, 51410, 443) + [
            c(0.005, PA, 1001, 2001, b"G" * 100),
            s(0.006, PA, 2001, 1101, b"D" * 1448),
            c(0.010000, TH_ACK, 1101, 3449, win=0),
            c(0.010040, TH_ACK, 1101, 3449, win=65535),
            s(0.510, PA, 3449, 1101, b"D" * 1448),
            c(0.511, TH_ACK, 1101, 4897),
            c(0.520, TH_FIN | TH_ACK, 1101, 4897),
            s(0.521, TH_FIN | TH_ACK, 4897, 1102),
            c(0.522, TH_ACK, 1102, 4898)]
        (fl, sig, fv), = _flux(_ecrit(tmp_path, "fen4_id_fixe", pkts))
        assert fl.dup_capture_skipped == 0
        assert sig.zw_max_ms_from_client < 1.0
        assert "zero-window-client" not in [m.rule.id for m in fv.matches]

    @staticmethod
    def _deux_fois(pkts, t, du_client, flags, seq, ack, charge=b"", tsval=0, decale=0):
        """Le paquet et sa copie 20 us plus tard, horodatage TCP decale."""
        pkts.append(_tcp6(t, du_client, flags, seq, ack, charge,
                          opts=_horodatages(tsval)))
        pkts.append(_tcp6(t + 20e-6, du_client, flags, seq, ack, charge,
                          opts=_horodatages(tsval + decale)))

    def test_horodatages_reecrits_en_ipv6_restent_des_doublons(self, tmp_path):
        # Un equipement qui reecrit les horodatages TCP, capture sur ses deux
        # interfaces : chaque trame existe deux fois, avec des options
        # differentes. Comparer les options entieres gardait toutes les
        # copies : 47 % de « retransmissions », RESEAU, sans une perte.
        p = []
        d = self._deux_fois
        d(p, 0.000, True, TH_SYN, 1000, 0, tsval=100, decale=800)
        d(p, 0.001, False, TH_SYN | TH_ACK, 2000, 1001, tsval=500, decale=300)
        d(p, 0.002, True, TH_ACK, 1001, 2001, tsval=102, decale=800)
        d(p, 0.010, True, PA, 1001, 2001, b"q" * 100, tsval=110, decale=800)
        d(p, 0.015, False, TH_ACK, 2001, 1101, b"r" * 1448, tsval=515, decale=300)
        d(p, 0.016, True, TH_ACK, 1101, 3449, tsval=116, decale=800)
        # Un keepalive et sa reponse : avec les copies gardees, quatre ACK
        # identiques a la suite passaient pour une perte reclamee, et chaque
        # copie de donnee qui suivait pour un renvoi.
        d(p, 10.000, False, TH_ACK, 3448, 1101, tsval=10500, decale=300)
        d(p, 10.001, True, TH_ACK, 1101, 3449, tsval=10101, decale=800)
        s = 3449
        for i in range(20):
            t = 10.050 + i * 0.005
            d(p, t, False, TH_ACK, s, 1101, b"d" * 1448, tsval=10550 + i, decale=300)
            s += 1448
            d(p, t + 0.001, True, TH_ACK, 1101, s, tsval=10151 + i, decale=800)
        (fl, sig, fv), = _flux(_ecrit(tmp_path, "tsval6", p))
        assert fl.dup_capture_skipped == len(p) // 2
        assert sig.retrans_total == 0
        assert fv.primary.rule.id == "clean"

    def _reordonnancement(self, copie):
        """Un segment arrive 0,8 ms en retard : DEUX ACK dupliques reels,
        avec SACK. `copie(trame)` rend la liste des trames capturees."""
        p = []
        T = _horodatages(100)

        def vu(t, du_client, flags, seq, ack, charge=b"", opts=T):
            p.extend(copie(_tcp6(t, du_client, flags, seq, ack, charge, opts=opts)))

        vu(0.000, True, TH_SYN, 1000, 0)
        vu(0.001, False, TH_SYN | TH_ACK, 2000, 1001)
        vu(0.002, True, TH_ACK, 1001, 2001)
        vu(0.010, True, PA, 1001, 2001, b"q" * 100)
        s = 2001
        vu(0.0200, False, TH_ACK, s, 1101, b"d" * 1000)
        vu(0.0202, True, TH_ACK, 1101, s + 1000)
        vu(0.0210, False, TH_ACK, s + 2000, 1101, b"d" * 1000)
        vu(0.0212, True, TH_ACK, 1101, s + 1000, opts=T + _sack(s + 2000, s + 3000))
        vu(0.0214, False, TH_ACK, s + 3000, 1101, b"d" * 1000)
        vu(0.0216, True, TH_ACK, 1101, s + 1000, opts=T + _sack(s + 2000, s + 4000))
        vu(0.0218, False, TH_ACK, s + 1000, 1101, b"d" * 1000)        # le retardataire
        vu(0.0220, True, TH_ACK, 1101, s + 4000)
        for i in range(4, 24):
            t = 0.030 + i * 0.002
            vu(t, False, TH_ACK, s + i * 1000, 1101, b"d" * 1000)
            vu(t + 0.0002, True, TH_ACK, 1101, s + (i + 1) * 1000)
        return p

    def test_sous_interface_vlan_a_s96_en_ipv6(self, tmp_path):
        # Chaque trame vue sans tag puis avec : a `-s 96`, les options des
        # deux copies sont coupees a quatre octets d'ecart. Deux ACK dupliques
        # reels ne doivent pas en devenir quatre (donc une « perte reclamee »).
        seul = self._reordonnancement(lambda tr: [tr])
        double = self._reordonnancement(lambda tr: [tr, _vlan(_plus(tr, 10e-6))])
        (_, temoin, fv_t), = _flux(_ecrit(tmp_path, "seul96", seul, snaplen=96))
        (fl, sig, fv), = _flux(_ecrit(tmp_path, "vlan96", double, snaplen=96))
        assert fl.dup_capture_skipped == len(seul)
        assert (sig.retrans_total, sig.dup_ack_bursts_from_client) == \
               (temoin.retrans_total, temoin.dup_ack_bursts_from_client) == (0, 0)
        assert fv.primary.rule.id == fv_t.primary.rule.id == "clean"

    def _perte_sous_any(self):
        """Un segment perdu, trois ACK dupliques a 30 et 45 us (horodatages et
        SACK, les reglages par defaut de Linux), renvoi rapide 1,5 ms apres."""
        p = []
        T = _horodatages(100)
        s = 2001
        p += [_tcp6(0.000, True, TH_SYN, 1000, 0, opts=T),
              _tcp6(0.001, False, TH_SYN | TH_ACK, 2000, 1001, opts=T),
              _tcp6(0.002, True, TH_ACK, 1001, 2001, opts=T),
              _tcp6(0.010, True, PA, 1001, 2001, b"q" * 100, opts=T),
              _tcp6(0.0200, False, TH_ACK, s, 1101, b"d" * 1000, opts=T),
              _tcp6(0.0202, True, TH_ACK, 1101, s + 1000, opts=T)]
        for i, dt in enumerate((0.0, 30e-6, 75e-6)):
            p.append(_tcp6(0.0210 + dt, False, TH_ACK, s + 2000 + i * 1000, 1101,
                           b"d" * 1000, opts=T))
            p.append(_tcp6(0.0211 + dt, True, TH_ACK, 1101, s + 1000,
                           opts=T + _sack(s + 2000, s + 3000 + i * 1000)))
        p.append(_tcp6(0.0226, False, TH_ACK, s + 1000, 1101, b"d" * 1000, opts=T))
        p.append(_tcp6(0.0228, True, TH_ACK, 1101, s + 5000, opts=T))
        for i in range(5, 25):
            t = 0.030 + i * 0.002
            p.append(_tcp6(t, False, TH_ACK, s + i * 1000, 1101, b"d" * 1000, opts=T))
            p.append(_tcp6(t + 0.0002, True, TH_ACK, 1101, s + (i + 1) * 1000, opts=T))
        return [_sll2(x) for x in p]

    def test_perte_vue_sous_any_quand_les_blocs_sack_sont_captures(self, tmp_path):
        (fl, sig, _fv), = _flux(_ecrit(tmp_path, "any", self._perte_sous_any(),
                                       linktype=276))
        assert fl.dup_capture_skipped == 0
        assert (sig.dup_ack_bursts_from_client, sig.retrans_total) == (1, 1)

    def test_limite_assumee_blocs_sack_coupes_a_s96(self, tmp_path):
        # `-i any -s 96` en IPv6 : 20 + 40 + 20 octets d'en-tetes, il en reste
        # 16 pour les options, dont 12 d'horodatages. Les blocs SACK sont
        # hors capture : les trois ACK sont indiscernables d'un doublon et la
        # perte reste invisible. Limite ecrite au README (`capture.sh -s 256`).
        (fl, sig, _fv), = _flux(_ecrit(tmp_path, "any96", self._perte_sous_any(),
                                       snaplen=96, linktype=276))
        assert fl.dup_capture_skipped == 2
        assert sig.retrans_total == 0
