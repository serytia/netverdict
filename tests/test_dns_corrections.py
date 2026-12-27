"""Lecture des messages DNS et reprise en TCP : cinq resultats faux de la 0.11.0.

Chacun faisait dire au rapport quelque chose que la capture ne disait pas, ou
taire ce qu'elle disait : une adresse perdue, une erreur lue comme un succes,
une question disparue, un echec efface par une connexion sans rapport.
"""
import json
import random
import struct

import dpkt
import pytest
from dpkt.tcp import TH_ACK, TH_PUSH, TH_SYN
from make_fixtures import CLIENT, SERVER, _tcp, write_pcap
from test_dns import CLIENT as POSTE
from test_dns import RESOLVER, dns_bytes, dns_rules, msg  # noqa: F401  (dns_rules : fixture)

from netverdict.cli import main
from netverdict.dns import (build_resolutions, compute_dns_signals, link_flows,
                            parse_dns_datagram, sequences_relatives)
from netverdict.rules.engine import evaluate_dns

A, AAAA, HTTPS, RRSIG, NSEC, OPT = 1, 28, 65, 46, 47, 41
V4, V6 = b"\x0a\x00\x00\x05", b"\x20\x01\x0d\xb8" + bytes(11) + b"\x05"


def _rr(rtype, donnees, ttl=300, nom=b"\xc0\x0c"):
    return nom + struct.pack("!HHIH", rtype, 1, ttl, len(donnees)) + donnees


def _reponse(an=(), ns=(), ar=(), rcode=0):
    return (struct.pack("!6H", 1, 0x8180 | rcode, 1, len(an), len(ns), len(ar))
            + b"\x03api\x04corp\x00" + struct.pack("!HH", A, 1) + b"".join([*an, *ns, *ar]))


def _regles(dns_rules, res, fin):  # noqa: F811
    verdict, = evaluate_dns([compute_dns_signals(res, fin)], dns_rules)
    return [m.rule.id for m in verdict.matches]


def _lit(octets):
    return parse_dns_datagram(1.0, RESOLVER, POSTE, 53, 54321, octets, len(octets))


# ----------------------------------------------------------- enregistrements

@pytest.mark.parametrize("voisin", [RRSIG, HTTPS, NSEC, 65399])
def test_un_type_inconnu_ne_coute_pas_les_adresses(voisin):
    signee = [_rr(A, V4), _rr(voisin, b"\x00" * 40), _rr(AAAA, V6)]
    m = _lit(_reponse(signee, ns=[_rr(voisin, b"x")]))
    assert (m.answers, m.answers_readable) == (["10.0.0.5", "2001:db8::5"], True)


@pytest.mark.parametrize("mauvais", [
    _rr(A, V4)[:-1],                                    # donnees coupees
    _rr(A, V4, nom=b"\x80abc"),                         # etiquette reservee
    _rr(A, V4, nom=b"\x3fabc"),                         # nom plus long que le message
    _rr(A, V4, nom=b"\xc0\x60"),                        # renvoi a un nom qui n'est pas encore ecrit
])
def test_une_liste_partielle_ne_passe_pas_pour_complete(mauvais):
    m = _lit(_reponse([_rr(A, V4), mauvais]))
    assert (m.answers, m.answers_readable) == ([], False)


@pytest.mark.parametrize(("bas", "haut", "nom"), [
    (0, 1, "BADVERS"), (7, 1, "BADCOOKIE"), (3, 0, "NXDOMAIN"), (0, 0, "NOERROR")])
def test_le_code_de_reponse_se_lit_en_entier(dns_rules, bas, haut, nom):  # noqa: F811
    edns = _rr(OPT, b"", ttl=haut << 24, nom=b"\x00")
    reponse = _lit(_reponse(ns=[_rr(NSEC, b"x")], ar=[_rr(A, V4), edns], rcode=bas))
    reponse.txid = 0x1234
    res, = build_resolutions([msg(0.9, qname="api.corp"), reponse], capture_end=2.0)
    assert compute_dns_signals(res, 2.0).rcode_name == nom
    # Un code d'erreur ne sort plus « resolution saine ».
    assert ("dns-clean" in _regles(dns_rules, res, 2.0)) is (nom == "NOERROR")


def test_une_section_annexe_coupee_laisse_les_adresses():
    m = _lit(_reponse([_rr(A, V4)], ar=[_rr(OPT, b"abc", nom=b"\x00")[:-2]]))
    assert (m.answers, m.answers_readable, m.rcode) == (["10.0.0.5"], True, 0)


def test_la_lecture_vaut_celle_de_dpkt_sur_ce_qu_il_sait_lire():
    """Sur des messages que dpkt accepte, mot pour mot les memes adresses."""
    tirage = random.Random(11)
    for _ in range(300):
        an = [tirage.choice([_rr(A, tirage.randbytes(4)), _rr(AAAA, tirage.randbytes(16)),
                             _rr(5, b"\x03www\xc0\x10"), _rr(16, b"\x02ok"),
                             _rr(A, V4, nom=b"\x01a\x02bc\x00")])
              for _ in range(tirage.randrange(6))]
        octets = _reponse(an, ar=[_rr(OPT, b"", nom=b"\x00")] * tirage.randrange(2))
        attendu = [dpkt.utils.inet_to_str(getattr(r, "ip", None) or r.ip6)
                   for r in dpkt.dns.DNS(octets).an if r.type in (A, AAAA)]
        assert _lit(octets).answers == attendu
        # Coupe n'importe ou, il ne leve pas et ne rend pas une partie.
        coupe = _lit(octets[:tirage.randrange(12, len(octets) + 1)])
        assert coupe.answers == (attendu if coupe.answers_readable else [])


# ------------------------------------------------------------ reprise en TCP

@pytest.mark.parametrize("question_vue", [True, False], ids=["", "question perdue"])
@pytest.mark.parametrize(("delai", "autre_nom", "regle"), [
    (0.01, None, []), (29.0, None, []),
    # Une simple connexion, plus tard, est celle d'une autre question.
    (31.0, None, ["dns-truncated-no-tcp-retry"]), (600.0, None, ["dns-truncated-no-tcp-retry"]),
    (600.0, "tiers.corp", ["dns-truncated-no-tcp-retry"]),
    # Le meme nom, repondu en TCP : meme tardif, « aucune reprise » serait faux.
    (0.01, "api.corp", []), (60.0, "api.corp", []), (600.0, "api.corp", [])])
def test_une_reprise_en_tcp_suit_de_pres_la_reponse_tronquee(
        dns_rules, delai, autre_nom, regle, question_vue):  # noqa: F811
    msgs = [msg(0.0, qname="api.corp"), msg(0.002, response=True, tc=True, qname="api.corp")]
    if autre_nom:
        msgs += [msg(0.004 + delai, txid=7, qname=autre_nom),
                 msg(0.006 + delai, txid=7, qname=autre_nom, response=True)]
        for m in msgs[2:]:
            m.over_tcp = True
        if not question_vue:
            del msgs[2]
    tcp53 = [(0.002 + delai, POSTE, RESOLVER, True)]
    assert _regles(dns_rules, build_resolutions(msgs, 700.0, tcp53)[0], 700.0) == regle


AUCUNE = ["dns-truncated-no-tcp-retry"]


@pytest.mark.parametrize(("nom_en_tcp", "question", "reponse", "regle"), [
    # Sans sa question, une reponse au nom entierement coupe est celle de n'importe quel nom.
    ("api.corp", None, 12, AUCUNE), ("web.corp", None, 12, AUCUNE),
    # Le debut lu suffit s'il concorde.
    ("api.corp", None, 16, []), ("web.corp", None, 16, AUCUNE),
    # Question vue : c'est elle qui dit le nom, quand la reponse n'en a rien garde.
    ("api.corp", 99, 12, []), ("web.corp", 99, 12, AUCUNE),
    # Rien lu d'aucun cote : l'echange existe, on n'accuse personne.
    ("web.corp", 12, 12, [])])
def test_une_reponse_en_tcp_au_nom_coupe(dns_rules, nom_en_tcp, question, reponse, regle):  # noqa: F811
    en_tcp = [msg(0.01, txid=7, qname=nom_en_tcp, cut=question)] if question else []
    en_tcp.append(msg(0.02, txid=7, qname=nom_en_tcp, cut=reponse, response=True))
    for m in en_tcp:
        m.over_tcp = True
    res = build_resolutions([msg(0.0, qname="api.corp"), *en_tcp,
                             msg(0.002, response=True, tc=True, qname="api.corp")], 700.0)[0]
    assert _regles(dns_rules, res, 700.0) == regle


# -------------------------------------------------------- retour a zero (TCP)

@pytest.mark.parametrize("avant_zero", [0, 1, 10, 22, 23, 24, 60])
def test_un_flux_dns_franchit_le_retour_a_zero_des_sequences(tmp_path, capsys, avant_zero):
    """La question et la reponse, coupees en segments de part et d'autre."""
    question, reponse = (struct.pack("!H", len(o)) + o for o in (
        dns_bytes(), dns_bytes(response=True, answers=["10.0.0.9"])))

    def rapport(isn):
        paquets = [_tcp(0.0, CLIENT, SERVER, 50000, 53, TH_SYN, seq=isn, ip_id=1),
                   _tcp(0.001, SERVER, CLIENT, 53, 50000, TH_SYN | TH_ACK, seq=isn, ack=isn + 1, ip_id=2),
                   _tcp(0.002, CLIENT, SERVER, 50000, 53, TH_ACK, seq=isn + 1, ack=isn + 1, ip_id=3)]
        for t, (de, vers, sp, dp, octets) in ((0.01, (CLIENT, SERVER, 50000, 53, question)),
                                              (0.05, (SERVER, CLIENT, 53, 50000, reponse))):
            for i in range(0, len(octets), 11):
                paquets.append(_tcp(t + i / 1e4, de, vers, sp, dp, TH_PUSH | TH_ACK, ip_id=10 + i,
                                    seq=isn + 1 + i, ack=1, payload=octets[i:i + 11]))
        write_pcap(tmp_path / "c.pcap", paquets)
        main(["analyze", str(tmp_path / "c.pcap"), "--json"])
        return json.loads(capsys.readouterr().out)["dns"]

    attendu = rapport(1000)
    assert attendu[0]["signals"]["answers_str"] == "10.0.0.9"
    assert rapport(2 ** 32 - 1 - avant_zero) == attendu


def test_les_sequences_se_comptent_depuis_la_premiere():
    assert sequences_relatives([]) == []
    assert sequences_relatives([2 ** 32 - 1, 0, 9, 2 ** 32 - 3]) == [0, 1, 10, -2]


# --------------------------------------------------------- durees et bornes

def test_a_et_aaaa_recues_ensemble_gardent_chacune_sa_duree():
    question_a, question_aaaa = msg(0.0, txid=1), msg(0.25, txid=2, qtype=AAAA)
    recues = []
    for txid, adresse in ((1, "10.0.0.5"), (2, "2001:db8::5")):
        r = msg(0.5, response=True, txid=txid, qtype=A if txid == 1 else AAAA)
        r.answers, r.answers_readable = [adresse], True
        recues.append(r)
    for ordre in (recues, recues[::-1]):
        liens = link_flows(build_resolutions([question_a, question_aaaa, *ordre], 1.0),
                           [(0, "10.0.0.5", 0.6, POSTE), (1, "2001:db8::5", 0.6, POSTE)])
        assert [liens[i].latency_ms for i in (0, 1)] == pytest.approx([500.0, 250.0])


@pytest.mark.parametrize(("question", "fin", "regle"), [
    (0.0, 4.999, "dns-unanswered-capture-too-short"), (0.0, 5.0, "dns-unanswered-capture-too-short"),
    # Les memes 5 s, que l'arrondi des flottants rend un rien plus longues.
    (1023.000001, 1028.000001, "dns-unanswered-capture-too-short"),
    (1023.000001, 1028.000002, "dns-no-answer"), (0.0, 5.001, "dns-no-answer")])
def test_a_cinq_secondes_pile_une_seule_regle_parle(dns_rules, question, fin, regle):  # noqa: F811
    res, = build_resolutions([msg(question)], fin)
    assert _regles(dns_rules, res, fin) == [regle]
