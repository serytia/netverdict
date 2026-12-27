"""Le snapshot d'hote : a qui etait cette socket, et dans quel etat la machine.

Il est ecrit par un autre programme, sur une autre machine : sa forme n'est
pas garantie, ses noms ne sont pas surs, et il liste bien plus de sockets que
la capture n'a de flux. La 0.11.0 prenait la premiere du meme port local.
"""
import itertools
import json

import pytest

from netverdict.cli import main
from netverdict.correlate import _norm_ip
from netverdict.hostsnap import HostSnapshot
from netverdict.signals import FlowSignals

CLIENT, SERVEUR = ("10.0.0.42", 51001), ("10.0.0.5", 443)


def _socket(ici, la_bas=("0.0.0.0", 0), process="nginx", pid=100):
    return {"local_ip": ici[0], "local_port": ici[1], "remote_ip": la_bas[0],
            "remote_port": la_bas[1], "process": process, "pid": pid}


def _qui(*sockets, client=CLIENT, serveur=SERVEUR, sens_connu=True):
    """Ce que le snapshot repond, quel que soit l'ordre de ses lignes."""
    sig = FlowSignals(client=client[0], cport=client[1], server=serveur[0], sport=serveur[1],
                      direction_confident=sens_connu)
    reponses = set()
    for ordre in itertools.permutations(sockets):
        ctx = HostSnapshot({"connections": list(ordre)}).context_for(sig)
        reponses.add((ctx.process, ctx.pid))
    reponse, = reponses
    return reponse


# ------------------------------------------------------------- proprietaire

def test_la_socket_du_flux_prime_sur_ses_voisines_de_port():
    cible = _socket(SERVEUR, CLIENT, "worker", 99)
    assert _qui(_socket(SERVEUR, ("10.0.0.31", 50031), "autre", 42), cible,
                _socket(("0.0.0.0", 443), process="maitre", pid=1)) == ("worker", 99)
    # Vu du client : le meme port ephemere sert vers deux serveurs.
    assert _qui(_socket(CLIENT, ("10.0.0.6", 443), "curl", 42),
                _socket(CLIENT, SERVEUR, "chrome", 99)) == ("chrome", 99)


def test_un_flux_deja_fini_revient_a_l_ecoute_du_port():
    voisine = _socket(SERVEUR, ("10.0.0.31", 50031), "worker", 42)
    partout = _socket(("::", 443), process="maitre", pid=1)
    assert _qui(voisine, partout) == ("maitre", 1)
    # Une ecoute sur l'adresse du flux passe avant une ecoute sur toutes.
    assert _qui(voisine, partout, _socket(SERVEUR, process="precis", pid=2)) == ("precis", 2)


def test_l_ecoute_sur_toutes_les_adresses_est_celle_de_la_famille():
    """0.0.0.0 n'accepte pas d'IPv6. « :: » prend souvent les deux, mais cede
    l'IPv4 a une socket qui ne fait que cela."""
    v4, v6 = (_socket((ip, 443), process=nom, pid=pid)
              for ip, nom, pid in (("0.0.0.0", "web4", 4), ("::", "web6", 6)))
    en_v6 = {"client": ("2001:db8::42", 51001), "serveur": ("2001:db8::5", 443)}
    assert _qui(v4, v6) == ("web4", 4) and _qui(v6) == ("web6", 6)
    assert _qui(v4, v6, **en_v6) == ("web6", 6) and _qui(v4, **en_v6) == (None, None)


def test_sans_ecoute_le_port_parle_si_un_seul_programme_le_tient():
    """capture.sh ne liste pas les ecoutes : il ne reste que les voisines."""
    a = _socket(SERVEUR, ("10.0.0.31", 50031), "nginx", 42)
    b = _socket(SERVEUR, ("10.0.0.32", 50032), "nginx", 43)
    assert _qui(a) == ("nginx", 42)
    assert _qui(a, b) == ("nginx", None)            # lequel des deux workers ?
    assert _qui(a, b | {"process": "java"}) == (None, None)


def test_un_port_seulement_reserve_ne_parle_qu_en_dernier():
    """Windows liste aussi « Bound » : un port pris, ni ecoute ni connexion."""
    reserve = _socket(SERVEUR, process="reserve", pid=88) | {"state": "Bound"}
    assert _qui(reserve, _socket(SERVEUR, ("10.0.0.31", 50031), "web", 44)) == ("web", 44)
    assert _qui(reserve, _socket(("0.0.0.0", 443), process="web", pid=44)) == ("web", 44)
    assert _qui(reserve) == ("reserve", 88)


def test_le_port_d_un_client_ne_dit_plus_rien_apres_sa_connexion():
    """Ephemere, il est passe a un autre programme. Mais quand la capture n'a
    pas vu qui appelait qui, ce « client » est peut-etre le service."""
    reprise = _socket(CLIENT, ("10.0.0.6", 443), "curl", 42)
    reserve = _socket(("0.0.0.0", CLIENT[1]), process="curl", pid=42) | {"state": "Bound"}
    assert _qui(reprise) == _qui(reserve) == _qui(reprise, reserve) == (None, None)
    assert _qui(reprise, reserve, sens_connu=False) == ("curl", 42)


def test_l_ecoute_du_client_ne_prend_pas_le_flux_du_serveur():
    """La machine du snapshot est le client : elle a SON service sur 443."""
    iis = _socket(("0.0.0.0", 443), process="iis", pid=7)
    ailleurs = _socket((CLIENT[0], 51002), ("10.0.0.9", 443), "chrome", 8)
    assert _qui(iis, ailleurs) == (None, None)
    assert _qui(iis, _socket(SERVEUR, ("10.0.0.31", 50031), "w3wp", 9)) == ("iis", 7)


@pytest.mark.parametrize(("sur_le_fil", "sur_la_machine"), [
    ("fe80::2", "fe80::2%12"),                      # Windows
    ("fe80::2", "fe80::2]%eth0"),                   # capture.sh, depuis « [fe80::2]%eth0 »
    ("2001:db8::5", "2001:DB8:0:0:0:0:0:5"),
    ("2001:db8::5", "[2001:db8::5]"),
    ("10.0.0.5", "::ffff:10.0.0.5"),                # service qui ecoute sur « :: »
    ("10.0.0.5", "10.0.0.5%eth0"),
])
def test_une_adresse_se_reconnait_quelle_que_soit_son_ecriture(sur_le_fil, sur_la_machine):
    serveur = (sur_le_fil, 443)
    assert _qui(_socket((sur_la_machine, 443), CLIENT), serveur=serveur) == ("nginx", 100)
    assert _norm_ip(sur_la_machine) == sur_le_fil


# -------------------------------------------------------------------- forme

def _analyse(fixtures, tmp_path, contenu, *options):
    f = tmp_path / "snapshot.json"
    f.write_text(contenu if isinstance(contenu, str) else json.dumps(contenu), encoding="utf-8")
    return main(["analyze", str(fixtures["slow_app"]), "--snapshot", str(f), *options])


@pytest.mark.parametrize(("contenu", "indice"), [
    ([1, 2], "snapshot: [1, 2]"),
    ("5", "snapshot: 5"),
    pytest.param("[" * 100_000, "while decoding a JSON array", id="trop profond"),
    ({"connections": 5}, "connections: 5"),
    ({"connections": {"local_port": 443}}, "connections: {"),
    ({"connections": ["abc"]}, "connections: ['abc']"),
    ({"connections": [{"local_port": "https", "pid": 5, "process": "x"}]}, "local_port: 'https'"),
    # Meme quand la ligne ne nomme personne : le fichier n'est pas ce qu'on croit.
    ({"connections": [{"local_port": "https", "pid": 0}]}, "local_port: 'https'"),
    ({"connections": [{"pid": [5]}]}, "pid: [5]"),
    ({"connections": [{"process": {"nom": "java"}}]}, "process: {'nom': 'java'}"),
    ({"host": ["srv"]}, "host: ['srv']"),
    # Vide aussi : une adresse vide passait pour une ecoute sur toutes.
    ({"host": []}, "host: []"),
    ({"connections": [{"local_ip": {}, "local_port": 5432, "pid": 7, "process": "java"}]}, "local_ip: {}"),
    ({"connections": False}, "connections: False"),
    ({"top_cpu": 0}, "top_cpu: 0"),
    ({"top_cpu": [{"pid": 5, "cpu_pct": "fort"}]}, "cpu_pct: 'fort'"),
    ({"top_cpu": [{"pid": [5]}]}, "pid: [5]"),
    ({"cpu_pct": "beaucoup"}, "cpu_pct: 'beaucoup'"),
    ({"mem_free_mb": 10 ** 400}, "mem_free_mb: 1000"),
    ({"disk_busy_pct": {"\x1b[2J": 1}}, "disk_busy_pct: {'\\x1b[2J': 1}"),
])
def test_une_forme_inattendue_se_dit_en_une_phrase(fixtures, tmp_path, capsys, contenu, indice):
    assert _analyse(fixtures, tmp_path, contenu, "--json") == 2
    sortie = capsys.readouterr()
    assert sortie.out == "" and sortie.err.count("\n") == 1
    assert sortie.err.startswith("--snapshot ") and indice in sortie.err


def test_un_champ_absent_nul_ou_vide_n_est_pas_une_faute(fixtures, tmp_path, capsys):
    for vide in ({}, {"host": None, "connections": None, "top_cpu": None, "cpu_pct": None},
                 {"host": "", "connections": [None], "top_cpu": [None], "cpu_pct": ""},
                 {"connections": "", "top_cpu": "", "cpu_pct": "NaN", "disk_busy_pct": float("nan")},
                 {"connections": {}, "top_cpu": {}},
                 {"connections": [{}, {"pid": None, "local_port": None}], "top_cpu": [{"pid": 5}, {}]}):
        assert _analyse(fixtures, tmp_path, vide, "--json") == 1
        contexte = json.loads(capsys.readouterr().out)["flows"][0]["host_context"]
        assert contexte.pop("host") == "?" and not any(contexte.values())


def test_un_nombre_ecrit_comme_un_texte_se_lit(fixtures, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "200")
    s = {"host": "srv", "cpu_pct": "97", "mem_free_mb": 512, "top_cpu": [{"pid": "7", "cpu_pct": "88.5"}],
         "connections": [{"local_ip": "10.0.0.5", "local_port": "5432", "pid": "7", "process": "java"}]}
    assert _analyse(fixtures, tmp_path, s) == 1
    assert ("[srv] socket held by java (pid 7), process cpu 88%, host cpu 97%, free ram 512 MB"
            in capsys.readouterr().out)


def test_un_pid_ecrit_avec_une_virgule_reste_un_pid(fixtures, tmp_path, capsys):
    s = {"cpu_pct": 12, "top_cpu": [{"pid": 7, "cpu_pct": 88.5}],
         "connections": [{"local_ip": "10.0.0.5", "local_port": 5432.0, "pid": 7.0, "process": "java"}]}
    assert _analyse(fixtures, tmp_path, s, "--json") == 1
    contexte = json.loads(texte := capsys.readouterr().out)["flows"][0]["host_context"]
    assert (contexte["process"], contexte["pid"], contexte["process_cpu_pct"]) == ("java", 7, 88.5)
    assert '"pid": 7,' in texte and '"cpu_pct": 12,' in texte


def test_les_noms_du_snapshot_ne_pilotent_pas_le_terminal(fixtures, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "200")
    piege = "a\x1b[2Jb\u202ec\ud800d"
    s = {"host": piege, "cpu_pct": 1,
         "connections": [{"local_ip": "10.0.0.5", "local_port": 5432, "pid": 7, "process": piege}]}
    assert _analyse(fixtures, tmp_path, s) == 1
    assert capsys.readouterr().out.count("a.[2Jb.c.d") == 2
