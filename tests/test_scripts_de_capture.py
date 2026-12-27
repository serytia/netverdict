"""Les deux scripts de capture, lances pour de vrai avec de faux outils.

Rien n'est capture : tcpdump, ss et id (Linux), pktmon et les commandes qui
lisent la machine (Windows) sont remplaces. Ce qui est eprouve est le chemin
du script : ce qu'il rend, et ce qu'il annonce. En 0.11.0, une capture
reussie sous Linux rendait 1, le code d'un verdict, et un tcpdump ou un
pktmon en echec finissait par « Bundle pret ».
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

import netverdict
from netverdict.cli import main
from netverdict.pcap import read_capture

SCRIPTS = Path(netverdict.__file__).parent / "capture"

# ------------------------------------------------------------------- Linux

# `sleep` attend que le faux tcpdump soit en place : le script l'arrete apres
# deux de ces attentes, et un kill arrive trop tot fausserait l'essai.
FAUX_LINUX = {
    "id": "echo 0",
    "ss": "echo 'ESTAB 0 0 192.0.2.1:443 192.0.2.2:50000 users:((\"essai\",pid=4242,fd=3))'",
    "sleep": 'i=0; while [ ! -e "$NV_PRET" ] && [ $i -lt 200 ]; do /bin/sleep 0.05; i=$((i+1)); done',
    "tcpdump": """
if [ "$NV_CAS" = "interface absente" ]; then
  echo "tcpdump: eth9: No such device exists" >&2; : > "$NV_PRET"; exit 1
fi
while [ $# -gt 0 ]; do [ "$1" = -w ] && printf faux > "$2"; shift; done
if [ "$NV_CAS" = "disque plein" ]; then
  echo "tcpdump: No space left on device" >&2; : > "$NV_PRET"; exit 1
fi
trap 'exit 0' TERM
: > "$NV_PRET"
while :; do /bin/sleep 0.05; done
""",
}
linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="capture.sh est pour Linux")


@pytest.fixture
def faux_linux(tmp_path, monkeypatch):
    outils = tmp_path / "outils"
    outils.mkdir()
    for nom, corps in FAUX_LINUX.items():
        (outils / nom).write_text(f"#!/bin/sh\n{corps}\n")
        (outils / nom).chmod(0o755)
    monkeypatch.setenv("PATH", f"{outils}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("NV_PRET", str(tmp_path / "pret"))
    monkeypatch.setenv("NV_CAS", "")
    return outils


@linux
def test_une_capture_reussie_rend_0(faux_linux, tmp_path, capfd):
    lot = tmp_path / "lot"
    assert main(["capture", "--duration", "1", "--out", str(lot)]) == 0
    assert "Bundle pret" in capfd.readouterr().out
    assert (lot / "capture.pcap").read_text() == "faux"
    socket, = json.loads((lot / "snapshot.json").read_text())["connections"]
    assert (socket["process"], socket["pid"], socket["local_port"]) == ("essai", 4242, 443)


@linux
@pytest.mark.parametrize("cas", ["interface absente", "disque plein"])
def test_un_tcpdump_en_echec_n_annonce_pas_de_bundle(faux_linux, tmp_path, monkeypatch, capfd, cas):
    monkeypatch.setenv("NV_CAS", cas)
    assert main(["capture", "--duration", "1", "--out", str(tmp_path / "lot")]) == 2
    sortie = capfd.readouterr()
    assert "Bundle pret" not in sortie.out and "tcpdump a echoue" in sortie.err


@linux
def test_sans_python3_le_script_le_dit_avant_de_capturer(faux_linux, tmp_path, monkeypatch, capfd):
    for nom in ("bash", "mkdir", "date", "rm"):
        (faux_linux / nom).symlink_to(shutil.which(nom))
    monkeypatch.setenv("PATH", str(faux_linux))
    assert main(["capture", "--duration", "1", "--out", str(tmp_path / "lot")]) == 2
    assert "python3 absent" in capfd.readouterr().err
    assert not (tmp_path / "pret").exists()         # tcpdump n'a pas demarre


# ----------------------------------------------------------------- Windows

# Une fonction passe avant un programme du meme nom : le vrai pktmon n'est
# jamais appele, et rien de la machine n'est lu.
FAUX_WINDOWS = r"""
function pktmon {
    $global:LASTEXITCODE = 0
    if ($args[0] -eq 'start') {
        if ($env:NV_CAS -eq 'demarrage') { $global:LASTEXITCODE = 5; return 'deja en cours' }
        [IO.File]::WriteAllText($args[$args.IndexOf('--file-name') + 1], 'trace')
    }
    if ($args[0] -eq 'etl2pcap') {
        if ($env:NV_CAS -eq 'conversion') { $global:LASTEXITCODE = 1392; return 'fichier illisible' }
        if ($env:NV_CAS -eq 'rien') { return 'rien a convertir' }
        $contenu = if ($env:NV_CAS -eq 'vide') { '' } else { 'pcapng neuf' }
        [IO.File]::WriteAllText($args[$args.IndexOf('-o') + 1], $contenu)
    }
}
function Get-Process { [pscustomobject]@{ Id = 4242; ProcessName = 'essai' } }
function Get-NetTCPConnection {
    [pscustomobject]@{ LocalAddress = '192.0.2.1'; LocalPort = 443; RemoteAddress = '192.0.2.2'
                       RemotePort = 50000; State = 'Established'; OwningProcess = 4242 }
}
function Get-CimInstance {
    [pscustomobject]@{ Name = '_Total'; LoadPercentage = 7; FreePhysicalMemory = 2048000
                       PercentDiskTime = 3; PercentProcessorTime = 1; IDProcess = 4242 }
}
function Start-Sleep { }
"""
windows = pytest.mark.skipif(sys.platform != "win32", reason="capture.ps1 est pour Windows")


def _capture_windows(tmp_path, cas="", admin="$true", nom="lot"):
    texte = (SCRIPTS / "capture.ps1").read_text(encoding="utf-8")
    test = "if (-not $isAdmin)"
    assert texte.count(test) == 1
    essai = tmp_path / "essai.ps1"
    essai.write_text(f"{FAUX_WINDOWS}\n& {{\n{texte.replace(test, f'if (-not {admin})')}\n}}"
                     " -DurationSec 1 -OutDir $env:NV_LOT\n", encoding="utf-8-sig")
    lot = tmp_path / nom
    lot.mkdir()
    (lot / "capture.pcapng").write_text("celui d'avant")
    p = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(essai)],
                       env={**os.environ, "NV_CAS": cas, "NV_LOT": str(lot)},
                       capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
    return p.returncode, p.stdout.decode("cp850"), p.stderr.decode("cp850"), lot


@windows
def test_une_capture_windows_reussie_rend_0(tmp_path):
    code, out, err, lot = _capture_windows(tmp_path)
    assert (code, err) == (0, "")
    assert "Bundle pret" in out
    assert sorted(f.name for f in lot.iterdir()) == ["capture.pcapng", "snapshot.json"]
    assert (lot / "capture.pcapng").read_text() == "pcapng neuf"


@windows
@pytest.mark.parametrize(("cas", "admin", "phrase", "trace_gardee"), [
    ("demarrage", "$true", "n'a pas demarre, rien n'est capture : deja en cours", False),
    ("conversion", "$true", "n'a pas converti la capture : fichier illisible", True),
    # Code 0, mais rien de neuf : l'ancien fichier passait pour la capture, et
    # la trace qui la contient etait effacee.
    ("rien", "$true", "n'a pas converti la capture : rien a convertir", True),
    ("vide", "$true", "n'a pas converti la capture", True),
    ("", "$false", "console Administrateur", False),
])
def test_une_panne_de_pktmon_rend_2_et_se_dit(tmp_path, cas, admin, phrase, trace_gardee):
    code, out, err, lot = _capture_windows(tmp_path, cas, admin)
    assert code == 2
    assert "Bundle pret" not in out and phrase in err
    # La trace est entiere quand seule la conversion rate : elle reste.
    assert (lot / "capture.etl").exists() is trace_gardee


@windows
def test_un_dossier_entre_crochets_n_en_touche_pas_un_autre(tmp_path):
    """Un crochet est un joker pour PowerShell : « lot[1] » designe « lot1 ».
    L'etat de la machine s'y ecrivait, et la trace qui s'y trouvait partait."""
    voisin = tmp_path / "lot1"
    voisin.mkdir()
    for nom in ("capture.etl", "snapshot.json"):
        (voisin / nom).write_text("a garder")
    code, out, err, lot = _capture_windows(tmp_path, nom="lot[1]")
    assert (code, err) == (0, "")
    assert sorted(f.name for f in lot.iterdir()) == ["capture.pcapng", "snapshot.json"]
    assert [f.read_text() for f in voisin.iterdir()] == ["a garder"] * 2


@pytest.mark.skipif(not (sys.platform == "win32" and os.environ.get("GITHUB_ACTIONS")),
                    reason="capture le trafic de la machine : sur un runner Windows jetable, jamais sur un poste")
def test_le_vrai_pktmon_rend_un_bundle_qui_se_lit(tmp_path, capfd):
    """Les codes de retour du faux pktmon sont supposes. Ici, ceux du vrai, et
    l'etat d'une vraie machine."""
    fini = threading.Event()

    def trafic():
        while not fini.wait(0.2):
            try:
                socket.create_connection(("example.com", 80), timeout=2).close()
            except OSError:
                pass
    threading.Thread(target=trafic, daemon=True).start()
    lot = tmp_path / "lot"
    code = main(["capture", "--duration", "2", "--out", str(lot)])
    fini.set()
    assert code == 0, capfd.readouterr().err
    assert sorted(f.name for f in lot.iterdir()) == ["capture.pcapng", "snapshot.json"]
    assert read_capture(lot / "capture.pcapng").stats.packets > 0
    assert main(["analyze", str(lot / "capture.pcapng"),
                 "--snapshot", str(lot / "snapshot.json")]) in (0, 1)
