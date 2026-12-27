"""Fabrique un journal .evtx binaire, lisible par python-evtx et par Windows.

Aucun vrai journal n'est livre ici : ils portent des noms de machines et de
comptes. Celui-ci est ecrit octet par octet, au format que Windows documente
(MS-EVEN6, BinXml), et `wevtutil qe <fichier> /lf:true` le lit.

Chaque evenement porte son propre gabarit et ses propres noms : c'est plus
gros qu'un vrai journal, et c'est tout ce qu'il faut a un essai.
"""

import struct
import zlib
from datetime import datetime, timezone

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
_TEXTE, _OCTET, _MOT, _DATE = 0x01, 0x04, 0x06, 0x11
_BLOC = 0x10000


def _filetime(quand: datetime) -> int:
    ecart = quand - datetime(1601, 1, 1, tzinfo=timezone.utc)
    return ((ecart.days * 86400 + ecart.seconds) * 10**6 + ecart.microseconds) * 10


class _BinXml:
    """Ecrit du BinXml a une adresse connue du bloc : les noms et le gabarit
    s'y designent par leur decalage depuis le debut du bloc."""

    def __init__(self, base: int):
        self.base = base
        self.o = bytearray()
        self.valeurs: list[tuple[int, bytes]] = []

    def _nom(self, nom: str) -> None:
        self.o += struct.pack("<I", self.base + len(self.o) + 4)
        empreinte = 0
        for c in nom:
            empreinte = (empreinte * 65599 + ord(c)) & 0xFFFFFFFF
        self.o += struct.pack("<IHH", 0, empreinte & 0xFFFF, len(nom))
        self.o += nom.encode("utf-16-le") + b"\0\0"

    def _valeur(self, v) -> None:
        if isinstance(v, str):          # texte fige dans le gabarit
            self.o += struct.pack("<BBH", 0x05, _TEXTE, len(v)) + v.encode("utf-16-le")
        else:                           # (type, octets) : substitution
            self.o += struct.pack("<BHB", 0x0D, len(self.valeurs), v[0])
            self.valeurs.append(v)

    def element(self, nom: str, attributs: dict, *contenu) -> None:
        debut = len(self.o)
        self.o += struct.pack("<BHI", 0x41 if attributs else 0x01, 0xFFFF, 0)
        self._nom(nom)
        if attributs:
            taille = len(self.o)
            self.o += bytes(4)
            for i, (cle, v) in enumerate(attributs.items(), 1):
                self.o.append(0x46 if i < len(attributs) else 0x06)
                self._nom(cle)
                self._valeur(v)
            struct.pack_into("<I", self.o, taille, len(self.o) - taille - 4)
        if contenu:
            self.o.append(0x02)
            for c in contenu:
                c() if callable(c) else self._valeur(c)
            self.o.append(0x04)
        else:
            self.o.append(0x03)
        struct.pack_into("<I", self.o, debut + 3, len(self.o) - debut - 7)


def _texte(s: str) -> tuple[int, bytes]:
    return _TEXTE, s.encode("utf-16-le")


def _record(numero: int, base: int, fournisseur: str, ident: int, niveau: int,
            quand: datetime, machine: str, donnees: dict) -> bytes:
    x = _BinXml(base + 0x18)
    x.o += b"\x0f\x01\x01\x00"
    # Instance de gabarit, puis le gabarit lui-meme, juste derriere.
    x.o += struct.pack("<BBII", 0x0C, 0x01, numero, x.base + len(x.o) + 10)
    x.o += struct.pack("<I16sI", 0, struct.pack("<IIII", numero, 1, 2, 3), 0)
    debut = len(x.o)
    x.o += b"\x0f\x01\x01\x00"

    def systeme():
        x.element("Provider", {"Name": _texte(fournisseur)})
        x.element("EventID", {}, (_MOT, struct.pack("<H", ident)))
        x.element("Level", {}, (_OCTET, bytes([niveau])))
        x.element("TimeCreated", {"SystemTime": (_DATE, struct.pack("<Q", _filetime(quand)))})
        x.element("Computer", {}, _texte(machine))

    def champs():
        for nom, valeur in donnees.items():
            x.element("Data", {"Name": nom}, _texte(valeur))

    x.element("Event", {"xmlns": NS}, lambda: x.element("System", {}, systeme),
              lambda: x.element("EventData", {}, champs))
    x.o.append(0x00)
    struct.pack_into("<I", x.o, debut - 4, len(x.o) - debut)
    x.o += struct.pack("<I", len(x.valeurs))
    for genre, octets in x.valeurs:
        x.o += struct.pack("<HBB", len(octets), genre, 0)
    for _genre, octets in x.valeurs:
        x.o += octets
    x.o += bytes(-len(x.o) % 8)
    taille = 0x18 + len(x.o) + 4
    return (struct.pack("<IIQQ", 0x00002A2A, taille, numero, _filetime(quand))
            + bytes(x.o) + struct.pack("<I", taille))


def journal(*blocs: list, annonces: int | None = None) -> bytes:
    """Un journal d'un bloc par liste d'evenements (les arguments de _record).

    `annonces` : combien de blocs l'en-tete declare. Moins que le nombre reel,
    c'est un journal copie pendant que Windows y ecrit."""
    sortie, numero = bytearray(), 1
    for evenements in blocs:
        premier, donnees, dernier = numero, bytearray(), 0
        for e in evenements:
            dernier = 0x200 + len(donnees)
            donnees += _record(numero, dernier, *e)
            numero += 1
        fin = 0x200 + len(donnees)
        assert fin <= _BLOC, "un bloc fait 64 Ko"
        entete = bytearray(0x200)
        struct.pack_into("<8sQQQQIIII", entete, 0, b"ElfChnk\0", premier, numero - 1,
                         premier, numero - 1, 128, dernier, fin, zlib.crc32(donnees))
        struct.pack_into("<I", entete, 0x7C, zlib.crc32(entete[:0x78] + entete[0x80:]))
        sortie += entete + donnees + bytes(_BLOC - fin)
    n = len(blocs) if annonces is None else annonces
    entete = bytearray(0x1000)
    struct.pack_into("<8sQQQIHHHH", entete, 0, b"ElfFile\0", 0, max(0, n - 1), numero,
                     128, 1, 3, 0x1000, n)
    struct.pack_into("<I", entete, 0x78, 1 if n < len(blocs) else 0)      # « sale »
    struct.pack_into("<I", entete, 0x7C, zlib.crc32(entete[:0x78]))
    return bytes(entete + sortie)
