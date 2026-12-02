# SPDX-License-Identifier: GPL-3.0-only
"""Stabile Grundbausteine fuer Quite Safe Grab: Fehlertyp, Exitcodes, Textbereinigung, Ereignisprotokoll.

Haengt von keinem anderen Programmmodul ab; grab.py, ui.py und fw.py importieren von hier.
"""
import ipaddress
import re
import sys
import unicodedata

# Exitcodes (Werte sind Teil der Schnittstelle zu ui.py, setup.ps1 und Nutzerskripten).
EXIT_OK = 0
EXIT_USER = 1      # Eingabe, Konfiguration, Ablage, Prozessfehler
EXIT_SAFETY = 2    # Sicherheitspruefung nicht bestanden: fail closed, Warteschlange haelt an
EXIT_RESOLVE = 4   # Link nicht aufloesbar
EXIT_MEDIA = 5     # Medienpruefung/Remux gescheitert


class Failure(Exception):
    def __init__(self, code, ident, message):
        super().__init__(message)
        self.code, self.ident = code, ident


def fail(code, ident, message):
    raise Failure(code, ident, message)


# Rest einer signierten Adresse ohne "https://" (yt-dlp nennt Downloads nach dem Dateinamen der Adresse, z. B.
# "abc.mp4?t=<schluessel>&i=<ip-teil>&n=Name mit Leerzeichen: Downloading webpage"): ab dem Wort vor "?schluessel="
# bis zu ": " oder Zeilenende entfernen. Werte koennen Leerzeichen enthalten, deshalb nicht am Leerzeichen enden.
_SIGNED_QUERY = re.compile(r'[^\s\[\]<>"\']*\?[\w.~-]+=[^\n]*?(?=: |\r?$)', re.M)


def safe_text(text):
    """Do not persist signed URLs; strip terminal control characters too."""
    text = re.sub(r'https?://[^\s<>"\']+', '[URL entfernt]', str(text))
    text = _SIGNED_QUERY.sub('[URL entfernt]', text)
    return ''.join(c for c in text if c in '\n\r\t' or unicodedata.category(c)[0] != 'C')


# Kandidaten fuer Adressliterale: Hexziffern/Ziffern mit mindestens einem ':' oder '.', optional %Zone.
# Ob es wirklich eine Adresse ist, entscheidet erst das ipaddress-Modul (Uhrzeiten, Versionen bleiben).
_ADDR_CANDIDATE = re.compile(r'(?<![\w:.%])[0-9A-Fa-f]*[:.][0-9A-Fa-f:.]*(?:%[0-9A-Za-z_-]+)?(?![\w:%])')
_ADDR_MARK = '\x00'
_ADDR_SEP = r'(?:\s*(?:·|,|->|→)\s*)'


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _mark_address(m):
    cand = m.group(0)
    core = cand.rstrip('.')          # Satzende-Punkt gehoert nicht zur Adresse
    tail = cand[len(core):]
    if _is_ip(core):
        return _ADDR_MARK + tail
    host, sep, port = core.rpartition(':')   # IPv4 mit Port (1.2.3.4:53)
    if sep and port.isdigit() and '.' in host and _is_ip(host):
        return _ADDR_MARK + tail
    return cand


def strip_ip_literals(text):
    """Entfernt IPv4- und IPv6-Adressliterale (auch gekuerzt, mit Zone oder Port) samt der dann
    ueberzaehligen Trenner ' · ', ', ', '->'. Fuer alles, was auf die Platte geschrieben wird:
    '185.159.157.10 · CH · Proton AG (Quelle x)' -> 'CH · Proton AG (Quelle x)'.
    Hinweis: Eine vierteilige Versionsnummer wie 1.0.0.0 ist von einer IPv4-Adresse nicht zu
    unterscheiden und wird ebenfalls entfernt (sicherer Fehler)."""
    text = str(text).replace(_ADDR_MARK, '')
    marked = _ADDR_CANDIDATE.sub(_mark_address, text)
    if _ADDR_MARK not in marked:
        return text
    marked = re.sub(_ADDR_MARK + '(?:' + _ADDR_SEP + _ADDR_MARK + ')+', _ADDR_MARK, marked)   # Adresslisten
    marked = re.sub(_ADDR_MARK + _ADDR_SEP, '', marked)
    marked = re.sub(_ADDR_SEP + _ADDR_MARK, '', marked)
    marked = marked.replace(_ADDR_MARK, '')
    marked = re.sub(r'\(\s*\)|\[\s*\]', '', marked)
    marked = re.sub(r'[ \t]{2,}', ' ', marked)
    marked = re.sub(r'[ \t]+([,.;)])', r'\1', marked)
    return marked.strip()


# --- Maschinenlesbares Ereignisprotokoll fuer die Oberflaeche (ui.py): eine Zeile "@@QSGRAB {json}".
EVENT_PREFIX = '@@QSGRAB '
CHECK_KEYS = ('vpn', 'firewall', 'selftest', 'ipv4', 'ipv6', 'dns')
# Fehler, die ohne eigenes check-Ereignis enden -> welche Pruefung (Ampel) sie betreffen.
ERROR_CHECK = {'GUARD_QUERY_FAILED': 'firewall', 'GUARD_QUERY_INVALID': 'firewall', 'FIREWALL_DISABLED': 'firewall',
               'FIREWALL_RULES_MISSING': 'firewall', 'FIREWALL_BLOCKS_VPN': 'firewall',
               'TUNNEL_STATUS_UNAVAILABLE': 'ipv4', 'EXIT_IP_CHANGED': 'ipv4', 'NETWORK_CHECK_ERROR': 'ipv4',
               'DNS_RESOLVER_FAILED': 'dns', 'DNS_RESOLVER_AMBIGUOUS': 'dns', 'DNS_RESOLVER_INVALID': 'dns',
               'DNS_GEO_FAILED': 'dns', 'IPV6_PATH_OPEN': 'ipv6'}


# Phasen (Ereignis "phase"). DOWNLOAD_PHASES ist die Reihenfolge eines Downloads, so zeigt sie die Oberflaeche.
PHASE_CHECKS, PHASE_PROBE, PHASE_RESOLVE = 'checks', 'probe', 'resolve'
PHASE_DOWNLOAD, PHASE_REMUX, PHASE_VERIFY, PHASE_DONE = 'download', 'remux', 'verify', 'done'
PHASE_PREVIEW, PHASE_SIZES = 'preview', 'sizes'
DOWNLOAD_PHASES = (PHASE_CHECKS, PHASE_PROBE, PHASE_RESOLVE, PHASE_DOWNLOAD, PHASE_REMUX, PHASE_VERIFY)


def check_key(label):
    return 'ipv6' if label.startswith('IPv6') else 'dns' if label.startswith('DNS') else 'ipv4'


def error(exc, emit=None):
    """FEHLER-Zeile auf stderr; mit emit zusaetzlich das error-Ereignis (grab.py im --events-Betrieb)."""
    print(f'FEHLER: ID={exc.ident}; EXIT_CODE={exc.code}; MESSAGE={safe_text(exc)}', file=sys.stderr)
    if emit is not None:
        emit('error', ident=exc.ident, code=exc.code, message=str(exc), check=ERROR_CHECK.get(exc.ident))


# --- Seiten, deren Links nur per Weiterleitung aufloesbar waren: ui.py gibt sie per Umgebungsvariable weiter.
REDIRECT_HOSTS_ENV = 'QSGRAB_REDIRECT_HOSTS'
HOST_RE = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')

# --- Browser fuer die Oberflaeche (config.toml: ui_browser)
BROWSER_AUTO, BROWSER_MULLVAD, BROWSER_EDGE = 'auto', 'mullvad', 'edge'
UI_BROWSERS = (BROWSER_AUTO, BROWSER_MULLVAD, BROWSER_EDGE)
