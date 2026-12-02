#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""DoodStream: Medienadresse ueber die Einbettungsseite und /pass_md5/ - gleiche Schranken wie mixdrop_resolver.

Kein eval, keine JavaScript-Ausfuehrung, keine Cookies, keine Downloads, keine Debug-Dateien.
Ablauf der Seite, hier als Text nachgebaut:
  1. /e/<id> enthaelt einen Pfad /pass_md5/<a>/<b> und im Skript "?token=<t>&expiry=".
  2. GET /pass_md5/<a>/<b> (gleicher Host, Referer = Einbettungsseite) liefert eine Basisadresse.
  3. Medienadresse = Basisadresse + 10 Zufallszeichen + "?token=<t>&expiry=<Millisekunden>".
"""
import html
import json
from pathlib import Path
import re
import secrets
import string
import sys
import time
import urllib.parse
import urllib.request

if __name__ == '__main__':
    # -I excludes the script directory; explicitly admit only this installed source.
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from voe_resolver import UA, Redirect, https_443, no_host_check, public_host, valid_url

MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_BASE_BYTES = 4096   # Antwort von /pass_md5/: nur eine Adresse
MAX_PAGE_STEPS = 2      # Seite /d/<id> wird vorher auf die Einbettungsseite /e/<id> umgestellt
ID_RE = '[A-Za-z0-9]+'
PASS_RE = re.compile(r'''['"](/pass_md5/[A-Za-z0-9._~-]{1,200}/[A-Za-z0-9._~-]{1,200})['"]''')
TOKEN_RE = re.compile(r'''[?&]token=([A-Za-z0-9]{1,200})&expiry=''')
RANDOM_CHARS = string.ascii_letters + string.digits


def allowed_page(url, hosts, check_host=None):
    """Wie voe_resolver.allowed_page: HTTPS/443, konfigurierter Host, nur oeffentliche Adressen (public_host)."""
    valid_url(url)
    p = urllib.parse.urlsplit(url)
    if not https_443(p) or p.hostname not in hosts:
        raise ValueError('DoodStream-Seite ausserhalb der konfigurierten HTTPS-Hosts')
    (check_host or public_host)(p.hostname)
    return url


def video_id(url):
    """Kennung aus https://<host>/e/<id>[/...] oder /d/<id>[/...]; anderes -> ValueError."""
    m = re.fullmatch(f'/(?:e|d)/({ID_RE})(?:/.*)?', urllib.parse.urlsplit(url).path)
    if not m:
        raise ValueError('Kein DoodStream-Videolink (/e/<id> oder /d/<id>)')
    return m.group(1)


def embed_url(url):
    return urllib.parse.urlunsplit(('https', urllib.parse.urlsplit(url).netloc, '/e/' + video_id(url), '', ''))


def page_title(text):
    m = re.search(r'<title>(.*?)</title>', text, re.S | re.I)
    if not m:
        return ''
    title = html.unescape(m.group(1)).strip()
    return re.sub(r'\s*[-|:]\s*Dood(?:Stream)?(?:\.\w+)?\s*$', '', title, flags=re.I).strip()


def parse_page(text):
    """(pass_md5-Pfad, Token, Titel) aus der Einbettungsseite; None, wenn eines fehlt oder mehrdeutig ist."""
    paths, tokens = set(PASS_RE.findall(text)), set(TOKEN_RE.findall(text))
    if len(paths) != 1 or len(tokens) != 1:
        return None
    if any(set(part) <= {'.'} for part in next(iter(paths)).split('/')[2:]):
        return None   # keine Pfadspruenge wie /pass_md5/../..
    return paths.pop(), tokens.pop(), page_title(text)


def media_url(base, token, now=None, random_part=None):
    """Basisadresse aus /pass_md5/ pruefen und zur Medienadresse ergaenzen.
    Liefert DoodStream eine fertige Cloudflare-Speicheradresse, wird sie unveraendert genommen."""
    base = base.strip()
    valid_url(base)
    p = urllib.parse.urlsplit(base)
    if not https_443(p) or p.fragment:
        raise ValueError('DoodStream-Basisadresse nicht ueber HTTPS oder unerwartet')
    if p.hostname.endswith('.cloudflarestorage.com'):
        return base
    if p.query:
        raise ValueError('DoodStream-Basisadresse unerwartet')
    if random_part is None:
        random_part = ''.join(secrets.choice(RANDOM_CHARS) for _ in range(10))
    expiry = int((time.time() if now is None else now) * 1000)
    return valid_url(f'{base}{random_part}?token={token}&expiry={expiry}')


def fetch(opener, url, referer, limit):
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Referer': referer})
    with opener.open(req, timeout=20) as response:
        raw = response.read(limit + 1)
        if len(raw) > limit:
            raise ValueError('DoodStream-Antwort zu gross')
        return raw.decode('utf-8', errors='replace'), response.url


def resolve(url, hosts):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Redirect(hosts))
    url = embed_url(allowed_page(url, hosts, no_host_check))   # DNS-Pruefung folgt direkt vor dem Abruf
    vid = video_id(url)
    for _ in range(MAX_PAGE_STEPS):
        allowed_page(url, hosts)
        p = urllib.parse.urlsplit(url)
        text, final = fetch(opener, url, f'https://{p.netloc}/', MAX_PAGE_BYTES)
        allowed_page(final, hosts, no_host_check)   # Weiterleitungen prueft Redirect
        found = parse_page(text)
        if found:
            path, token, title = found
            host = urllib.parse.urlsplit(final).netloc
            base_url = allowed_page(f'https://{host}{path}', hosts)   # mit DNS-Pruefung direkt vor dem Abruf
            base, base_final = fetch(opener, base_url, final, MAX_BASE_BYTES)
            allowed_page(base_final, hosts, no_host_check)
            # Referer wie beim Player im Browser: die Einbettungsseite (der Videoserver kennt die Kennung ohnehin).
            return {'title': title, 'url': media_url(base, token), 'referer': f'https://{host}/e/{vid}'}
        if final != url and video_id(final) == vid:
            url = embed_url(final)   # auf einen anderen Spiegel weitergeleitet: dort einmal die /e/-Seite
            continue
        break
    raise ValueError('Keine Medienadresse auf der DoodStream-Seite; keine Schutzumgehung')


if __name__ == '__main__':
    try:
        print(json.dumps(resolve(sys.argv[1], json.loads(sys.argv[2])), ensure_ascii=False))
    except Exception:
        # Never include the signed address or response body in persistent output.
        print('DOODSTREAM_RESOLUTION_FAILED: Aufloesung fehlgeschlagen (Hostliste/Seitenformat/Erreichbarkeit pruefen).', file=sys.stderr)
        sys.exit(4)
