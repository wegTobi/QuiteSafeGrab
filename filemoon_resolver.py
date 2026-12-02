#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Filemoon: Medienadresse aus der Einbettungsseite lesen - gleiche Schranken wie mixdrop_resolver.

Kein eval, keine JavaScript-Ausfuehrung, keine Downloads, keine Debug-Dateien.

Einzige Ausnahme von "keine Cookies" im ganzen Programm: Filemoon liefert die Videoliste nur mit dem
Sitzungs-Cookie, das die Einbettungsseite setzt. Regeln dafuer:
- Das Cookie stammt nur aus der Antwort der Filemoon-Seite (Host aus filemoon_hosts) und wird nur so weit
  weitergegeben, wie ein Browser es senden wuerde (Domain/Path aus Set-Cookie). Passt es nicht zur
  Videoadresse, wird gar kein Cookie weitergegeben.
- Ablaufdatum, Max-Age usw. werden ignoriert: nur fuer diesen einen Download, nie gespeichert.
- Es geht nur ueber stdout (Pipe) an grab.py, nie auf die Festplatte, nie in Fehlermeldungen.
"""
import html
import json
from pathlib import Path
import re
import sys
import urllib.parse
import urllib.request

if __name__ == '__main__':
    # -I excludes the script directory; explicitly admit only this installed source.
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from mixdrop_resolver import unpack
from voe_resolver import UA, Redirect, https_443, no_host_check, public_host, valid_url

MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_COOKIES = 20
MAX_COOKIE_TEXT = 4096
PATH_RE = re.compile(r'/(?P<kind>[A-Za-z]{1,2})/(?P<id>[A-Za-z0-9]{1,64})(?:/.*)?')
HLS_ATTR_RE = re.compile(r'''data-hls-url\s*=\s*["']([^"'\s]{1,4000})["']''')
# Aeltere Filemoon-Seiten (JW Player): Adresse als Text, oft mit dem p,a,c,k,e,d-Packer verpackt.
LINKS_RE = re.compile(r'''["']?(hls[234])["']?\s*:\s*["']([^"'\s]{1,4000})["']''')
SOURCES_RE = re.compile(r'''sources\s*:\s*\[\s*\{\s*file\s*:\s*["']([^"'\s]{1,4000})["']''')
FILE_RE = re.compile(r'''\{\s*file\s*:\s*["']([^"'\s]{1,4000})["']''')
LINK_ORDER = ('hls4', 'hls3', 'hls2')   # wie der Player: hls4 zuerst
COOKIE_NAME_RE = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}")
COOKIE_VALUE_RE = re.compile(r'[A-Za-z0-9!#$%&\'()*+./:<=>?@\[\]^_`{|}~-]{0,2048}')   # ohne " \ ; , Leerzeichen


def allowed_page(url, hosts, check_host=None):
    """Wie voe_resolver.allowed_page: HTTPS/443, konfigurierter Host, nur oeffentliche Adressen (public_host)."""
    valid_url(url)
    p = urllib.parse.urlsplit(url)
    if not https_443(p) or p.hostname not in hosts:
        raise ValueError('Filemoon-Seite ausserhalb der konfigurierten HTTPS-Hosts')
    (check_host or public_host)(p.hostname)
    return url


def embed_url(url):
    """https://<host>/e/<id>[/...] (oder andere ein-/zweibuchstabige Art) -> https://<host>/<art>/<id>/embed."""
    p = urllib.parse.urlsplit(url)
    m = PATH_RE.fullmatch(p.path)
    if not m:
        raise ValueError('Kein Filemoon-Videolink (/e/<id>, /d/<id> ...)')
    return urllib.parse.urlunsplit(('https', p.netloc, f"/{m.group('kind')}/{m.group('id')}/embed", '', ''))


def domain_match(host, domain):
    return host == domain or host.endswith('.' + domain)


def parse_set_cookie(header, page_host):
    """Ein Set-Cookie-Header -> (name, value, domain, path) oder None, wenn ungueltig/fremd."""
    parts = [part.strip() for part in header.split(';')]
    name, sep, value = parts[0].partition('=')
    name, value = name.strip(), value.strip()
    if not sep or not COOKIE_NAME_RE.fullmatch(name) or not COOKIE_VALUE_RE.fullmatch(value):
        return None
    domain, path = page_host, '/'
    for attr in parts[1:]:
        key, _, val = attr.partition('=')
        key, val = key.strip().lower(), val.strip()
        if key == 'domain' and val:
            val = val.lower().lstrip('.')
            # Wie ein Browser: nur die eigene Domain oder eine uebergeordnete mit mindestens zwei Teilen.
            if '.' not in val or not domain_match(page_host, val):
                return None
            domain = '.' + val
        elif key == 'path' and val.startswith('/'):
            path = val
    return name, value, domain, path


def cookie_for(media, set_cookies, page_host):
    """Cookie-Header fuer die Videoadresse - nur Cookies, die ein Browser dorthin senden wuerde; sonst None."""
    p = urllib.parse.urlsplit(media)
    host, path = p.hostname, p.path or '/'
    chosen = {}
    for header in set_cookies[:MAX_COOKIES]:
        parsed = parse_set_cookie(header, page_host)
        if not parsed:
            continue
        name, value, domain, cookie_path = parsed
        host_ok = domain_match(host, domain[1:]) if domain.startswith('.') else host == domain
        path_ok = path == cookie_path or path.startswith(cookie_path.rstrip('/') + '/')
        if host_ok and path_ok and value:
            chosen[name] = value
    text = '; '.join(f'{k}={v}' for k, v in chosen.items())
    if not text or len(text) > MAX_COOKIE_TEXT:
        return None
    return text


def page_text(text):
    """Seite plus alle als Text entpackten Packer-Skripte."""
    parts = [text]
    for block in re.findall(r'<script[^>]*>(.*?)</script>', text, re.S | re.I):
        try:
            unpacked = unpack(block)
        except ValueError:
            continue
        if unpacked:
            parts.append(unpacked)
    return '\n'.join(parts)


def candidates(text):
    """Moegliche Medienadressen in Reihenfolge: links.hls4/3/2, sources[0].file, andere {file: ...}."""
    links = {}
    for key, value in LINKS_RE.findall(text):
        links.setdefault(key, value)
    found = [links[k] for k in LINK_ORDER if k in links]
    found += SOURCES_RE.findall(text) + FILE_RE.findall(text)
    return [html.unescape(u.replace('\\/', '/')) for u in found]


def pick_media(text, page_url):
    """Erste brauchbare Adresse: HTTPS (Port 443), Videoliste .m3u8 oder Datei .mp4; sonst None."""
    for media in candidates(text):
        media = urllib.parse.urljoin(page_url, media)
        try:
            valid_url(media)
        except ValueError:
            continue
        p = urllib.parse.urlsplit(media)
        path = p.path.lower()
        if https_443(p) and ('.m3u8' in path or path.endswith('.mp4')):
            return media
    return None


def page_title(text):
    for pattern in (r'''<meta\s+(?:name|property)=["']og:title["']\s+content=["']([^"']*)["']''', r'<title>(.*?)</title>'):
        m = re.search(pattern, text, re.S | re.I)
        if m:
            title = html.unescape(m.group(1)).strip()
            title = re.sub(r'\s*[-|:]\s*Filemoon(?:\.\w+)?\s*$', '', title, flags=re.I).strip()
            if title:
                return title
    return ''


def find_media(text, page_url):
    """data-hls-url (aktuelle Seiten), sonst JW-Player-Quellen (aeltere Seiten); nur HTTPS auf Port 443."""
    m = HLS_ATTR_RE.search(text)
    if m:
        media = valid_url(urllib.parse.urljoin(page_url, html.unescape(m.group(1))))
        if not https_443(urllib.parse.urlsplit(media)):
            raise ValueError('Filemoon-Videoliste nicht ueber HTTPS')
        return media
    return pick_media(page_text(text), page_url)


def resolve(url, hosts):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Redirect(hosts))
    url = allowed_page(embed_url(allowed_page(url, hosts, no_host_check)), hosts)   # DNS-Pruefung direkt vor dem Abruf
    p = urllib.parse.urlsplit(url)
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Referer': f'https://{p.netloc}/'})
    with opener.open(req, timeout=20) as response:
        raw = response.read(MAX_PAGE_BYTES + 1)
        if len(raw) > MAX_PAGE_BYTES:
            raise ValueError('Filemoon-Seite zu gross')
        text = raw.decode('utf-8', errors='replace')
        final = response.url
        set_cookies = response.headers.get_all('Set-Cookie') or []
    allowed_page(final, hosts, no_host_check)   # Weiterleitungen prueft Redirect
    media = find_media(text, final)
    if not media:
        raise ValueError('Keine Medienadresse auf der Filemoon-Seite; keine Schutzumgehung')
    page_host = urllib.parse.urlsplit(final).hostname
    return {'title': page_title(text), 'url': media, 'referer': f'https://{page_host}/',
            'cookie': cookie_for(media, set_cookies, page_host)}


if __name__ == '__main__':
    try:
        print(json.dumps(resolve(sys.argv[1], json.loads(sys.argv[2])), ensure_ascii=False))
    except Exception:
        # Never include the signed address, the cookie or the response body in persistent output.
        print('FILEMOON_RESOLUTION_FAILED: Aufloesung fehlgeschlagen (Hostliste/Seitenformat/Erreichbarkeit pruefen).', file=sys.stderr)
        sys.exit(4)
