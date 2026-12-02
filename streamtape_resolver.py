#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Streamtape: Medienadresse aus der Einbettungsseite lesen - gleiche Schranken wie mixdrop_resolver.

Kein eval, keine JavaScript-Ausfuehrung, keine Cookies, keine Downloads, keine Debug-Dateien.
Streamtape setzt die Adresse per Skript aus Textstuecken zusammen, z. B.
    document.getElementById('robotlink').innerHTML = '//streamtape.com/get_'+ ('xcdvideo?id=..').substring(1).substring(2);
Hier werden nur solche Ausdruecke als Text nachgerechnet (Zeichenketten, "+", substring/slice mit Zahlen);
alles andere wird verworfen. Die sichtbaren <div>-Inhalte der Seite sind Koeder mit falschem Token
und werden nie verwendet.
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

import urllib.error

from voe_resolver import UA, NoRedirect, Redirect, https_443, no_host_check, public_host, valid_url

MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_PAGE_STEPS = 2   # Videoseite /v/<id> wird vorher auf die Einbettungsseite /e/<id> umgestellt
MAX_EXPR_TERMS = 20
ID_RE = '[A-Za-z0-9]+'
MEDIA_ELEMENT = 'robotlink'   # dieses Element liest der Player; andere sind Koeder
ASSIGN_RE = re.compile(r'''document\.getElementById\(\s*(['"])([\w-]{1,40})\1\s*\)\.innerHTML\s*=\s*([^;\n<]{1,2000})''')
LITERAL_RE = re.compile(r'''\s*(\(\s*)?(?P<q>['"])(?P<text>(?:\\.|(?!(?P=q))[^\\])*)(?P=q)\s*(?(1)\)|)''')
CALL_RE = re.compile(r'\s*\.\s*(substring|slice)\(\s*(\d{1,4})\s*(?:,\s*(\d{1,4})\s*)?\)')


def allowed_page(url, hosts, check_host=None):
    """Wie voe_resolver.allowed_page: HTTPS/443, konfigurierter Host, nur oeffentliche Adressen (public_host)."""
    valid_url(url)
    p = urllib.parse.urlsplit(url)
    if not https_443(p) or p.hostname not in hosts:
        raise ValueError('Streamtape-Seite ausserhalb der konfigurierten HTTPS-Hosts')
    (check_host or public_host)(p.hostname)
    return url


def video_id(url):
    """Kennung aus https://<host>/e/<id>[/...] oder /v/<id>[/...]; anderes -> ValueError."""
    m = re.fullmatch(f'/(?:e|v)/({ID_RE})(?:/.*)?', urllib.parse.urlsplit(url).path)
    if not m:
        raise ValueError('Kein Streamtape-Videolink (/e/<id> oder /v/<id>)')
    return m.group(1)


def embed_url(url):
    """https://<host>/v/<id>/<name> oder /e/<id> -> https://<host>/e/<id>."""
    return urllib.parse.urlunsplit(('https', urllib.parse.urlsplit(url).netloc, '/e/' + video_id(url), '', ''))


def _cut(text, method, start, end):
    """JavaScript-substring/slice fuer nichtnegative Zahlen (substring tauscht vertauschte Grenzen)."""
    end = len(text) if end is None else end
    if method == 'substring' and start > end:
        start, end = end, start
    return text[start:end]


def evaluate(expr):
    """'a' + ('xyb').substring(2) ... als Text nachrechnen. Alles Unbekannte -> ValueError."""
    out, pos, terms = [], 0, 0
    expr = expr.rstrip()
    while True:
        m = LITERAL_RE.match(expr, pos)
        if not m:
            raise ValueError('Unbekannter Ausdruck')
        text = re.sub(r'\\(.)', r'\1', m.group('text'))
        pos = m.end()
        while True:
            call = CALL_RE.match(expr, pos)
            if not call:
                break
            text = _cut(text, call.group(1), int(call.group(2)), None if call.group(3) is None else int(call.group(3)))
            pos = call.end()
        out.append(text)
        terms += 1
        if terms > MAX_EXPR_TERMS:
            raise ValueError('Ausdruck zu lang')
        rest = expr[pos:].lstrip()
        if not rest:
            return ''.join(out)
        if not rest.startswith('+'):
            raise ValueError('Unbekannter Ausdruck')
        pos = len(expr) - len(rest) + 1


def media_candidates(text):
    """{Element-ID: letzter berechneter Wert} aus allen innerHTML-Zuweisungen (spaetere ueberschreiben)."""
    found = {}
    for block in re.findall(r'<script[^>]*>(.*?)</script>', text, re.S | re.I):
        for m in ASSIGN_RE.finditer(block):
            try:
                found[m.group(2)] = evaluate(m.group(3))
            except ValueError:
                found.pop(m.group(2), None)
    return found


def check_media(value, vid, hosts):
    """//<streamtape-host>/get_video?id=<id>&... -> https-Adresse mit stream=1; sonst ValueError."""
    if not value.startswith('//'):
        raise ValueError('Streamtape-Medienadresse unvollstaendig')
    media = valid_url(html.unescape('https:' + value))
    p = urllib.parse.urlsplit(media)
    if not https_443(p) or p.hostname not in hosts or p.path != '/get_video':
        raise ValueError('Streamtape-Medienadresse ausserhalb der konfigurierten HTTPS-Hosts')
    query = urllib.parse.parse_qs(p.query, keep_blank_values=True)
    if query.get('id') != [vid] or not query.get('token', [''])[0]:
        raise ValueError('Streamtape-Medienadresse passt nicht zum Video')
    if 'stream' not in query:
        media += '&stream=1'   # Datenstrom statt Download-Anhang (gleiche Datei)
    return media


def page_title(text):
    for pattern in (r'''<meta\s+(?:name|property)=["']og:title["']\s+content=["']([^"']*)["']''',
                    r'<title>(.*?)</title>'):
        m = re.search(pattern, text, re.S | re.I)
        if m:
            title = html.unescape(m.group(1)).strip()
            title = re.sub(r'\s*(?:[-|:]|at)\s*Streamtape(?:\.\w+)?\s*$', '', title, flags=re.I)
            title = re.sub(r'^\s*Streamtape(?:\.\w+)?\s*[-|:]\s*', '', title, flags=re.I).strip()
            if title:
                return title
    return ''


def parse_page(text, vid, hosts):
    """Titel und Medienadresse; None, wenn das Medien-Element fehlt."""
    value = media_candidates(text).get(MEDIA_ELEMENT)
    if value is None:
        return None
    return {'title': page_title(text), 'url': check_media(value, vid, hosts)}


def video_target(opener, media, referer, check_host=public_host):
    """get_video einmal ohne Weiterleitung abfragen und das Ziel zurueckgeben (Body wird nicht gelesen).

    Wichtig fuer die Sicherheit: grab.check_media_hosts prueft so den echten Videoserver statt nur
    streamtape.com - yt-dlp folgt Weiterleitungen sonst ungeprueft (die Netzsperre laesst Loopback zu).
    Antwortet get_video direkt mit der Datei (200), bleibt es bei der get_video-Adresse."""
    req = urllib.request.Request(media, headers={'User-Agent': UA, 'Referer': referer})
    try:
        with opener.open(req, timeout=20) as response:
            code, location = response.status, None
    except urllib.error.HTTPError as exc:
        code, location = exc.code, exc.headers.get('Location')
        exc.close()
    if code == 200:
        return media
    if code not in (301, 302, 303, 307, 308) or not location:
        raise ValueError('Streamtape-Videoserver nicht erreichbar')
    target = valid_url(urllib.parse.urljoin(media, location))
    p = urllib.parse.urlsplit(target)
    if not https_443(p):
        raise ValueError('Streamtape-Videoserver nicht ueber HTTPS')
    check_host(p.hostname)   # nur oeffentliche Adressen, auch nach DNS
    return target


def resolve(url, hosts):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Redirect(hosts))
    url = embed_url(allowed_page(url, hosts, no_host_check))   # DNS-Pruefung folgt direkt vor dem Abruf
    vid = video_id(url)
    for _ in range(MAX_PAGE_STEPS):
        allowed_page(url, hosts)
        p = urllib.parse.urlsplit(url)
        req = urllib.request.Request(url, headers={'User-Agent': UA, 'Referer': f'https://{p.netloc}/'})
        with opener.open(req, timeout=20) as response:
            raw = response.read(MAX_PAGE_BYTES + 1)
            if len(raw) > MAX_PAGE_BYTES:
                raise ValueError('Streamtape-Seite zu gross')
            text = raw.decode('utf-8', errors='replace')
            final = response.url
        allowed_page(final, hosts, no_host_check)   # Weiterleitungen prueft Redirect
        result = parse_page(text, vid, hosts)
        if result:
            result['referer'] = 'https://' + urllib.parse.urlsplit(final).netloc + '/'
            direct = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
            result['url'] = video_target(direct, result['url'], result['referer'])
            return result
        if final != url and video_id(final) == vid:
            url = embed_url(final)   # auf einen anderen Spiegel weitergeleitet: dort einmal die /e/-Seite
            continue
        break
    raise ValueError('Keine Medienadresse auf der Streamtape-Seite; keine Schutzumgehung')


if __name__ == '__main__':
    try:
        print(json.dumps(resolve(sys.argv[1], json.loads(sys.argv[2])), ensure_ascii=False))
    except Exception:
        # Never include the signed address or response body in persistent output.
        print('STREAMTAPE_RESOLUTION_FAILED: Aufloesung fehlgeschlagen (Hostliste/Seitenformat/Erreichbarkeit pruefen).', file=sys.stderr)
        sys.exit(4)
