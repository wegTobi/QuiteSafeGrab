#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""dr0pstream/Dropload: Medienadresse ueber die Downloadseite - gleiche Schranken wie doodstream_resolver.

Kein eval, keine JavaScript-Ausfuehrung, keine Cookies, keine Downloads, keine Debug-Dateien.
Ablauf der Seite, hier als Text nachgebaut (am 07.12.2026 gegen die echte Seite geprueft):
  1. GET /d/<code> zeigt Titel und Groesse im Knopftext und ein Formular
     <Form method="POST" action=""> mit vier versteckten Feldern: op=download_orig, id=<kennung>,
     mode=<n>, hash=<zeit>-<md5>. action ist leer: Ziel ist die Downloadseite selbst.
  2. POST dieser Felder (urlencoded, Referer = Downloadseite) liefert "File Download Link Generated"
     mit genau einem Link <a ...>Direct Download Link</a> auf den Videoserver (signiert, an die
     abrufende IP gebunden, einige Stunden gueltig). Es gibt kein sources: [{file: ...}].
  3. Die Adresse liegt auf einem fremden Videoserver (zum Beispiel ds1.dropcdn.io); sie wird nur auf
     HTTPS und oeffentliche Adressen geprueft, nicht auf einen Host aus der Liste.
Eine Captcha-/Turnstile-Pruefung (g-recaptcha, cf-turnstile, data-sitekey) wird nicht umgangen:
die Aufloesung endet dann mit Exit 4. Beim Test war keine solche Pruefung aktiv.
Ein POST auf ?op=download1 ohne Felder (frueher vermutet) liefert nur die Startseite und wird nicht benutzt.
Der Code in /d/<code> kann ein Anhaengsel _<modus> tragen (zum Beispiel ab12cd34ef56_n).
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

from voe_resolver import UA, Redirect, https_443, no_host_check, public_host, valid_url

MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_PAGE_STEPS = 2      # /e/<id> wird vorher auf die Downloadseite /d/<id> umgestellt; ein Spiegel-Sprung
ID_RE = '[A-Za-z0-9]+(?:_[A-Za-z0-9]{1,3})?'
FORM_RE = re.compile(r'<form\b([^>]*)>(.*?)</form>', re.I | re.S)
INPUT_RE = re.compile(r'<input\b([^>]*)>', re.I)
ATTR_RE = re.compile(r'''\b([a-z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')''', re.I)
LINK_RE = re.compile(r'''<a\b[^>]*\bhref=["']([^"']+)["'][^>]*>\s*Direct Download Link\s*</a>''', re.I)
TITLE_TEXT_RE = re.compile(r'''\n\s*([^<>\n]{1,300}?)\s*\(<small>''')
SIZE_RE = re.compile(r'''\(<small>([^<]{1,20})</small>\)''')
CAPTCHA_RE = re.compile(r'g-recaptcha|cf-turnstile|h-captcha|data-sitekey', re.I)
FIELD_CHECKS = {'op': r'download_orig', 'id': r'[A-Za-z0-9]{1,40}', 'mode': r'[A-Za-z0-9]{1,3}',
                'hash': r'[0-9]{1,12}-[0-9a-f]{16,64}'}
VIDEO_EXT = re.compile(r'\.(?:mp4|mkv|avi|mov|webm|m4v)$', re.I)


def allowed_page(url, hosts, check_host=None):
    valid_url(url)
    p = urllib.parse.urlsplit(url)
    if not https_443(p) or p.hostname not in hosts:
        raise ValueError('dr0pstream-Seite ausserhalb der konfigurierten HTTPS-Hosts')
    (check_host or public_host)(p.hostname)
    return url


def video_id(url):
    """Code aus https://<host>/d/<code> oder /e/<code> (code = Kennung[_Modus]); anderes -> ValueError."""
    m = re.fullmatch(f'/(?:d|e)/({ID_RE})(?:/.*)?', urllib.parse.urlsplit(url).path)
    if not m:
        raise ValueError('Kein dr0pstream-Videolink (/d/<id> oder /e/<id>)')
    return m.group(1)


def page_url(url):
    """Immer die Downloadseite /d/<code> auf demselben Host."""
    p = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit(('https', p.netloc, '/d/' + video_id(url), '', ''))


def attributes(tag_text):
    return {m.group(1).lower(): html.unescape(m.group(2) if m.group(2) is not None else m.group(3))
            for m in ATTR_RE.finditer(tag_text)}


def clean_title(text):
    return VIDEO_EXT.sub('', html.unescape(text).strip()).strip()


def parse_page(text):
    """(Titel, Groesse, Formularziel, Felder) aus der Downloadseite; None, wenn kein passendes Formular da ist.
    Es zaehlt nur ein POST-Formular mit genau den versteckten Feldern op, id, mode, hash in erwarteter Form."""
    for form in FORM_RE.finditer(text):
        head = attributes(form.group(1))
        if head.get('method', '').upper() != 'POST':
            continue
        fields = {}
        for tag in INPUT_RE.finditer(form.group(2)):
            attrs = attributes(tag.group(1))
            if attrs.get('type', '').lower() == 'hidden' and attrs.get('name') and 'value' in attrs:
                if attrs['name'] in fields:
                    return None   # doppeltes Feld: mehrdeutig
                fields[attrs['name']] = attrs['value']
        if set(fields) != set(FIELD_CHECKS) or not all(re.fullmatch(FIELD_CHECKS[k], v) for k, v in fields.items()):
            continue
        title, size = TITLE_TEXT_RE.search(form.group(2)), SIZE_RE.search(form.group(2))
        return (clean_title(title.group(1)) if title else '',
                html.unescape(size.group(1)).strip() if size else '', head.get('action', ''), fields)
    return None


def parse_link(text):
    """Die eine Adresse hinter "Direct Download Link"; keine oder mehrere -> None."""
    links = {html.unescape(m.group(1)).strip() for m in LINK_RE.finditer(text)}
    return links.pop() if len(links) == 1 else None


def check_media(value):
    """Medienadresse: absolute HTTPS-Adresse, oeffentliche Adresse; sonst ValueError."""
    media = valid_url(html.unescape(value.strip()))
    p = urllib.parse.urlsplit(media)
    if not https_443(p) or p.username or p.password:
        raise ValueError('dr0pstream-Medienadresse nicht ueber HTTPS oder unerwartet')
    public_host(p.hostname)
    return media


def fallback_title(text, media):
    """Seitentitel, aber nur wenn er nicht der allgemeine Name der Seite ist; sonst der Dateiname der Adresse."""
    t = re.search(r'<title>(.*?)</title>', text, re.S | re.I)
    title = clean_title(t.group(1)) if t else ''
    if title and not re.search(r'dropload|dr0pstream|fast video hosting', title, re.I):
        return title
    name = urllib.parse.unquote(urllib.parse.urlsplit(media).path.rsplit('/', 1)[-1])
    return clean_title(name)


def fetch(opener, url, referer, data=None, limit=MAX_PAGE_BYTES):
    headers = {'User-Agent': UA, 'Referer': referer}
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode()
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    req = urllib.request.Request(url, data=body, headers=headers)
    with opener.open(req, timeout=20) as response:
        raw = response.read(limit + 1)
        if len(raw) > limit:
            raise ValueError('dr0pstream-Antwort zu gross')
        return raw.decode('utf-8', errors='replace'), response.url


def resolve(url, hosts):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Redirect(hosts))
    url = page_url(allowed_page(url, hosts, no_host_check))   # DNS-Pruefung folgt direkt vor dem Abruf
    for _ in range(MAX_PAGE_STEPS):
        allowed_page(url, hosts)
        p = urllib.parse.urlsplit(url)
        text, final = fetch(opener, url, f'https://{p.netloc}/')
        allowed_page(final, hosts, no_host_check)   # Weiterleitungen prueft Redirect
        if CAPTCHA_RE.search(text):
            raise ValueError('dr0pstream verlangt eine Captcha-Pruefung; keine Schutzumgehung')
        found = parse_page(text)
        if found:
            title, size, action, fields = found
            code, target = video_id(final), valid_url(urllib.parse.urljoin(final, action))
            allowed_page(target, hosts)
            # Ziel ist die Downloadseite selbst (action leer), kein anderer Pfad, keine Abfrage.
            if (urllib.parse.urlsplit(target)._replace(fragment='') != urllib.parse.urlsplit(final)._replace(query='', fragment='')
                    or not code.startswith(fields['id'])):
                raise ValueError('dr0pstream-Formular fuehrt woandershin')
            page = page_url(final)
            text, post_final = fetch(opener, target, page, data=fields)
            allowed_page(post_final, hosts, no_host_check)
            if CAPTCHA_RE.search(text):
                raise ValueError('dr0pstream verlangt eine Captcha-Pruefung; keine Schutzumgehung')
            link = parse_link(text)
            if not link:
                raise ValueError('Keine Medienadresse auf der dr0pstream-Seite')
            media = check_media(link)
            return {'title': title or fallback_title(text, media), 'url': media, 'referer': page, 'size': size}
        if final != url and video_id(final) == video_id(url):
            url = page_url(final)               # auf einen Spiegel weitergeleitet
            continue
        break
    raise ValueError('Keine Medienadresse auf der dr0pstream-Seite; keine Schutzumgehung')


if __name__ == '__main__':
    try:
        print(json.dumps(resolve(sys.argv[1], json.loads(sys.argv[2])), ensure_ascii=False))
    except Exception:
        # Never include the signed address or response body in persistent output.
        print('DR0PSTREAM_RESOLUTION_FAILED: Aufloesung fehlgeschlagen (Hostliste/Seitenformat/Erreichbarkeit pruefen).', file=sys.stderr)
        sys.exit(4)
