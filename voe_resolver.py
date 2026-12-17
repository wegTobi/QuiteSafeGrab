#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Restricted resolver; no eval, JS execution, downloads or debug-page files."""
import base64
import contextlib
import html
import io
import ipaddress
import json
from pathlib import Path
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0'
VOE_REFERER = 'https://voe.sx/'   # Pflicht-Referer fuer VOE-Seiten und -Transfers (auch grab.py)

# VOE-IDs: grab.is_voe erkennt nur Kleinbuchstaben und Ziffern (VOE_ID_RE), embed_url auch Grossbuchstaben
# (EMBED_ID_RE). Bewusst nicht angeglichen - das wuerde aendern, welche Links als VOE gelten.
VOE_ID_RE = '[a-z0-9]+'
EMBED_ID_RE = '[A-Za-z0-9]+'
# Hostname wie common.HOST_RE (nur Kleinbuchstaben, mit Punkt): nur solche werden zur Freigabe angeboten.
HOST_NAME_RE = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')

# Schrittgrenzen, bewusst verschieden (Angleichen waere eine Verhaltensaenderung):
MAX_PAGE_STEPS = 4   # resolve(): VOE-Seiten inkl. JavaScript-/Einbettungs-Sprung
MAX_HOPS = 5         # follow(): HTTP-Weiterleitungen bis zum VOE-Host
MAX_SIZE_HOPS = 4    # grab.media_size(): Weiterleitungen der Videodatei


def valid_url(url):
    if not isinstance(url, str) or any(ord(c) < 33 for c in url):
        raise ValueError('Ungueltige Medienadresse')
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ('https', 'http') or not p.hostname or p.username or p.password:
        raise ValueError('Keine erlaubte HTTP/HTTPS-Adresse')
    _ = p.port
    return url


def https_443(p):
    """Zerlegte Adresse (urlsplit) nutzt HTTPS auf dem Standardport."""
    return p.scheme == 'https' and p.port in (None, 443)


def no_host_check(host):
    """Fuer Aufrufer, deren Adresse unmittelbar danach ohnehin erneut mit DNS-Pruefung geprueft wird."""
    return None


def _voe_page_form(url, embed_only=False):
    """Schlichte VOE-Seitenform https://<host>/<id> bzw. /e/<id> (kein Port, keine Anmeldedaten,
    keine Abfrage, kein Fragment). Neue Spiegel-Domains werden akzeptiert, ohne in voe_hosts zu stehen.
    embed_only: nur /e/<id> (eindeutiger, fuer den Einstieg auf eine unbekannte Domain)."""
    p = urllib.parse.urlsplit(url)
    path = f'/e/{EMBED_ID_RE}/?' if embed_only else f'/(?:e/)?{EMBED_ID_RE}/?'
    return (isinstance(p.hostname, str) and url == f'https://{p.hostname}{p.path}'
            and HOST_NAME_RE.fullmatch(p.hostname)
            and re.fullmatch(path, p.path))


def allowed_page(url, hosts=(), check_host=None):
    """Nur HTTPS/443 auf oeffentlicher Adresse (public_host; kein Loopback/Heimnetz).

    Steht der Host in voe_hosts, genuegt das; neue VOE-Spiegel muessen zusaetzlich die schlichte
    VOE-Pfadform (/e/<id> oder /<id>) haben. VOE wechselt die Spiegel-Domains regelmaessig, deshalb
    wird die Liste nicht mehr als harte Sperre behandelt."""
    valid_url(url)
    p = urllib.parse.urlsplit(url)
    if not https_443(p):
        raise ValueError('VOE-Weiterleitung nur ueber HTTPS/443')
    if p.hostname not in hosts and not _voe_page_form(url):
        raise ValueError('VOE-Weiterleitung ohne gueltiges VOE-Pfadmuster')
    (check_host or public_host)(p.hostname)
    return url


def next_page(url, hosts=()):
    """Wie allowed_page fuer das naechste Ziel einer VOE-Seite."""
    return allowed_page(url, hosts)


class Redirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, hosts):
        super().__init__()
        self.hosts = hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        next_page(newurl, self.hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def parse_page(text, url):
    from bs4 import BeautifulSoup
    from voe_dl.sources import SOURCE_METHODS
    soup = BeautifulSoup(text, 'html.parser')
    tag = soup.find('meta', attrs={'property': 'og:title'}) or soup.find('meta', attrs={'name': 'og:title'})
    title = tag.get('content', '') if tag else ''
    if not title and soup.title:
        title = soup.title.get_text()
    # Upstream's diagnostics may contain signed URLs: discard in memory.
    with contextlib.redirect_stdout(io.StringIO()):
        for method in SOURCE_METHODS:
            data = method(soup, text, url)
            if not data:
                continue
            if isinstance(data, str):
                data = {'mp4': data}
            for key in ('mp4', 'hls'):
                media = data.get(key)
                if not isinstance(media, str) or not media:
                    continue
                if not media.startswith(('http://', 'https://', '//')):
                    media = base64.b64decode(media, validate=True).decode('utf-8')
                if media.startswith('//'):
                    media = 'https:' + media
                return {'title': html.unescape(title), 'url': valid_url(html.unescape(media))}
    return None


# Spiegel, deren Seite /<id> das Video nicht immer einbindet; /e/<id> (Einbettungsseite) schon.
EMBED_HOSTS = {'caseyseemavoid.com'}


def embed_url(url):
    """https://caseyseemavoid.com/<id> -> https://caseyseemavoid.com/e/<id>, sonst None."""
    p = urllib.parse.urlsplit(url)
    if p.hostname not in EMBED_HOSTS:
        return None
    m = re.fullmatch(f'/({EMBED_ID_RE})/?', p.path)
    if not m:
        return None
    return urllib.parse.urlunsplit((p.scheme, p.netloc, '/e/' + m.group(1), p.query, ''))


def resolve(url, hosts):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Redirect(hosts))
    visited = set()
    for _ in range(MAX_PAGE_STEPS):
        next_page(url, hosts)
        if url in visited:
            raise ValueError('VOE-Weiterleitungsschleife')
        visited.add(url)
        req = urllib.request.Request(url, headers={'User-Agent': UA, 'Referer': VOE_REFERER})
        with opener.open(req, timeout=20) as response:
            raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError('VOE-Seite zu gross')
            text = raw.decode('utf-8', errors='replace')
            url = response.url
        match = re.search(r'''(?:window\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']|(?:window\.)?location\.(?:replace|assign)\(\s*["']([^"']+)["']''', text)
        if match:
            url = urllib.parse.urljoin(url, match.group(1) or match.group(2))
            continue
        result = parse_page(text, url)
        if result:
            return result
        embed = embed_url(url)
        if embed and embed not in visited:
            url = embed   # Seite ohne eingebundenes Video: einmal die /e/-Fassung versuchen
            continue
        raise ValueError('Keine eindeutige unterstuetzte Medienquelle; keine Schutzumgehung')
    raise ValueError('Zu viele VOE-Weiterleitungen')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def public_host(host):
    """Nur oeffentliche Ziele: keine lokalen, privaten oder reservierten Adressen (auch nach DNS).

    Liefert die gepruefte DNS-Antwort als Liste von Adressen (IPv4 zuerst). curl bindet den Hostnamen
    daran (--resolve, siehe grab.curl_target_config), damit zwischen Pruefung und Verbindung keine neue
    DNS-Antwort (DNS-Rebinding, z. B. auf 127.0.0.1) zum Zug kommt. follow() nutzt den Rueckgabewert nicht."""
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        raise ValueError('Weiterleitungsziel nicht aufloesbar')
    addresses = {ipaddress.ip_address(info[4][0].split('%')[0]) for info in infos}
    if not addresses or not all(a.is_global for a in addresses):
        raise ValueError('Weiterleitung auf lokale/private Adresse verweigert')
    return [str(a) for a in sorted(addresses, key=lambda a: (a.version, a))]


def follow(url, hosts, check_host=public_host):
    """Folgt echten HTTP-Weiterleitungen (3xx) bis zu einer VOE-Adresse.

    Kein JavaScript, keine Cookies, kein Referer, nur HTTPS, hoechstens MAX_HOPS Schritte.
    Ziel darf eine bekannte Domain aus hosts oder ein neuer VOE-Spiegel mit VOE-Pfadmuster sein.
    """
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    visited = set()
    redirected = False
    for _ in range(MAX_HOPS + 1):
        valid_url(url)
        if url in visited:
            raise ValueError('VOE-Weiterleitungsschleife')
        visited.add(url)
        p = urllib.parse.urlsplit(url)
        if p.hostname in hosts:
            # DNS-Pruefung des VOE-Hosts uebernimmt resolve() direkt vor dem Abruf (nicht doppelt).
            return allowed_page(url, hosts, no_host_check)
        if _voe_page_form(url, embed_only=not redirected):
            # Neuer Spiegel: hier einmal pruefen; resolve() prueft vor dem Abruf noch einmal.
            return allowed_page(url, hosts, check_host)
        if not https_443(p):
            raise ValueError('Weiterleitung nur ueber HTTPS')
        check_host(p.hostname)
        req = urllib.request.Request(url, headers={'User-Agent': UA})
        try:
            with opener.open(req, timeout=20) as response:
                code, location = response.status, None
        except urllib.error.HTTPError as exc:
            code, location = exc.code, exc.headers.get('Location')
            exc.close()
        if code not in (301, 302, 303, 307, 308) or not location:
            raise ValueError('Keine HTTP-Weiterleitung zu VOE (JavaScript-Weiterleitungen werden nicht ausgefuehrt)')
        url = urllib.parse.urljoin(url, location)
        redirected = True
    raise ValueError('Zu viele Weiterleitungen')


if __name__ == '__main__':
    # -I excludes the script directory; explicitly admit only this installed source.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        hosts = json.loads(sys.argv[2])
        start = sys.argv[1]
        if urllib.parse.urlsplit(start).hostname not in hosts:
            start = follow(start, hosts)
        print(json.dumps(resolve(start, hosts), ensure_ascii=False))
    except Exception:
        # Never include the signed address or response body in persistent output.
        print('VOE_RESOLUTION_FAILED: Aufloesung fehlgeschlagen (Seitenformat/Erreichbarkeit pruefen).', file=sys.stderr)
        sys.exit(4)
