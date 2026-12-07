#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Firestream: Medienadresse ueber die Seiten-API holen - gleiche Schranken wie filemoon_resolver.

Kein eval, keine JavaScript-Ausfuehrung, keine Downloads, keine Debug-Dateien, keine Cookies.

Ablauf: Einbettungsseite lesen (Token, Videodaten), Challenge abholen, Rechenaufgabe loesen (Proof-of-Work),
Aufloesung abfragen. Die Rechenaufgabe laeuft im Tempo eines normalen Besuchers (2000er-Bloecke, 16 ms Pause),
auch wenn der Server weniger verlangen sollte. Es werden keine Browser- oder Nutzersignale vorgetaeuscht:
der Resolve-Rumpf enthaelt token, work, timing (gemessene Rechendauer), __sbx__ (Wert von der Seite) und
was _signals() liefert (derzeit nichts).

Jede unbekannte Antwortform, jeder fremde oder nicht oeffentliche Host endet mit Fehler (Exit 4), nie mit
einer geratenen Adresse.
"""
import hashlib
import json
from pathlib import Path
import re
import sys
import time
import urllib.parse
import urllib.request

if __name__ == '__main__':
    # -I excludes the script directory; explicitly admit only this installed source.
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from voe_resolver import UA, Redirect, https_443, no_host_check, public_host, valid_url

MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_JSON_BYTES = 512 * 1024
TIMEOUT = 20
ID_RE = re.compile(r'/(?:e|v|d)/(?P<id>[A-Za-z0-9_-]{4,64})/?')

POW_BLOCKS = 2000          # Tempo eines normalen Besuchers: nach je 2000 Versuchen ...
POW_PAUSE = 0.016          # ... 16 ms Pause. Bewusst nicht verkuerzen, auch wenn der Server weniger verlangt.
POW_LIMIT = 40_000_000     # Obergrenze der Versuche; danach Abbruch
MAX_DIFFICULTY_BITS = 32   # = 4 Nullbytes; mehr waere mit POW_LIMIT ohnehin nicht loesbar


def allowed_page(url, hosts, check_host=None):
    """Wie filemoon_resolver.allowed_page: HTTPS/443, konfigurierter Host, nur oeffentliche Adressen."""
    valid_url(url)
    p = urllib.parse.urlsplit(url)
    if not https_443(p) or p.hostname not in hosts:
        raise ValueError('Firestream-Seite ausserhalb der konfigurierten HTTPS-Hosts')
    (check_host or public_host)(p.hostname)
    return url


def video_id(url):
    m = ID_RE.fullmatch(urllib.parse.urlsplit(url).path)
    if not m:
        raise ValueError('Kein Firestream-Videolink (/e/<id>)')
    return m.group('id')


def in_domains(host, domains):
    return bool(host) and any(host == d or host.endswith('.' + d) for d in domains)


# --- Seite --------------------------------------------------------------------------------------------------

def element(text, element_id):
    m = re.search(r'''id=["']%s["'][^>]*>(?P<body>.*?)</(?:script|div|template|span)>''' % re.escape(element_id),
                  text, re.S)
    return m.group('body').strip() if m else None


def attribute(text, element_id, name):
    m = re.search(r'''id=["']%s["'][^>]*\b%s=["'](?P<value>[^"']*)["']''' % (re.escape(element_id), re.escape(name)),
                  text, re.S)
    return m.group('value') if m else None


def json_or_text(raw):
    raw = (raw or '').strip()
    if not raw:
        return None
    if raw[:1] in '{[':
        try:
            return json.loads(raw)
        except ValueError:
            return None
    return raw


def video_data(text):
    data = json_or_text(element(text, 'video-data'))
    data = data if isinstance(data, dict) else {}
    if 'isOriginalBrowserPlayable' not in data:
        flag = attribute(text, 'video-data', 'data-original-browser-playable')
        if flag is not None:
            data['isOriginalBrowserPlayable'] = flag.strip().lower() == 'true'
    return data


def token(text):
    raw = element(text, 'token-blob')
    if raw is None:
        raw = attribute(text, 'token-blob', 'data-token')
    value = json_or_text(raw)
    if isinstance(value, dict):
        for key in ('token', 'blob', 'value'):
            if isinstance(value.get(key), str) and value[key].strip():
                return value[key].strip()
        return None
    return value if isinstance(value, str) else None


# --- Rechenaufgabe ------------------------------------------------------------------------------------------

def first(mapping, *keys, default=None):
    for key in keys:
        if mapping.get(key) not in (None, ''):
            return mapping[key]
    return default


class TooHard(ValueError):
    """Die Challenge verlangt mehr, als der Baustein rechnet; die Meldung nennt die Schwierigkeit."""


class Rejected(ValueError):
    """Firestream hat die Aufloesung abgelehnt; die Meldung nennt Rohwert und Deutung der Schwierigkeit,
    damit falsche Feldnamen von falscher Deutung unterscheidbar bleiben."""


BITS_KEYS = ('difficultyBits', 'bits')


def difficulty_reading(challenge):
    """(Rohwert, Null-Bits) der Schwierigkeit, ohne Obergrenze.

    Wie sie ankommt, ist ohne Live-Test nicht belegt. Regeln:
    - Felder difficultyBits/bits sind immer Bits.
    - Sonst (difficulty/target): 1 bis 4 sind Nullbytes (x 8), groessere Werte sind Bits. So wird eine
      16-Bit-Challenge (16) als 16 Bits gelesen und nicht als unloesbare 16 Nullbytes."""
    key = next((k for k in BITS_KEYS + ('difficulty', 'target') if challenge.get(k) not in (None, '')), None)
    value = challenge[key] if key else 2
    if isinstance(value, bool):
        raise ValueError('Schwierigkeit unlesbar')
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError('Schwierigkeit unlesbar') from None
    if number <= 0:
        number = 1
    return number, (number if key in BITS_KEYS or number > 4 else number * 8)


def difficulty_bits(challenge):
    """Schwierigkeit der Challenge als Zahl fuehrender Null-Bits (Deutung siehe difficulty_reading).
    Mehr als 32 Bits (4 Nullbytes) -> TooHard mit verstaendlicher Meldung."""
    number, bits = difficulty_reading(challenge)
    if bits > MAX_DIFFICULTY_BITS:
        raise TooHard(f'Firestream verlangt eine Rechenaufgabe mit {bits} Null-Bits (Wert {number}); '
                      f'Quite Safe Grab rechnet hoechstens {MAX_DIFFICULTY_BITS} Bits (4 Nullbytes).')
    return bits


def solved(digest, bits):
    """digest beginnt mit `bits` Null-Bits (bei vollen Bytes = fuehrende Nullbytes)."""
    return int.from_bytes(digest, 'big') >> (len(digest) * 8 - bits) == 0


def proof_of_work(nonce, bits, blocks=POW_BLOCKS, pause=POW_PAUSE, limit=POW_LIMIT):
    """Kleinster Zaehler, fuer den sha256(nonce + Zaehler) mit `bits` Null-Bits beginnt.
    Nach je `blocks` Versuchen `pause` Sekunden Pause."""
    base = str(nonce).encode('utf-8')
    counter = 0
    while counter < limit:
        for _ in range(blocks):
            if solved(hashlib.sha256(base + str(counter).encode('ascii')).digest(), bits):
                return counter
            counter += 1
        time.sleep(pause)
    raise ValueError('Rechenaufgabe nicht geloest')


def _signals(data):
    """Zusaetzliche Felder fuer den Resolve-Rumpf. Bewusst leer: keine vorgetaeuschten Browser-/Nutzersignale.
    (kein webdriver, keine Grafikkarte, keine entropy, kein x-adblock). Verlangt der Server nachweislich
    weitere Felder, werden nur hier welche ergaenzt."""
    return {}


def sandbox(data):
    """__sbx__ aus den Videodaten der Seite (unveraendert weitergegeben), sonst ''."""
    for key in ('__sbx__', 'sbx', 'sandbox'):
        value = data.get(key)
        if isinstance(value, str) and value:
            return value
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return str(value)
    return ''


def resolve_body(tok, work, timing, data):
    """Der Resolve-Rumpf - einzige Stelle, an der er entsteht. Pflicht: token und work; dazu timing
    (gemessene Dauer der Rechenaufgabe in ms, kein behauptetes Signal) und __sbx__ von der Seite."""
    body = dict(_signals(data))
    body['token'] = tok
    body['work'] = str(work)
    body['timing'] = int(timing)
    body['__sbx__'] = sandbox(data)
    return body


# --- Medien -------------------------------------------------------------------------------------------------

def collect(node, out):
    if isinstance(node, dict):
        label = node.get('label') or node.get('quality') or node.get('res')
        for key in ('url', 'file', 'src'):
            value = node.get(key)
            if isinstance(value, str):
                out.append((value, str(label) if label else ''))
        for value in node.values():
            collect(value, out)
    elif isinstance(node, list):
        for value in node:
            collect(value, out)


def pick_media(payload, hosts, playable, check_host=None):
    """Erste brauchbare Adresse: HTTPS/443, Host einer Firestream-Domain (auch Subdomain) mit nur oeffentlichen
    Adressen, Pfad .mp4 oder .m3u8. MP4 zuerst; nur wenn die Seite das Original als im Browser abspielbar meldet,
    die Videoliste (HLS) zuerst."""
    found = []
    collect(payload, found)
    usable = []
    for media, _ in found:
        try:
            valid_url(media)
        except ValueError:
            continue
        p = urllib.parse.urlsplit(media)
        path = p.path.lower()
        if not https_443(p) or not in_domains(p.hostname, hosts):
            continue
        if not (path.endswith('.mp4') or path.endswith('.m3u8')):
            continue
        try:
            (check_host or public_host)(p.hostname)
        except ValueError:
            continue
        if media not in usable:
            usable.append(media)
    hls_first = playable is True
    usable.sort(key=lambda u: urllib.parse.urlsplit(u).path.lower().endswith('.m3u8') != hls_first)
    return usable[0] if usable else None


# --- Netz ---------------------------------------------------------------------------------------------------

def fetch(opener, url, hosts, limit, body=None, referer=None, origin=None):
    allowed_page(url, hosts)   # DNS-Pruefung direkt vor dem Abruf
    headers = {'User-Agent': UA, 'Accept': 'application/json' if body is not None else 'text/html'}
    if referer:
        headers['Referer'] = referer
    if origin:
        headers['Origin'] = origin
    data = None
    if body is not None:
        data = json.dumps(body, separators=(',', ':')).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=data, headers=headers, method='POST' if data is not None else 'GET')
    with opener.open(req, timeout=TIMEOUT) as response:
        raw = response.read(limit + 1)
        final = response.url
    if len(raw) > limit:
        raise ValueError('Firestream-Antwort zu gross')
    allowed_page(final, hosts, no_host_check)   # Weiterleitungen prueft Redirect
    return final, raw.decode('utf-8', errors='replace')


def fetch_json(opener, url, hosts, body, referer, origin):
    _, text = fetch(opener, url, hosts, MAX_JSON_BYTES, body, referer, origin)
    value = json.loads(text)
    if not isinstance(value, dict):
        raise ValueError('Firestream-Antwort unlesbar')
    return value


def resolve(url, hosts):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Redirect(hosts))
    allowed_page(url, hosts, no_host_check)
    vid = video_id(url)
    final, text = fetch(opener, url, hosts, MAX_PAGE_BYTES)
    page_host = urllib.parse.urlsplit(final).hostname
    origin = f'https://{page_host}'
    data = video_data(text)
    tok = token(text)
    if not tok:
        raise ValueError('Kein Token auf der Firestream-Seite')

    challenge = fetch_json(opener, f'{origin}/api/videos/{vid}/challenge', hosts, {'token': tok}, final, origin)
    nonce = first(challenge, 'nonce', 'challenge', 'salt', 'seed')
    if not isinstance(nonce, (str, int)) or isinstance(nonce, bool):
        raise ValueError('Challenge ohne Nonce')
    bits = difficulty_bits(challenge)
    started = time.monotonic()
    work = proof_of_work(nonce, bits)
    timing = round((time.monotonic() - started) * 1000)

    answer = fetch_json(opener, f'{origin}/api/videos/{vid}/resolve', hosts, resolve_body(tok, work, timing, data),
                        final, origin)
    if answer.get('ok') is False:
        number, read_bits = difficulty_reading(challenge)
        raise Rejected(f'Firestream lehnt die Aufloesung ab (Schwierigkeit {number}, gedeutet als {read_bits} Bits)')
    media = pick_media(answer, hosts, data.get('isOriginalBrowserPlayable'))
    if not media:
        raise ValueError('Keine Medienadresse von Firestream; keine Schutzumgehung')
    title = first(data, 'title', 'name', default='')
    return {'title': title if isinstance(title, str) else '', 'url': media, 'referer': f'{origin}/'}


if __name__ == '__main__':
    try:
        print(json.dumps(resolve(sys.argv[1], json.loads(sys.argv[2])), ensure_ascii=False))
    except TooHard as exc:
        # Nur die Schwierigkeit, nie Adresse, Token oder Antwort.
        print(f'FIRESTREAM_DIFFICULTY_TOO_HIGH: {exc}', file=sys.stderr)
        sys.exit(4)
    except Rejected as exc:
        # Nur Rohwert und Deutung der Schwierigkeit, nie Adresse, Token oder Antwort.
        print(f'FIRESTREAM_RESOLUTION_REJECTED: {exc}', file=sys.stderr)
        sys.exit(4)
    except Exception:
        # Never include the signed address, the token or the response body in persistent output.
        print('FIRESTREAM_RESOLUTION_FAILED: Aufloesung fehlgeschlagen (Hostliste/Seitenformat/Erreichbarkeit pruefen).', file=sys.stderr)
        sys.exit(4)
