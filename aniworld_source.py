"""HTML-/API-Quelle fuer aniworld.to und serienstream.to.

Input: HTML bzw. Such-JSON, Output: Folgen- und Hoster-URL-Liste.
Nur stdlib + bs4, keine Resolver- oder Download-Logik.
"""

from __future__ import annotations

import base64
import hashlib
import http.cookiejar
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from bs4 import BeautifulSoup

ANIWORLD = 'https://aniworld.to'
SERIENSTREAM = 'https://serienstream.to'
SITES = {'aniworld': ANIWORLD, 'serienstream': SERIENSTREAM}

# Gleiche Kennung wie in voe_resolver.py.
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0'
TIMEOUT = 20
MAX_BYTES = 4 * 1024 * 1024

_SEASON_RE = re.compile(r'/staffel-(?P<season>\d+)/?$')
_EPISODE_RE = re.compile(r'/staffel-(?P<season>\d+)/episode-(?P<episode>\d+)/?$')


def _base(site: str) -> str:
    if site in SITES:
        return SITES[site]
    base = site.rstrip('/')
    if base not in SITES.values():
        raise ValueError(f'Unbekannte Seite: {site!r}')
    return base


def _site_key(base: str) -> str:
    return next(key for key, value in SITES.items() if value == base)


def _clean_text(value: str) -> str:
    return re.sub(r'\s+', ' ', value).strip()


def _check_url(url: str, base: str | None = None) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != 'https' or not parts.hostname:
        raise ValueError(f'Ungueltige Adresse: {url!r}')
    if base is not None and parts.netloc != urllib.parse.urlsplit(base).netloc:
        raise ValueError(f'Adresse gehoert nicht zu {base}: {url!r}')
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch(url: str, referer: str | None = None, *, opener=None) -> str:
    """Laedt eine Seite per GET (Timeout 20 s, User-Agent wie voe_resolver.py).

    Gibt den HTML-/JSON-Text als str zurueck. Netzwerk- und HTTP-Fehler werden
    als ValueError gemeldet.
    """
    _check_url(url)
    headers = {'User-Agent': UA, 'Accept': 'text/html,application/json;q=0.9,*/*;q=0.5'}
    if referer:
        _check_url(referer)
        headers['Referer'] = referer
    req = urllib.request.Request(url, headers=headers)
    if opener is None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            raw = resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise ValueError(f'HTTP {exc.code} beim Abruf von {url}') from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ValueError(f'Abruf fehlgeschlagen: {url}') from exc
    if len(raw) > MAX_BYTES:
        raise ValueError(f'Antwort ist zu gross: {url}')
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ValueError(f'Antwort ist kein UTF-8: {url}') from exc


def search(term: str, site: str = 'aniworld') -> list[dict]:
    """Sucht Serien ueber die Suggest-API der Seite.

    Gepruefter Endpunkt (2026-12-16):
    GET https://aniworld.to/api/search/suggest?term=attack+on+titan
    JSON: {"shows": [{"name": "...", "url": "/serie/<slug>"}], "people": [], "genres": []}
    aniworld liefert /anime/<slug>, serienstream /serie/<slug>.

    Rueckgabe: [{'name': str, 'url': absolute URL, 'site': 'aniworld'|'serienstream'}]
    """
    term = term.strip()
    if len(term) < 3:
        raise ValueError('Suchbegriff braucht mindestens 3 Zeichen')
    base = _base(site)
    api_url = f'{base}/api/search/suggest?term={urllib.parse.quote_plus(term)}'
    text = fetch(api_url, referer=f'{base}/')
    try:
        data = json.loads(text)
    except (ValueError, TypeError) as exc:
        raise ValueError(f'Such-API lieferte kein JSON: {api_url}') from exc
    if not isinstance(data, dict) or not isinstance(data.get('shows'), list):
        raise ValueError('Such-API liefert kein Feld "shows"')
    key = _site_key(base)
    result = []
    seen = set()
    for show in data['shows']:
        if not isinstance(show, dict):
            continue
        name = _clean_text(str(show.get('name', '')))
        url = str(show.get('url', ''))
        if not name or not url:
            continue
        url = urllib.parse.urljoin(base + '/', url)
        _check_url(url, base)
        if url in seen:
            continue
        seen.add(url)
        result.append({'name': name, 'url': url, 'site': key})
    return result


def _parse_episodes(html: str, page_url: str) -> list[dict]:
    """Liest Folgen aus einer Serien- oder Staffelseite.

    Gepruefter Selektor (aniworld.to, 2026-12-16):
    table.episode-table tr.episode-row
    Der Folgenlink steht im onclick-Attribut
    (onclick="window.location='/anime/<slug>/staffel-<S>/episode-<E>'"),
    optional alternativ in a[href="/anime/<slug>/staffel-<S>/episode-<E>"].
    Titel aus strong.episode-title-ger (title-Attribut oder Text) bzw.
    strong.episode-title-eng als Rueckfall.
    """
    soup = BeautifulSoup(html, 'html.parser')
    base = _base('https://' + urllib.parse.urlsplit(page_url).netloc)
    episodes = []
    seen = set()
    for row in soup.select('table.episode-table tr.episode-row'):
        href = ''
        link = row.select_one('a[href*="/staffel-"][href*="/episode-"]')
        if link is not None:
            href = str(link.get('href', ''))
        if not href:
            onclick = str(row.get('onclick', ''))
            found = re.search(r"window\.location\s*=\s*'([^']+)'", onclick)
            if found is None:
                found = re.search(r'window\.location\s*=\s*"([^"]+)"', onclick)
            if found is not None:
                href = found.group(1)
        match = _EPISODE_RE.search(urllib.parse.urlsplit(href).path)
        if not match:
            continue
        url = urllib.parse.urljoin(page_url, href)
        _check_url(url, base)
        if url in seen:
            continue
        seen.add(url)
        title_el = row.select_one('strong.episode-title-ger')
        if title_el is None:
            title_el = row.select_one('strong.episode-title-eng')
        title = ''
        if title_el is not None:
            title = _clean_text(str(title_el.get('title', '')) or title_el.get_text(' ', strip=True))
        episodes.append({
            'season': int(match.group('season')),
            'episode': int(match.group('episode')),
            'title': title,
            'url': url,
        })
    return episodes


def _parse_seasons(html: str, page_url: str) -> list[str]:
    """Findet Staffel-Links einer Serienseite.

    Gepruefter Selektor (aniworld.to, 2026-12-16):
    a[href="/anime/<slug>/staffel-<S>"], optional mit Schraegstrich am Ende.
    """
    soup = BeautifulSoup(html, 'html.parser')
    page_path = urllib.parse.urlsplit(page_url).path.rstrip('/')
    seasons = []
    seen = set()
    for link in soup.select('a[href*="/staffel-"]'):
        href = str(link.get('href', ''))
        path = urllib.parse.urlsplit(href).path
        match = _SEASON_RE.search(path)
        if not match:
            continue
        # Nur Staffeln derselben Serie, nicht irgendeiner verlinkten Serie.
        if not path.startswith(page_path + '/staffel-'):
            continue
        url = urllib.parse.urljoin(page_url, href).rstrip('/')
        if url in seen:
            continue
        seen.add(url)
        seasons.append(url)
    return seasons


def series_episodes(url: str, site: str = 'aniworld') -> list[dict]:
    """Liefert alle Folgen einer Serie (oder einer einzelnen Staffel).

    Ruft die Serienseite ab, findet die Staffellinks und liest jede Staffel
    mit _parse_episodes (Selektor siehe dort). Bei einer uebergebenen
    Staffel-URL wird nur diese Seite gelesen.

    Rueckgabe: [{'season': int, 'episode': int, 'title': str, 'url': absolute URL}]
    """
    if '://' in url:
        _check_url(url)
        base = 'https://' + urllib.parse.urlsplit(url).netloc
        _base(base)
    else:
        base = _base(site)
        url = urllib.parse.urljoin(base + '/', url)
    _check_url(url, base)
    url = url.rstrip('/')
    html = fetch(url, referer=base + '/')
    if _EPISODE_RE.search(urllib.parse.urlsplit(url).path):
        pages = [(url, html)]
    elif _SEASON_RE.search(urllib.parse.urlsplit(url).path):
        pages = [(url, html)]
    else:
        season_urls = _parse_seasons(html, url)
        if not season_urls:
            # Manche Seiten liefern die aktuelle Staffel direkt in der Serienseite.
            episodes = _parse_episodes(html, url)
            if not episodes:
                raise ValueError(f'Keine Staffel oder Folgen auf {url}')
            episodes.sort(key=lambda e: (e['season'], e['episode']))
            return episodes
        pages = []
        for season_url in season_urls:
            pages.append((season_url, html if season_url.rstrip('/') == url else
                          fetch(season_url, referer=url + '/')))
    episodes = []
    seen = set()
    for page_url, page_html in pages:
        for episode in _parse_episodes(page_html, page_url):
            if episode['url'] in seen:
                continue
            seen.add(episode['url'])
            episodes.append(episode)
    if not episodes:
        raise ValueError(f'Keine Folgen auf {url}')
    episodes.sort(key=lambda e: (e['season'], e['episode']))
    return episodes


def episode_hosts(html: str, page_url: str, track_key: str | None = 'de') -> list[dict]:
    """Liest die Hoster-Buttons einer Folgenseite und gibt Hoster-URLs zurueck.

    Gepruefter Selektor (aniworld.to, 2026-12-16):
    #episode-links > button.hb-host-item mit
    data-provider-name, data-play-url (/r?t=<base64>), data-language-label,
    data-track-key (de|ja+de|ja+en).
    serienstream.to liefert dasselbe Schema (dort nur VOE).

    track_key='de' filtert auf deutsche Synchro (None = alle Sprachen).
    Rueckgabe: [{'provider': str, 'url': absolute /r?t=-URL, 'language': str,
                 'track_key': str}]
    """
    soup = BeautifulSoup(html, 'html.parser')
    container = soup.select_one('#episode-links')
    if container is None:
        if soup.select_one('#episode-redirect-gate-root') is not None:
            raise ValueError('Turnstile-Gate auf der Folgenseite: div#episode-redirect-gate-root')
        raise ValueError('Keine Hoster-Liste auf der Folgenseite: #episode-links fehlt')
    buttons = container.select('button[data-play-url][data-provider-name]')
    if not buttons and soup.select_one('#episode-redirect-gate-root') is not None:
        raise ValueError('Turnstile-Gate auf der Folgenseite: div#episode-redirect-gate-root')
    base = _base('https://' + urllib.parse.urlsplit(page_url).netloc)
    _check_url(page_url, base)
    hosts = []
    for button in buttons:
        provider = _clean_text(str(button.get('data-provider-name', '')))
        play_url = str(button.get('data-play-url', '')).strip()
        language = _clean_text(str(button.get('data-language-label', '')))
        button_track = str(button.get('data-track-key', '')).strip()
        if not button_track:
            lang = language.casefold()
            if 'deutsch' in lang or 'german' in lang:
                button_track = 'de'
            elif 'japanisch' in lang or 'japanese' in lang:
                button_track = 'ja'
            else:
                button_track = 'de'
        if not provider or not play_url:
            continue
        if track_key is not None and button_track != track_key:
            continue
        url = urllib.parse.urljoin(page_url, play_url)
        _check_url(url, base)
        hosts.append({
            'provider': provider,
            'url': url,
            'language': language,
            'track_key': button_track,
        })
    if not hosts and track_key is not None:
        raise ValueError(f'Keine Hoster fuer track_key={track_key!r} auf {page_url}')
    return hosts


def _solve_altcha(challenge: dict) -> str:
    """Loest eine Altcha-PoW-Aufgabe und liefert die Base64-Payload fuer das Formularfeld altcha."""
    salt = str(challenge['salt'])
    target = str(challenge['challenge'])
    max_number = int(challenge.get('maxnumber', 1000000))
    for number in range(max_number + 1):
        if hashlib.sha256((salt + str(number)).encode('utf-8')).hexdigest() == target:
            payload = {
                'algorithm': challenge.get('algorithm', 'SHA-256'),
                'challenge': target,
                'number': number,
                'salt': salt,
                'signature': challenge.get('signature', ''),
            }
            return base64.b64encode(
                json.dumps(payload, separators=(',', ':')).encode('utf-8')
            ).decode('ascii')
    raise ValueError('Altcha-Aufgabe nicht loesbar')


def _serienstream_gate_play_url(url: str, referer: str) -> str:
    """Serienstream /r?t=-Gate loesen: Episode laden, Altcha-PoW, Formular absenden."""
    origin = urllib.parse.urlsplit(SERIENSTREAM)
    base = f'{origin.scheme}://{origin.netloc}'
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(jar),
    )
    _check_url(referer)
    page_req = urllib.request.Request(
        referer,
        headers={'User-Agent': UA, 'Referer': base + '/'},
    )
    with opener.open(page_req, timeout=TIMEOUT) as resp:
        page_html = resp.read(MAX_BYTES + 1).decode('utf-8', errors='replace')
    soup = BeautifulSoup(page_html, 'html.parser')
    form = soup.select_one('#player-prepare-form')
    token_input = form.select_one('input[name="_token"]') if form else None
    token = token_input.get('value') if token_input else None
    if not token:
        raise ValueError('Serienstream-Gate: CSRF-Token fehlt')

    challenge_req = urllib.request.Request(
        base + '/api/inline/verify-init',
        headers={'User-Agent': UA, 'Accept': 'application/json', 'Referer': referer},
    )
    with opener.open(challenge_req, timeout=TIMEOUT) as resp:
        challenge = json.loads(resp.read(MAX_BYTES + 1).decode('utf-8', errors='replace'))
    altcha = _solve_altcha(challenge)

    t = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).get('t', [''])[0]
    if not t:
        raise ValueError('Serienstream-Gate: t-Parameter fehlt')
    data = urllib.parse.urlencode({'_token': token, 't': t, 'altcha': altcha}).encode('utf-8')
    post_req = urllib.request.Request(
        base + '/r',
        data=data,
        headers={
            'User-Agent': UA,
            'Referer': referer,
            'Origin': base,
            'Content-Type': 'application/x-www-form-urlencoded',
        },
    )
    with opener.open(post_req, timeout=TIMEOUT) as resp:
        final_url = resp.url
        body = resp.read(MAX_BYTES + 1).decode('utf-8', errors='replace')
    _check_url(final_url)
    host = urllib.parse.urlsplit(final_url).hostname
    if host in (origin.hostname, urllib.parse.urlsplit(ANIWORLD).hostname):
        match = re.search(
            r'''(?:window\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']''',
            body,
        )
        if not match:
            raise ValueError('Serienstream-Gate lieferte keinen Hoster-Link')
        final_url = urllib.parse.urljoin(final_url, match.group(1))
        _check_url(final_url)
    return final_url


def follow_play_url(url: str, referer: str, *, opener=None) -> str:
    """Loest eine /r?t=<base64>-Weiterleitung zur Hoster-URL auf.

    GET auf https://aniworld.to/r?t=<base64> mit Referer=Folgenseite.
    Erwartet wird 302 mit Location auf den Hoster. Bei 200 mit
    div#episode-redirect-gate-root (Turnstile) gibt es ValueError statt Raten.
    Rueckgabe: absolute https-Hoster-URL.
    """
    _check_url(url)
    _check_url(referer)
    headers = {'User-Agent': UA, 'Referer': referer}
    req = urllib.request.Request(url, headers=headers)
    caller_opener = opener is not None
    if opener is None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    code = None
    location = None
    body = b''
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            code = getattr(resp, 'status', None) or resp.getcode()
            headers_obj = resp.headers
            location = headers_obj.get('Location') if headers_obj else None
            body = resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        code = exc.code
        location = exc.headers.get('Location') if exc.headers else None
        try:
            body = exc.read(MAX_BYTES + 1)
        except OSError:
            body = b''
        finally:
            exc.close()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ValueError(f'Abruf fehlgeschlagen: {url}') from exc
    if code in (301, 302, 303, 307, 308) and location:
        target = urllib.parse.urljoin(url, location)
        _check_url(target)
        parts = urllib.parse.urlsplit(target)
        if parts.hostname in (urllib.parse.urlsplit(ANIWORLD).hostname,
                              urllib.parse.urlsplit(SERIENSTREAM).hostname):
            raise ValueError(f'Weiterleitung zeigt nicht auf einen Hoster: {target}')
        return target
    if code == 200:
        if (b'episode-redirect-gate-root' in body or b'turnstile' in body.lower()
                or b'frameBridge' in body):
            if not caller_opener and urllib.parse.urlsplit(url).hostname == urllib.parse.urlsplit(SERIENSTREAM).hostname:
                return _serienstream_gate_play_url(url, referer)
            raise ValueError('Turnstile-Gate bei /r?t=: div#episode-redirect-gate-root')
        raise ValueError(f'Keine Weiterleitung zum Hoster (HTTP 200): {url}')
    raise ValueError(f'Unerwartete Antwort beim Hoster-Link (HTTP {code}): {url}')
