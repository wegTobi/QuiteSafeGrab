"""Aniworld-Ablauf: Serie suchen, Folge waehlen, Anbieter-Bitraten vergleichen.

Nutzt die vorhandenen Bausteine: aniworld_source fuer Suche/Seiten, grab fuer Resolver,
Sicherheitspruefungen und yt-dlp. Kein eigener Download, keine eigene Hostliste.
"""
from __future__ import annotations

import base64
import re
import urllib.parse

import aniworld_source
import grab

# Drei der vorhandenen Anbieter-Module. Reihenfolge = Anzeige-Reihenfolge.
PROVIDERS = ('voe', 'doodstream', 'filemoon')
SITE_PROVIDERS = {'aniworld': PROVIDERS, 'serienstream': ('voe',)}
SITE_LABELS = {'aniworld': 'AniWorld', 'serienstream': 'Serienstream'}
LABELS = {'voe': 'VOE', 'doodstream': 'Doodstream', 'filemoon': 'Filemoon'}
_EPISODE_PATH_RE = re.compile(r'^/(anime|serie)/([^/]+)/staffel-(\d+)/episode-(\d+)/?$')


def site_key(url):
    host = urllib.parse.urlsplit(url).hostname
    if host == 'serienstream.to':
        return 'serienstream'
    if host == 'aniworld.to':
        return 'aniworld'
    raise ValueError('Bitte eine Aniworld-/Serienstream-URL angeben.')


def counterpart_episode_url(episode_url):
    """Gleiche Folge auf der anderen Seite (AniWorld <-> Serienstream), falls das Pfadschema passt."""
    parts = urllib.parse.urlsplit(episode_url)
    m = _EPISODE_PATH_RE.fullmatch(parts.path)
    if not m:
        return None
    kind, slug, season, episode = m.groups()
    if kind == 'anime':
        return f'https://serienstream.to/serie/{slug}/staffel-{season}/episode-{episode}'
    return f'https://aniworld.to/anime/{slug}/staffel-{season}/episode-{episode}'


def providers_for(url):
    return SITE_PROVIDERS[site_key(url)]


def provider_key(name):
    """Anbieter-Kennung aus dem Anzeigenamen der Folgenseite ('VOE', 'DoodStream', 'Filemoon')."""
    value = ''.join(ch for ch in str(name or '').lower() if ch.isalnum())
    for key in PROVIDERS:
        if value.startswith(key) or key in value:
            return key
    return None


def _episode_page(episode_url):
    """HTML der Folgenseite; nur aniworld/serienstream."""
    parts = urllib.parse.urlsplit(episode_url)
    if parts.scheme != 'https' or parts.hostname not in ('aniworld.to', 'serienstream.to'):
        raise ValueError('Bitte eine Aniworld-/Serienstream-Folgen-URL angeben.')
    base = f'https://{parts.hostname}'
    return aniworld_source.fetch(episode_url.rstrip('/'), referer=base + '/')


def episode_candidates(episode_url, seen_names=None):
    """Hoster-Links der Folge, auf die drei unterstuetzten Anbieter begrenzt.

    Rueckgabe: {provider_key: /r?t=-URL}; je Anbieter zaehlt der erste deutsche Eintrag.
    seen_names sammelt optional alle gefundenen Anbieter-Namen (auch nicht unterstuetzte).
    """
    html = _episode_page(episode_url)
    try:
        hosts = aniworld_source.episode_hosts(html, episode_url, 'de')
    except ValueError:
        hosts = aniworld_source.episode_hosts(html, episode_url, None)
    if seen_names is not None:
        seen_names.extend(str(host.get('provider') or '') for host in hosts)
    allowed = providers_for(episode_url)
    found = {}
    for host in hosts:
        key = provider_key(host.get('provider'))
        if key in allowed and key not in found:
            found[key] = host['url']
    return found


def compare_episode(episode_url, config, runner, net, work, baseline):
    """Bitrate/Auflösung je Anbieter ermitteln und den besten kennzeichnen.

    Vergleicht die gewaehlte Folge sowie dieselbe Folge auf der anderen Seite
    (AniWorld <-> Serienstream), sofern sie dort existiert.
    Meldet Ereignisse an die Oberflaeche:
      aniworld_provider_start {provider,site,label}
      aniworld_provider {provider,site,label,ok,bitrate_kbps,height,width,duration,error}
      aniworld_best {provider}
      aniworld_done {total}
    Rueckgabe: Liste der Anbieter-Ergebnisse.
    """
    targets = [(site_key(episode_url), episode_url)]
    other = counterpart_episode_url(episode_url)
    if other:
        targets.append((site_key(other), other))
    results = []
    for site, page_url in targets:
        seen_names = []
        try:
            candidates = episode_candidates(page_url, seen_names)
        except ValueError as exc:
            rid = f'{site}:none'
            label = f'{SITE_LABELS[site]} · Folge'
            grab.emit('aniworld_provider_start', provider=rid, site=site, label=label)
            result = {'provider': rid, 'site': site, 'label': label, 'ok': False,
                      'bitrate_kbps': None, 'height': None, 'width': None, 'duration': None,
                      'size_bytes': None, 'hoster_b64': None,
                      'error': f'{SITE_LABELS[site]}: {exc}'}
            grab.emit('aniworld_provider', **result)
            results.append(result)
            continue
        if not candidates:
            rid = f'{site}:none'
            label = f'{SITE_LABELS[site]} · keine Anbieter'
            grab.emit('aniworld_provider_start', provider=rid, site=site, label=label)
            found_names = sorted({name for name in seen_names if name})
            message = 'Keine unterstuetzten Anbieter auf dieser Seite gefunden.'
            if found_names:
                message += ' Gefunden: ' + ', '.join(found_names) + '.'
            result = {'provider': rid, 'site': site, 'label': label, 'ok': False,
                      'bitrate_kbps': None, 'height': None, 'width': None, 'duration': None,
                      'size_bytes': None, 'hoster_b64': None,
                      'error': message}
            grab.emit('aniworld_provider', **result)
            results.append(result)
        for key in providers_for(page_url):
            if key not in candidates:
                continue
            rid = f'{site}:{key}'
            label = f'{LABELS[key]} · {SITE_LABELS[site]}'
            grab.emit('aniworld_provider_start', provider=rid, site=site, label=label)
            result = {'provider': rid, 'site': site, 'label': label, 'ok': False,
                      'bitrate_kbps': None, 'height': None, 'width': None, 'duration': None,
                      'size_bytes': None, 'hoster_b64': None, 'error': None}
            try:
                net.check('IPv4 vor Anbieterpruefung', baseline)
                hoster_url = aniworld_source.follow_play_url(candidates[key], page_url)
                item = grab.as_item(grab.resolve_item(hoster_url, None, config, runner, net, work, baseline))
                profile = grab.media_profile(item, runner, work)
                size_bytes = grab.media_size(item, runner, work)
                result.update(ok=True, **profile, size_bytes=size_bytes,
                              hoster_b64=base64.urlsafe_b64encode(hoster_url.encode('utf-8')).decode('ascii'))
            except grab.Failure as exc:
                grab.reraise_if_fatal(exc)
                result['error'] = str(exc)
            except ValueError as exc:
                result['error'] = str(exc)
            grab.emit('aniworld_provider', **result)
            results.append(result)
    def rank(r):
        return (r.get('height') or 0, r.get('bitrate_kbps') or 0, r.get('size_bytes') or 0)
    best = None
    for r in results:
        if not r.get('ok') or not r.get('hoster_b64'):
            continue
        if best is None or rank(r) > rank(best):
            best = r
    grab.emit('aniworld_best', provider=best['provider'] if best else None)
    grab.emit('aniworld_done', total=len(results))
    return results
