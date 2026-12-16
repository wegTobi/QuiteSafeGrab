import unittest
from unittest import mock

import aniworld_source as src


SERIES_HTML = '''
<html><body>
<div class="series">
  <a href="/anime/attack-on-titan/staffel-1">Staffel 1</a>
  <a href="/anime/attack-on-titan/staffel-2">Staffel 2</a>
  <a href="/anime/attack-on-titan/staffel-1/episode-1">Episode direkt</a>
</div>
</body></html>
'''

SEASON_1_HTML = '''
<html><body>
<table class="episode-table">
  <tbody>
    <tr class="episode-row ">
      <td><a href="/anime/attack-on-titan/staffel-1/episode-1">
        <strong class="episode-title-ger" title="Der Angriff beginnt">Der Angriff beginnt</strong>
      </a></td>
    </tr>
    <tr class="episode-row ">
      <td><a href="/anime/attack-on-titan/staffel-1/episode-2">
        <strong class="episode-title-ger" title="Zwei">Zwei</strong>
      </a></td>
    </tr>
    <tr class="episode-row">
      <td><a href="/anime/attack-on-titan/staffel-1/episode-1">Duplikat</a></td>
    </tr>
  </tbody>
</table>
</body></html>
'''

SEASON_2_HTML = '''
<html><body>
<table class="episode-table">
  <tr class="episode-row">
    <td><a href="/anime/attack-on-titan/staffel-2/episode-1">
      <strong class="episode-title-eng" title="Season 2 Start">Season 2 Start</strong>
    </a></td>
  </tr>
</table>
</body></html>
'''

EPISODE_HTML = '''
<html><body>
<div id="episode-links">
  <button class="hb-host-item" data-provider-name="VOE"
          data-play-url="/r?t=dm9l" data-language-label="Deutsch · Synchron"
          data-track-key="de"></button>
  <button class="hb-host-item" data-provider-name="Doodstream"
          data-play-url="/r?t=ZG9vZA==" data-language-label="Deutsch · Synchron"
          data-track-key="de"></button>
  <button class="hb-host-item" data-provider-name="Filemoon"
          data-play-url="/r?t=ZmlsZQ==" data-language-label="Japanisch · Untertitel"
          data-track-key="ja+de"></button>
  <button class="hb-host-item" data-provider-name="VOE"
          data-play-url="/r?t=amE=" data-language-label="Japanisch · Synchron"
          data-track-key="ja+de"></button>
  <button class="hb-host-item" data-provider-name="Vidmoly"
          data-play-url="/r?t=Zm9v" data-language-label="Deutsch · Untertitel"
          data-track-key="ja+en"></button>
</div>
</body></html>
'''

GATE_HTML = '''
<html><body>
<div id="episode-redirect-gate-root"></div>
</body></html>
'''


class FakeResponse:
    def __init__(self, status=302, location=None, body=b''):
        self.status = status
        self.headers = {'Location': location} if location else {}
        self._body = body

    def read(self, limit=-1):
        return self._body

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    def __init__(self, response):
        self.response = response
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append((req, timeout))
        return self.response


class SearchTests(unittest.TestCase):
    def test_search_parses_shows_and_requires_three_chars(self):
        payload = (
            '{"shows":[{"name":"Attack on Titan","url":"/anime/attack-on-titan"},'
            '{"name":"Attack on Titan","url":"/anime/attack-on-titan"},'
            '{"name":"Ohne URL"}],"people":[],"genres":[]}'
        )
        with mock.patch.object(src, 'fetch', return_value=payload) as fake_fetch:
            shows = src.search('attack on titan')
        self.assertEqual(shows, [{
            'name': 'Attack on Titan',
            'url': 'https://aniworld.to/anime/attack-on-titan',
            'site': 'aniworld',
        }])
        called_url = fake_fetch.call_args.args[0]
        self.assertIn('/api/search/suggest?term=attack+on+titan', called_url)
        self.assertEqual(fake_fetch.call_args.kwargs['referer'], 'https://aniworld.to/')
        with mock.patch.object(src, 'fetch') as fake_fetch:
            with self.assertRaises(ValueError):
                src.search('ab')
            fake_fetch.assert_not_called()

    def test_search_uses_serienstream_base(self):
        payload = '{"shows":[{"name":"Dark","url":"/serie/dark"}],"people":[],"genres":[]}'
        with mock.patch.object(src, 'fetch', return_value=payload) as fake_fetch:
            shows = src.search('dark', site='serienstream')
        self.assertEqual(shows[0]['url'], 'https://serienstream.to/serie/dark')
        self.assertEqual(shows[0]['site'], 'serienstream')
        self.assertTrue(fake_fetch.call_args.args[0].startswith('https://serienstream.to/'))

    def test_search_rejects_bad_json(self):
        with mock.patch.object(src, 'fetch', return_value='<html>'):
            with self.assertRaises(ValueError):
                src.search('dark')


class SeriesEpisodesTests(unittest.TestCase):
    def test_series_episodes_follows_all_seasons_and_sorts(self):
        pages = {
            'https://aniworld.to/anime/attack-on-titan': SERIES_HTML,
            'https://aniworld.to/anime/attack-on-titan/staffel-1': SEASON_1_HTML,
            'https://aniworld.to/anime/attack-on-titan/staffel-2': SEASON_2_HTML,
        }

        def fake_fetch(url, referer=None, **kwargs):
            return pages[url]

        with mock.patch.object(src, 'fetch', side_effect=fake_fetch):
            episodes = src.series_episodes('https://aniworld.to/anime/attack-on-titan')
        self.assertEqual([(e['season'], e['episode']) for e in episodes],
                         [(1, 1), (1, 2), (2, 1)])
        self.assertEqual(episodes[0]['title'], 'Der Angriff beginnt')
        self.assertEqual(episodes[2]['title'], 'Season 2 Start')
        self.assertEqual(episodes[1]['url'],
                         'https://aniworld.to/anime/attack-on-titan/staffel-1/episode-2')

    def test_series_episodes_accepts_single_season_url(self):
        with mock.patch.object(src, 'fetch', return_value=SEASON_1_HTML) as fake_fetch:
            episodes = src.series_episodes(
                'https://aniworld.to/anime/attack-on-titan/staffel-1')
        self.assertEqual(len(episodes), 2)
        self.assertEqual(fake_fetch.call_count, 1)

    def test_series_episodes_raises_when_empty(self):
        with mock.patch.object(src, 'fetch', return_value='<html><body>leer</body></html>'):
            with self.assertRaises(ValueError):
                src.series_episodes('https://aniworld.to/anime/leer')


class EpisodeHostsTests(unittest.TestCase):
    def test_episode_hosts_filters_de_and_resolves_play_urls(self):
        hosts = src.episode_hosts(
            EPISODE_HTML, 'https://aniworld.to/anime/attack-on-titan/staffel-1/episode-1')
        self.assertEqual(
            [h['provider'] for h in hosts], ['VOE', 'Doodstream'])
        self.assertEqual(hosts[0]['url'], 'https://aniworld.to/r?t=dm9l')
        self.assertEqual(hosts[0]['language'], 'Deutsch · Synchron')
        self.assertEqual(hosts[0]['track_key'], 'de')
        self.assertEqual(hosts[1]['provider'], 'Doodstream')

    def test_episode_hosts_all_tracks_when_none(self):
        hosts = src.episode_hosts(
            EPISODE_HTML,
            'https://aniworld.to/anime/attack-on-titan/staffel-1/episode-1',
            track_key=None)
        self.assertEqual(len(hosts), 5)
        self.assertEqual({h['track_key'] for h in hosts}, {'de', 'ja+de', 'ja+en'})

    def test_episode_hosts_missing_track_key_is_de(self):
        html = ('<div id="episode-links"><button class="hb-host-item" '
                'data-provider-name="VOE" data-play-url="/r?t=a" '
                'data-language-label="Deutsch"></button></div>')
        hosts = src.episode_hosts(html, 'https://serienstream.to/serie/x/staffel-1/episode-1')
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]['url'], 'https://serienstream.to/r?t=a')

    def test_episode_hosts_reports_turnstile_gate(self):
        with self.assertRaisesRegex(ValueError, 'Turnstile-Gate'):
            src.episode_hosts(GATE_HTML, 'https://aniworld.to/anime/x/staffel-1/episode-1')

    def test_episode_hosts_raises_for_unknown_track(self):
        with self.assertRaises(ValueError):
            src.episode_hosts(
                EPISODE_HTML,
                'https://aniworld.to/anime/x/staffel-1/episode-1',
                track_key='ja+en2')


class FollowPlayUrlTests(unittest.TestCase):
    def test_follow_play_url_returns_hoster_location(self):
        opener = FakeOpener(FakeResponse(302, 'https://voe.sx/e/abc123'))
        target = src.follow_play_url(
            'https://aniworld.to/r?t=dm9l',
            'https://aniworld.to/anime/x/staffel-1/episode-1',
            opener=opener)
        self.assertEqual(target, 'https://voe.sx/e/abc123')
        req, timeout = opener.requests[0]
        self.assertEqual(timeout, 20)
        self.assertEqual(req.get_header('Referer'),
                         'https://aniworld.to/anime/x/staffel-1/episode-1')
        self.assertEqual(req.get_header('User-agent'), src.UA)

    def test_follow_play_url_reports_turnstile_gate_on_200(self):
        opener = FakeOpener(FakeResponse(200, body=GATE_HTML.encode()))
        with self.assertRaisesRegex(ValueError, 'Turnstile-Gate'):
            src.follow_play_url(
                'https://aniworld.to/r?t=dm9l',
                'https://aniworld.to/anime/x/staffel-1/episode-1',
                opener=opener)

    def test_follow_play_url_rejects_other_200(self):
        opener = FakeOpener(FakeResponse(200, body=b'<html>ok</html>'))
        with self.assertRaises(ValueError):
            src.follow_play_url(
                'https://aniworld.to/r?t=dm9l',
                'https://aniworld.to/anime/x/staffel-1/episode-1',
                opener=opener)


if __name__ == '__main__':
    unittest.main()
