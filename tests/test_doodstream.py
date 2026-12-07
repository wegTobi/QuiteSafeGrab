"""DoodStream-Baustein und seine Zuordnung in grab.py (ohne Netz, mit Attrappen)."""
import json
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import grab as g
import doodstream_resolver as dd
from helpers import RecordingNet, ScriptedRunner, write_config
from test_mixdrop import FakeOpener

CONFIG = g.load_config(Path(g.__file__).with_name('config.default.toml'))
HOSTS = ['dooood.com', 'dood.to']
VID = 'ab12cd34ef56'
PASS = '/pass_md5/123456-78-90-1764300000-0a1b2c3d4e5f/ab12cd34ef56'
TOKEN = 'y1pxzsxnfg2dsnfq0dsp5icd'
BASE = 'https://ab12.cloudatacdn.example/u5kj6xxxxxxxxxxxxxxxxxxxxxxxxx~'


def page(script=None, title='Ein.Freier.Film.mp4 - DoodStream'):
    """Nachbau der Einbettungsseite (gekuerzt auf die Stellen, die der Baustein liest)."""
    if script is None:
        script = (f"$.get('{PASS}', function(data){{ dsplayer.src({{src: data + makePlay(), type: 'video/mp4'}}); }});\n"
                  "function makePlay(){for(var a='',t='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789',"
                  f"n=t.length,o=0;10>o;o++)a+=t.charAt(Math.floor(Math.random()*n));return a+\"?token={TOKEN}&expiry=\"+Date.now();}}")
    return f'<html><head><title>{title}</title></head><body><script>{script}</script></body></html>'


class TestParse(unittest.TestCase):
    def test_pass_path_token_and_title(self):
        self.assertEqual(dd.parse_page(page()), (PASS, TOKEN, 'Ein.Freier.Film.mp4'))
        self.assertEqual(dd.page_title('<title>Film | Dood.to</title>'), 'Film')

    def test_missing_or_ambiguous_parts(self):
        self.assertIsNone(dd.parse_page('<html>Bitte Captcha loesen</html>'))
        self.assertIsNone(dd.parse_page(page(script=f"$.get('{PASS}')")))   # kein Token
        two = page() + f"<script>$.get('/pass_md5/anders/xyz')</script>"
        self.assertIsNone(dd.parse_page(two))
        self.assertIsNone(dd.parse_page(page(script=f"$.get('/pass_md5/../../etc'); ?token={TOKEN}&expiry=")))
        self.assertIsNone(dd.parse_page(page(script=f"$.get('/pass_md5/../..'); ?token={TOKEN}&expiry=")))

    def test_media_url_layout_and_checks(self):
        url = dd.media_url(BASE + '\n', TOKEN, now=1764300000.5, random_part='AbCdEfGhIj')
        self.assertEqual(url, f'{BASE}AbCdEfGhIj?token={TOKEN}&expiry=1764300000500')
        random = dd.media_url(BASE, TOKEN)
        self.assertRegex(random, re.escape(BASE) + r'[A-Za-z0-9]{10}\?token=' + TOKEN + r'&expiry=\d{13}$')
        r2 = 'https://abc.r2.cloudflarestorage.com/datei.mp4?X-Amz-Signature=geheim'
        self.assertEqual(dd.media_url(r2 + '\n', TOKEN), r2)   # fertige Speicheradresse unveraendert
        for bad in ('http://abc.r2.cloudflarestorage.com/a?x=1', 'https://cloudflarestorage.com.evil.example/a?x=1',
                    'http://cdn.example/a~', 'https://cdn.example:8443/a~', 'https://cdn.example/a?x=1', 'kein link',
                    'https://user:pw@cdn.example/a', 'https://cdn.example/a b'):
            with self.assertRaises(ValueError, msg=bad):
                dd.media_url(bad, TOKEN)


class TestResolve(unittest.TestCase):
    def run_resolve(self, url, pages):
        opener = FakeOpener(pages)
        with patch.object(dd.urllib.request, 'build_opener', lambda *handlers: opener):
            result = dd.resolve(url, HOSTS)
        return result, opener.requests

    def test_download_page_becomes_embed_page_then_pass_md5(self):
        embed = f'https://dood.to/e/{VID}'
        pages = {embed: (embed, page()), f'https://dood.to{PASS}': (f'https://dood.to{PASS}', BASE)}
        result, requests = self.run_resolve(f'https://dood.to/d/{VID}', pages)
        self.assertEqual(result['title'], 'Ein.Freier.Film.mp4')
        self.assertEqual(result['referer'], f'https://dood.to/e/{VID}')
        self.assertTrue(result['url'].startswith(BASE))
        self.assertIn(f'?token={TOKEN}&expiry=', result['url'])
        (u1, h1, t1), (u2, h2, t2) = requests
        self.assertEqual((u1, h1.get('Referer'), t1), (embed, 'https://dood.to/', 20))
        self.assertEqual((u2, h2.get('Referer'), t2), (f'https://dood.to{PASS}', embed, 20))   # Referer = Einbettungsseite
        for headers in (h1, h2):
            self.assertEqual(headers.get('User-agent'), dd.UA)
            self.assertNotIn('Cookie', headers)

    def test_refuses_foreign_hosts_http_and_huge_answers(self):
        for url in (f'https://evil.example/e/{VID}', f'http://dood.to/e/{VID}', f'https://dood.to:8443/e/{VID}',
                    f'https://dood.to/v/{VID}', 'https://dood.to/e/'):
            with self.assertRaises(ValueError, msg=url):
                self.run_resolve(url, {})
        embed = f'https://dood.to/e/{VID}'
        with self.assertRaises(ValueError):
            self.run_resolve(embed, {embed: (embed, 'x' * (dd.MAX_PAGE_BYTES + 1))})
        with self.assertRaises(ValueError):
            self.run_resolve(embed, {embed: (f'https://evil.example/e/{VID}', page())})
        with self.assertRaises(ValueError):   # /pass_md5/ antwortet mit zu viel Text
            self.run_resolve(embed, {embed: (embed, page()), f'https://dood.to{PASS}': (f'https://dood.to{PASS}', 'x' * 5000)})
        with self.assertRaises(ValueError):   # /pass_md5/ wird auf fremden Host umgeleitet
            self.run_resolve(embed, {embed: (embed, page()), f'https://dood.to{PASS}': ('https://evil.example/x', BASE)})
        with self.assertRaises(ValueError):   # Basisadresse ohne HTTPS
            self.run_resolve(embed, {embed: (embed, page()), f'https://dood.to{PASS}': (f'https://dood.to{PASS}', 'http://cdn.example/a~')})

    def test_redirect_to_other_mirror_is_followed_once(self):
        first, second = f'https://dooood.com/e/{VID}', f'https://dood.to/e/{VID}'
        pages = {first: (second, '<html>nichts</html>'), second: (second, page()),
                 f'https://dood.to{PASS}': (f'https://dood.to{PASS}', BASE)}
        result, requests = self.run_resolve(first, pages)
        self.assertEqual(result['referer'], f'https://dood.to/e/{VID}')
        self.assertEqual([r[0] for r in requests], [first, second, f'https://dood.to{PASS}'])


class TestResolveItem(unittest.TestCase):
    MEDIA = f'{BASE}AbCdEfGhIj?token={TOKEN}&expiry=1764300000500'

    def answer(self, **data):
        base = {'url': self.MEDIA, 'title': 'Ein.Freier.Film.mp4', 'referer': f'https://dood.to/e/{VID}'}
        base.update(data)
        return g.Result(0, json.dumps(base))

    def test_dood_link_uses_only_the_doodstream_resolver(self):
        runner, net = ScriptedRunner([self.answer()]), RecordingNet()
        item = g.resolve_item(f'https://dood.to/e/{VID}', None, CONFIG, runner, net, Path('.'), '1.1.1.1')
        (argv, stdin), = runner.calls
        self.assertTrue(str(argv[2]).endswith('doodstream_resolver.py'))
        self.assertEqual(argv[3], f'https://dood.to/e/{VID}')
        self.assertEqual(json.loads(argv[4]), CONFIG['doodstream_hosts'])
        self.assertEqual(net.calls, [])
        self.assertEqual((item.name, item.referer, item.voe, item.info), ('Ein.Freier.Film', f'https://dood.to/e/{VID}', False, None))
        self.assertEqual(item.media_hosts, {'ab12.cloudatacdn.example'})
        self.assertNotIn('voe', ' '.join(map(str, argv)))

    def test_failures_and_invalid_output_are_refused(self):
        with self.assertRaises(g.Failure) as caught:
            g.resolve_item(f'https://dooood.com/d/{VID}', None, CONFIG, ScriptedRunner([g.Result(4, '', 'x')]),
                           RecordingNet(), Path('.'), None)
        self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'DOODSTREAM_RESOLUTION_FAILED'))
        for bad in (self.answer(url=self.MEDIA.replace('https:', 'http:')), self.answer(url='kein link'),
                    self.answer(referer=f'https://evil.example/e/{VID}'), self.answer(referer='https://dood.to/'),
                    self.answer(referer=f'https://dood.to/d/{VID}'), self.answer(referer=f'https://dood.to/e/{VID}?x=1'),
                    self.answer(referer=f'https://dood.to/e/{VID}/../x'),
                    g.Result(0, 'kein json')):
            with self.assertRaises(g.Failure) as caught:
                g.resolve_item(f'https://dood.to/e/{VID}', None, CONFIG, ScriptedRunner([bad]), RecordingNet(), Path('.'), None)
            self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'DOODSTREAM_RESOLUTION_INVALID'))


class TestConfig(unittest.TestCase):
    def test_doodstream_hosts_optional_and_validated(self):
        def without(text):
            return '\n'.join(l for l in text.splitlines() if not l.startswith('doodstream_hosts'))
        old = g.load_config(write_config(self, without))
        self.assertEqual(old['doodstream_hosts'], list(g.DOODSTREAM_HOSTS))
        self.assertEqual(CONFIG['doodstream_hosts'], list(g.DOODSTREAM_HOSTS))
        for change in (lambda t: t.replace('doodstream_hosts = [', 'doodstream_hosts = [1, '),
                       lambda t: re.sub(r'(?m)^doodstream_hosts = \[.*\]$', 'doodstream_hosts = []', t)):
            with self.assertRaises(g.Failure) as caught:
                g.load_config(write_config(self, change))
            self.assertEqual(caught.exception.ident, 'CONFIG_INVALID')

    def test_known_mirrors_and_config_match(self):
        for host in ('dood.to', 'dooood.com', 'd000d.com', 'doodstream.com', 'ds2play.com', 'myvidplay.com'):
            self.assertIn(host, g.DOODSTREAM_HOSTS)
        self.assertEqual(len(set(g.DOODSTREAM_HOSTS)), len(g.DOODSTREAM_HOSTS))
        for host in g.DOODSTREAM_HOSTS:
            self.assertRegex(host, r'^[a-z0-9-]+(\.[a-z0-9-]+)+$')

    def test_default_config_matches_builtin_lists(self):
        """config.default.toml und die eingebauten Listen in grab.py sind gleich (fuer alle Hoster-Bausteine)."""
        for key, builtin in (('mixdrop_hosts', g.MIXDROP_HOSTS), ('streamtape_hosts', g.STREAMTAPE_HOSTS),
                             ('doodstream_hosts', g.DOODSTREAM_HOSTS), ('filemoon_hosts', g.FILEMOON_HOSTS)):
            self.assertEqual(CONFIG[key], list(builtin), key)
            self.assertEqual(len(set(builtin)), len(builtin), key)
            for host in builtin:
                self.assertRegex(host, r'^[a-z0-9-]+(\.[a-z0-9-]+)+$')
        for host in ('mixdrop.co', 'mxdrop.click', 'm1xdrop.net', 'mixdrop.cv'):
            self.assertIn(host, g.MIXDROP_HOSTS)
        for host in ('streamtape.com', 'streamtape.to', 'streamta.pe', 'strtape.cloud', 'watchadsontape.com'):
            self.assertIn(host, g.STREAMTAPE_HOSTS)

    def test_voe_hosts_extended_without_embedding_portals(self):
        hosts = CONFIG['voe_hosts']
        self.assertEqual(hosts[:4], ['voe.sx', 'susanexpectcare.com', 'shannoncoldalready.com', 'caseyseemavoid.com'])
        self.assertEqual(len(set(hosts)), len(hosts))
        for host in ('voe-unblock.com', 'jonathansociallike.com', 'arianathankspecial.com'):
            self.assertIn(host, hosts)
        for portal in ('kinoger.ru', 'ogladaj.me', 'smoki.cc'):   # betten VOE nur ein: Links dort sind kein VOE
            self.assertNotIn(portal, hosts)

    def test_player_services_not_built_in(self):
        """StreamWish, FileLions, SuperVideo vorerst bewusst weggelassen (Wiedereinbau: zurueckgestellt/*.patch)."""
        for name in ('streamwish', 'filelions', 'supervideo'):
            self.assertNotIn(name + '_hosts', CONFIG)
            self.assertFalse(hasattr(g, name.upper() + '_HOSTS') or hasattr(g, f'run_{name}_resolver'), name)
        self.assertFalse((Path(g.__file__).parent / 'jwplayer_resolver.py').exists())

    def test_every_host_list_has_its_resolver(self):
        self.assertEqual([key for key, run in g.HOST_RESOLVERS], ['mixdrop_hosts', 'streamtape_hosts', 'doodstream_hosts',
                          'filemoon_hosts', 'firestream_hosts', 'dr0pstream_hosts'])
        lists = [set(CONFIG[key]) for key, run in g.HOST_RESOLVERS] + [set(CONFIG['voe_hosts'])]
        for i, a in enumerate(lists):
            for b in lists[i + 1:]:
                self.assertFalse(a & b, 'Ein Host steht in zwei Hoster-Listen')


if __name__ == '__main__':
    unittest.main()
