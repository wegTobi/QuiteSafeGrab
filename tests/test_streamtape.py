"""Streamtape-Baustein und seine Zuordnung in grab.py (ohne Netz, mit Attrappen)."""
import json
import re
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import grab as g
import streamtape_resolver as st
from helpers import RecordingNet, ScriptedRunner, write_config
from test_mixdrop import FakeOpener
import urllib.error

CONFIG = g.load_config(Path(g.__file__).with_name('config.default.toml'))
HOSTS = ['streamtape.com', 'streamtape.to']
VID = 'Kx8ZjWm9Q3iO1qd'
QUERY = f'id={VID}&expires=1764300000&ip=FRAKFjMQKxSHDN&token=EchtesToken'
SIGNED = f'https://streamtape.com/get_video?{QUERY}&stream=1'
CDN = 'https://abc123.tapecontent.net/radosgw/geheim/datei.mp4?stream=1'


def page(script=None, title='Ein.Freier.Film.mp4'):
    """Nachbau der Einbettungsseite: Koeder-<div>s mit falschem Token, echte Adresse nur im Skript."""
    if script is None:
        script = (f"document.getElementById('ideoolink').innerHTML = \"/streamtape.com/get_\" + ''+ "
                  f"('xcdbvideo?id={VID}&expires=1&ip=X&token=Koeder').substring(2).substring(1);\n"
                  f"document.getElementById('robotlink').innerHTML = '//streamtape.com/get_'+ "
                  f"('xcdvideo?{QUERY}').substring(1).substring(2);")
    return (f'<html><head><title>{title} at Streamtape.com</title>'
            f'<meta name="og:title" content="{title}"></head><body>'
            f'<div id="ideoolink" style="display:none;">/streamtape.com/get_video?id={VID}&token=Koeder</div>'
            f'<div id="robotlink" style="display:none;">/streamtape.com/get_video?id={VID}&token=Koeder</div>'
            f'<script>var x = 1;</script><script>{script}</script></body></html>')


class TestEvaluate(unittest.TestCase):
    def test_only_strings_plus_and_cuts(self):
        self.assertEqual(st.evaluate("'//a.b/get_'+ ('xcdvideo?id=1').substring(1).substring(2)"), '//a.b/get_video?id=1')
        self.assertEqual(st.evaluate('"ab" + "cd".slice(1) + (\'xyz\').substring(2, 0)'), 'abdxy')   # substring tauscht
        self.assertEqual(st.evaluate(r"'it\'s'"), "it's")
        for bad in ("atob('x')", "'a' + b", "'a'.replace('a','b')", "'a' - 'b'", "'a'.substring(-1)", "''" + "+''" * 30):
            with self.assertRaises(ValueError, msg=bad):
                st.evaluate(bad)

    def test_later_assignment_wins_and_unknown_drops(self):
        text = ("<script>document.getElementById('robotlink').innerHTML = '//a/1';"
                "document.getElementById('robotlink').innerHTML = '//a/2';"
                "document.getElementById('x').innerHTML = '//a/3';"
                "document.getElementById('x').innerHTML = geheim();</script>")
        self.assertEqual(st.media_candidates(text), {'robotlink': '//a/2'})


class TestParsePage(unittest.TestCase):
    def test_real_address_title_and_stream_flag(self):
        self.assertEqual(st.parse_page(page(), VID, HOSTS), {'title': 'Ein.Freier.Film.mp4', 'url': SIGNED})

    def test_title_from_title_tag(self):
        text = page().replace('<meta name="og:title" content="Ein.Freier.Film.mp4">', '')
        self.assertEqual(st.page_title(text), 'Ein.Freier.Film.mp4')

    def test_decoy_divs_alone_are_not_used(self):
        self.assertIsNone(st.parse_page(page(script='var x = 2;'), VID, HOSTS))

    def test_refuses_foreign_host_wrong_id_and_wrong_path(self):
        for script in (f"document.getElementById('robotlink').innerHTML = '//streatape.com/get_video?{QUERY}';",   # Tippfehler-Domain
                       f"document.getElementById('robotlink').innerHTML = '//evil.example/get_video?{QUERY}';",
                       f"document.getElementById('robotlink').innerHTML = '//streamtape.com/get_video?id=Anders&token=t';",
                       f"document.getElementById('robotlink').innerHTML = '//streamtape.com/get_video?id={VID}';",
                       f"document.getElementById('robotlink').innerHTML = '//streamtape.com/andere?{QUERY}';",
                       f"document.getElementById('robotlink').innerHTML = '//streamtape.com:8443/get_video?{QUERY}';",
                       f"document.getElementById('robotlink').innerHTML = '/streamtape.com/get_video?{QUERY}';"):
            with self.assertRaises(ValueError, msg=script):
                st.parse_page(page(script=script), VID, HOSTS)


class TestResolve(unittest.TestCase):
    def run_resolve(self, url, pages):
        opener, seen = FakeOpener(pages), []
        def target(direct, media, referer):
            seen.append((media, referer))
            return CDN
        with patch.object(st.urllib.request, 'build_opener', lambda *handlers: opener), patch.object(st, 'video_target', target):
            result = st.resolve(url, HOSTS)
        if result:
            self.assertEqual(seen, [(SIGNED, result['referer'])])   # get_video genau einmal, mit Seiten-Referer
        return result, opener.requests

    def test_video_page_becomes_embed_page_with_host_referer(self):
        embed = f'https://streamtape.to/e/{VID}'
        result, requests = self.run_resolve(f'https://streamtape.to/v/{VID}/Ein.Freier.Film.mp4', {embed: (embed, page())})
        self.assertEqual(result, {'title': 'Ein.Freier.Film.mp4', 'url': CDN, 'referer': 'https://streamtape.to/'})
        (url, headers, timeout), = requests
        self.assertEqual(url, embed)
        self.assertEqual(headers.get('Referer'), 'https://streamtape.to/')
        self.assertEqual(headers.get('User-agent'), st.UA)
        self.assertNotIn('Cookie', headers)
        self.assertEqual(timeout, 20)

    def test_refuses_foreign_hosts_http_and_huge_pages(self):
        for url in (f'https://evil.example/e/{VID}', f'http://streamtape.com/e/{VID}', f'https://streamtape.com:8443/e/{VID}',
                    f'https://streamtape.com/f/{VID}', 'https://streamtape.com/e/'):
            with self.assertRaises(ValueError, msg=url):
                self.run_resolve(url, {})
        embed = f'https://streamtape.com/e/{VID}'
        with self.assertRaises(ValueError):
            self.run_resolve(embed, {embed: (embed, 'x' * (st.MAX_PAGE_BYTES + 1))})
        with self.assertRaises(ValueError):
            self.run_resolve(embed, {embed: (f'https://evil.example/e/{VID}', page())})
        with self.assertRaises(ValueError):   # Seite ohne Skriptadresse: kein weiterer Versuch
            self.run_resolve(embed, {embed: (embed, page(script='var x = 2;'))})

    def test_redirect_to_other_mirror_is_followed_once(self):
        first, second = f'https://streamtape.com/e/{VID}', f'https://streamtape.to/e/{VID}'
        result, requests = self.run_resolve(first, {first: (second, '<html>kein Skript</html>'), second: (second, page())})
        self.assertEqual(result['referer'], 'https://streamtape.to/')
        self.assertEqual([r[0] for r in requests], [first, second])

    def test_redirect_handler_only_allows_listed_https_hosts(self):
        with self.assertRaises(ValueError):
            st.Redirect(HOSTS).redirect_request(None, None, 302, 'Found', {}, f'https://evil.example/e/{VID}')


class Answer:
    """Antwort von get_video ohne Weiterleitung: 200 oder HTTPError mit Location."""
    def __init__(self, code, location=None):
        self.code, self.location, self.requests = code, location, []

    def open(self, req, timeout=None):
        self.requests.append((req.full_url, dict(req.header_items()), timeout))
        if self.code == 200:
            outer = self
            class Response:
                status = 200
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    return False
                def read(self, n=-1):
                    raise AssertionError('Videodaten duerfen nicht gelesen werden')
            return Response()
        headers = {'Location': self.location} if self.location else {}
        raise urllib.error.HTTPError(req.full_url, self.code, 'x', headers, None)


class TestVideoTarget(unittest.TestCase):
    """Sicherheitsluecke vermeiden: das Ziel der get_video-Weiterleitung wird selbst gelesen und geprueft."""
    def target(self, answer, check_host=lambda host: None):
        return st.video_target(answer, SIGNED, 'https://streamtape.com/', check_host=check_host)

    def test_redirect_target_is_returned_and_checked(self):
        checked, answer = [], Answer(302, CDN)
        self.assertEqual(self.target(answer, checked.append), CDN)
        self.assertEqual(checked, ['abc123.tapecontent.net'])
        (url, headers, timeout), = answer.requests
        self.assertEqual((url, headers.get('Referer'), timeout), (SIGNED, 'https://streamtape.com/', 20))
        self.assertNotIn('Cookie', headers)
        self.assertEqual(self.target(Answer(200)), SIGNED)   # liefert direkt: Body wird nicht gelesen

    def test_local_http_and_missing_targets_are_refused(self):
        def public(host):
            if host in ('127.0.0.1', 'localhost', 'router.fritz.box'):
                raise ValueError('privat')
        for answer in (Answer(302, 'https://127.0.0.1/x.mp4'), Answer(302, 'https://localhost:443/x.mp4'),
                       Answer(302, 'https://router.fritz.box/x'), Answer(302, 'http://cdn.example/x.mp4'),
                       Answer(302, 'https://cdn.example:8443/x.mp4'), Answer(302), Answer(403), Answer(404, CDN)):
            with self.assertRaises(ValueError, msg=(answer.code, answer.location)):
                self.target(answer, public)
        with self.assertRaises(ValueError):   # echte Pruefung (DNS) fuer Loopback
            st.video_target(Answer(302, 'https://127.0.0.1/x.mp4'), SIGNED, 'https://streamtape.com/')


class TestResolveItem(unittest.TestCase):
    def answer(self, **data):
        base = {'url': CDN, 'title': 'Ein.Freier.Film.mp4', 'referer': 'https://streamtape.com/'}
        base.update(data)
        return g.Result(0, json.dumps(base))

    def test_streamtape_link_uses_only_the_streamtape_resolver(self):
        runner, net = ScriptedRunner([self.answer()]), RecordingNet()
        item = g.resolve_item(f'https://streamtape.com/e/{VID}', None, CONFIG, runner, net, Path('.'), '1.1.1.1')
        (argv, stdin), = runner.calls
        self.assertTrue(str(argv[2]).endswith('streamtape_resolver.py'))
        self.assertEqual(argv[3], f'https://streamtape.com/e/{VID}')
        self.assertEqual(json.loads(argv[4]), CONFIG['streamtape_hosts'])
        self.assertEqual(net.calls, [])
        self.assertEqual((item.name, item.referer, item.voe, item.info), ('Ein.Freier.Film', 'https://streamtape.com/', False, None))
        self.assertEqual(item.media_hosts, {'abc123.tapecontent.net'})   # echter Videoserver
        self.assertNotIn('voe', ' '.join(map(str, argv)))   # VOE erfaehrt nichts

    def test_failures_and_invalid_output_are_refused(self):
        with self.assertRaises(g.Failure) as caught:
            g.resolve_item(f'https://streamtape.to/v/{VID}', None, CONFIG, ScriptedRunner([g.Result(4, '', 'x')]),
                           RecordingNet(), Path('.'), None)
        self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'STREAMTAPE_RESOLUTION_FAILED'))
        for bad in (self.answer(url=CDN.replace('https:', 'http:')), self.answer(url='kein link'),
                    self.answer(referer='https://evil.example/'), self.answer(referer='https://streamtape.com/?x=1'),
                    self.answer(referer=f'https://streamtape.com/e/{VID}'), g.Result(0, 'kein json')):
            with self.assertRaises(g.Failure) as caught:
                g.resolve_item(f'https://streamtape.com/e/{VID}', None, CONFIG, ScriptedRunner([bad]), RecordingNet(), Path('.'), None)
            self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'STREAMTAPE_RESOLUTION_INVALID'))

    def test_mixdrop_still_goes_to_mixdrop(self):
        mixdrop = g.Result(0, json.dumps({'url': 'https://s.mxcontent.net/a.mp4', 'title': 'T', 'referer': 'https://mixdrop.co/'}))
        runner = ScriptedRunner([mixdrop])
        g.resolve_item('https://mixdrop.co/e/abc', None, CONFIG, runner, RecordingNet(), Path('.'), None)
        self.assertTrue(str(runner.calls[0][0][2]).endswith('mixdrop_resolver.py'))


class TestConfig(unittest.TestCase):
    def test_streamtape_hosts_optional_and_validated(self):
        def without(text):
            return '\n'.join(l for l in text.splitlines() if not l.startswith('streamtape_hosts'))
        old = g.load_config(write_config(self, without))
        self.assertEqual(old['streamtape_hosts'], list(g.STREAMTAPE_HOSTS))
        self.assertEqual(CONFIG['streamtape_hosts'], list(g.STREAMTAPE_HOSTS))
        for change in (lambda t: t.replace('streamtape_hosts = [', 'streamtape_hosts = [1, '),
                       lambda t: re.sub(r'(?m)^streamtape_hosts = \[.*\]$', 'streamtape_hosts = []', t)):
            with self.assertRaises(g.Failure) as caught:
                g.load_config(write_config(self, change))
            self.assertEqual(caught.exception.ident, 'CONFIG_INVALID')


if __name__ == '__main__':
    unittest.main()
