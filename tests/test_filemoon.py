"""Filemoon: Baustein, Sitzungs-Cookie nur fuer Filemoon, nur im Speicher, nur per stdin an yt-dlp (ohne Netz)."""
import http.server
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import grab as g
import filemoon_resolver as fm
from helpers import RecordingNet, ScriptedRunner, write_config

CONFIG = g.load_config(Path(g.__file__).with_name('config.default.toml'))
HOSTS = ['filemoon.sx', 'filemoon.org']
HLS = 'https://filemoon.org/hls/abc/master.m3u8?t=geheim'
COOKIE = 'fmsess=Geheim123; lang=de'


def page(media=HLS, title='Ein.Freier.Film.mp4 - Filemoon'):
    return f'<html><head><title>{title}</title></head><body><div id="player" data-hls-url="{media}"></div></body></html>'


class Headers:
    def __init__(self, cookies):
        self.cookies = cookies

    def get_all(self, name):
        return list(self.cookies) if name == 'Set-Cookie' else None


class Response:
    def __init__(self, url, body, cookies):
        self.url, self.body, self.headers = url, body.encode('utf-8'), Headers(cookies)

    def read(self, n=-1):
        return self.body if n < 0 else self.body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Opener:
    def __init__(self, pages):
        self.pages, self.requests = pages, []

    def open(self, req, timeout=None):
        self.requests.append((req.full_url, dict(req.header_items()), timeout))
        return Response(*self.pages[req.full_url])


class TestCookieScope(unittest.TestCase):
    def test_parse_set_cookie(self):
        self.assertEqual(fm.parse_set_cookie('fmsess=abc; Path=/; HttpOnly; Secure; Max-Age=99999', 'filemoon.org'),
                         ('fmsess', 'abc', 'filemoon.org', '/'))
        self.assertEqual(fm.parse_set_cookie('a=b; Domain=.filemoon.org', 'www.filemoon.org'), ('a', 'b', '.filemoon.org', '/'))
        for bad in ('a=b; Domain=evil.example', 'a=b; Domain=org', 'ohne-gleich', 'a="b"', 'a=b c', 'a=b\\c', 'a b=c'):
            self.assertIsNone(fm.parse_set_cookie(bad, 'filemoon.org'), bad)

    def test_only_cookies_a_browser_would_send(self):
        cookies = ['fmsess=Geheim123; Path=/', 'lang=de', 'sub=1; Domain=filemoon.org', 'pfad=1; Path=/anders']
        self.assertEqual(fm.cookie_for(HLS, cookies, 'filemoon.org'), 'fmsess=Geheim123; lang=de; sub=1')
        # Videoliste auf einem anderen Host: host-only-Cookies nicht, Domain-Cookie nur fuer Subdomains
        self.assertEqual(fm.cookie_for('https://cdn.filemoon.org/a.m3u8', cookies, 'filemoon.org'), 'sub=1')
        self.assertIsNone(fm.cookie_for('https://cdn.example/a.m3u8', cookies, 'filemoon.org'))
        self.assertIsNone(fm.cookie_for(HLS, [], 'filemoon.org'))
        self.assertIsNone(fm.cookie_for(HLS, ['leer='], 'filemoon.org'))


class TestResolve(unittest.TestCase):
    def run_resolve(self, url, pages):
        opener = Opener(pages)
        with patch.object(fm.urllib.request, 'build_opener', lambda *handlers: opener):
            return fm.resolve(url, HOSTS), opener.requests

    def test_embed_page_media_title_and_scoped_cookie(self):
        embed = 'https://filemoon.org/e/abc123/embed'
        result, requests = self.run_resolve('https://filemoon.org/e/abc123', {embed: (embed, page(), ['fmsess=Geheim123', 'lang=de'])})
        self.assertEqual(result, {'title': 'Ein.Freier.Film.mp4', 'url': HLS, 'referer': 'https://filemoon.org/', 'cookie': COOKIE})
        (url, headers, timeout), = requests
        self.assertEqual((url, headers.get('Referer'), timeout), (embed, 'https://filemoon.org/', 20))
        self.assertNotIn('Cookie', headers)   # an die Seite selbst wird nie ein Cookie geschickt

    def test_old_jwplayer_pages_and_refusals(self):
        embed = 'https://filemoon.sx/e/abc123/embed'
        old = '<html><script>jwplayer("v").setup({sources:[{file:"https://cdn.example/a/master.m3u8"}]});</script></html>'
        result, _ = self.run_resolve('https://filemoon.sx/e/abc123', {embed: (embed, old, ['fmsess=x'])})
        self.assertEqual((result['url'], result['cookie']), ('https://cdn.example/a/master.m3u8', None))   # fremder Host: kein Cookie
        for url in ('https://evil.example/e/abc', 'http://filemoon.sx/e/abc', 'https://filemoon.sx/abc'):
            with self.assertRaises(ValueError, msg=url):
                self.run_resolve(url, {})
        with self.assertRaises(ValueError):
            self.run_resolve('https://filemoon.sx/e/abc123', {embed: (embed, page('http://filemoon.sx/a.m3u8'), [])})
        with self.assertRaises(ValueError):
            self.run_resolve('https://filemoon.sx/e/abc123', {embed: ('https://evil.example/x', page(), [])})
        with self.assertRaises(ValueError):
            self.run_resolve('https://filemoon.sx/e/abc123', {embed: (embed, '<html>Captcha</html>', ['a=b'])})




PLAYER_HLS = 'https://cdn7.example-hls.net/hls2/01/abc/master.m3u8?t=geheim&e=9'


def player_page(script, title='Ein.Freier.Film.mp4'):
    return f'<html><head><title>Watch {title}</title></head><body><script>var x = 1;</script><script>{script}</script></body></html>'


def jwsetup(media=PLAYER_HLS):
    return 'jwplayer("vplayer").setup({sources:[{file:"' + media + '"}],image:"https://img.example/a.jpg",' \
           'tracks:[{file:"https://img.example/a.vtt",kind:"captions"}]});'



class TestOldPlayerPages(unittest.TestCase):
    """Aeltere Filemoon-Seiten mit JW Player: Adresse als Text lesen (auch verpackt), nur HTTPS-Videoadressen."""
    def test_plain_and_packed_sources(self):
        self.assertEqual(fm.pick_media(fm.page_text(player_page(jwsetup())), 'https://filemoon.sx/e/ab12/embed'), PLAYER_HLS)
        media = 'https://cdn.example-hls.net/hls/abc/master.m3u8?t=x9'
        script = ("eval(function(p,a,c,k,e,d){while(c--)if(k[c])p=p.replace(new RegExp('\\\\b'+c.toString(a)+'\\\\b','g'),k[c]);"
                  "return p}('0(\"v\").1({2:[{3:\"" + media + "\"}]});',36,4,'jwplayer|setup|sources|file'.split('|'),0,{}))")
        text = fm.page_text(player_page(script))
        self.assertIn('sources:[{file:"' + media, text)   # nur als Text entpackt
        self.assertEqual(fm.pick_media(text, 'https://filemoon.sx/e/ab12/embed'), media)

    def test_links_prefer_hls4_and_join_relative(self):
        script = 'var links={"hls2":"https://cdn.example/hls2/m.m3u8","hls4":"\\/stream\\/abc\\/master.m3u8?x=1"};' + jwsetup()
        self.assertEqual(fm.pick_media(fm.page_text(player_page(script)), 'https://filemoon.sx/e/ab12/embed'),
                         'https://filemoon.sx/stream/abc/master.m3u8?x=1')

    def test_only_https_video_addresses(self):
        for media in ('http://cdn.example/a.m3u8', 'https://cdn.example:8443/a.m3u8', 'https://cdn.example/a.vtt',
                      'https://cdn.example/a.mpd', 'javascript:alert(1)'):
            self.assertIsNone(fm.pick_media(player_page(jwsetup(media)), 'https://filemoon.sx/e/ab12/embed'), media)
        self.assertIsNone(fm.pick_media(player_page('var harmlos = 1;'), 'https://filemoon.sx/e/ab12/embed'))
        self.assertEqual(fm.pick_media(player_page(jwsetup('https://cdn.example/v/a.mp4')), 'https://filemoon.sx/e/ab12/embed'),
                         'https://cdn.example/v/a.mp4')


def answer(**data):
    base = {'url': HLS, 'title': 'Ein.Freier.Film.mp4', 'referer': 'https://filemoon.org/', 'cookie': COOKIE}
    base.update(data)
    return g.Result(0, json.dumps(base))


class TestOnlyFilemoonGetsTheCookie(unittest.TestCase):
    def test_filemoon_item_carries_cookie_but_never_shows_it(self):
        runner = ScriptedRunner([answer()])
        item = g.resolve_item('https://filemoon.org/e/abc123', None, CONFIG, runner, RecordingNet(), Path('.'), None)
        (argv, stdin), = runner.calls
        self.assertTrue(str(argv[2]).endswith('filemoon_resolver.py'))
        self.assertEqual(item.cookie, COOKIE)
        self.assertNotIn('Geheim', repr(item))
        self.assertEqual(item.media_hosts, {'filemoon.org'})

    def test_cookie_refused_for_foreign_media_or_bad_syntax(self):
        for bad in (answer(url='https://cdn.example/a.m3u8'), answer(cookie='a="b"'), answer(cookie='a=b;c=d'),
                    answer(cookie='x' * 5000), answer(cookie=7)):
            with self.assertRaises(g.Failure) as caught:
                g.resolve_item('https://filemoon.org/e/abc', None, CONFIG, ScriptedRunner([bad]), RecordingNet(), Path('.'), None)
            self.assertEqual(caught.exception.ident, 'FILEMOON_RESOLUTION_INVALID')
        item = g.resolve_item('https://filemoon.org/e/abc', None, CONFIG, ScriptedRunner([answer(cookie=None)]),
                              RecordingNet(), Path('.'), None)
        self.assertIsNone(item.cookie)

    def test_other_resolvers_can_never_pass_a_cookie(self):
        """Liefert ein anderer Baustein (oder ein manipulierter Prozess) ein Cookie, wird es verworfen."""
        links = {'https://mixdrop.co/e/abc': 'https://mixdrop.co/', 'https://dood.to/e/abc': 'https://dood.to/e/abc',
                 'https://streamtape.com/e/abc': 'https://streamtape.com/'}
        for link, referer in links.items():
            out = g.Result(0, json.dumps({'url': 'https://cdn.example/a.m3u8', 'referer': referer, 'cookie': COOKIE}))
            item = g.resolve_item(link, None, CONFIG, ScriptedRunner([out]), RecordingNet(), Path('.'), None)
            self.assertIsNone(item.cookie, link)
        self.assertEqual([k for k, run in g.HOST_RESOLVERS if run is g.run_filemoon_resolver], ['filemoon_hosts'])


PLAYLIST = g.Result(0, 'HTTP/1.1 200 OK\r\n\r\n#EXTM3U\n#EXTINF:4,\nseg0.ts\n')


class TestTransfer(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        # Keine echte DNS-Abfrage im Test (check_media_hosts/check_hls vor jedem Versuch).
        self.enterContext(patch.object(g, 'public_host', lambda h: ['93.184.216.34']))

    @staticmethod
    def ytdlp_calls(runner):
        return [(argv, stdin) for argv, stdin in runner.calls if not str(argv[0]).lower().endswith(('curl', 'curl.exe'))]

    def succeed(self, argv, kw):
        raw = self.work / 'raw.mp4'
        raw.write_bytes(b'video')
        (self.work / 'result-path.txt').write_text(str(raw), encoding='utf-8')
        return g.Result(0, '')

    def test_cookie_only_via_stdin_never_argv_or_disk_and_dropped_after(self):
        item = g.Item(name='x', referer='https://filemoon.org/', media=HLS, cookie=COOKIE)
        runner = ScriptedRunner([PLAYLIST, self.succeed])
        g.transfer(item, CONFIG, runner, RecordingNet(), self.work, None)
        (argv, stdin), = self.ytdlp_calls(runner)
        self.assertEqual(stdin, f'--add-headers "Cookie:{COOKIE}"\n{HLS!r}\n')
        for call_argv, _ in runner.calls:
            self.assertNotIn('Geheim', ' '.join(map(str, call_argv)))
        self.assertNotIn('Geheim', ' '.join(map(str, argv)))
        i = argv.index('--config-locations')
        self.assertEqual(argv[i + 1], '-')
        self.assertLess(argv.index('--ignore-config'), i)
        locations = [k for k, v in enumerate(argv) if v == '--ffmpeg-location']
        self.assertEqual(len(locations), 2)                      # ydl_options und die Sperre danach (die gilt)
        self.assertFalse(Path(argv[locations[-1] + 1]).exists())  # kein ffmpeg fuer Downloads mit Cookie
        for path in self.work.rglob('*'):
            self.assertNotIn(b'Geheim', path.read_bytes(), path.name)
        self.assertIsNone(item.cookie)   # sofort verworfen

    def test_retry_also_uses_stdin_and_cookie_dropped_after_failure(self):
        item = g.Item(name='x', referer='https://filemoon.org/', media=HLS, cookie=COOKIE)
        runner = ScriptedRunner([PLAYLIST, g.Result(1, ''), PLAYLIST, g.Result(1, '')])
        with self.assertRaises(g.Failure):
            g.transfer(item, CONFIG, runner, RecordingNet(), self.work, None)
        self.assertEqual([stdin for argv, stdin in self.ytdlp_calls(runner)], [f'--add-headers "Cookie:{COOKIE}"\n{HLS!r}\n'] * 2)
        self.assertIsNone(item.cookie)

    def test_playlist_check_sends_cookie_only_to_media_host_via_stdin(self):
        # Die HLS-Pruefung (curl) braucht die Playlist wie yt-dlp: Cookie nur an den Host der Videoadresse,
        # nur ueber die Standardeingabe; Varianten auf anderen Hosts bekommen es nicht.
        master = g.Result(0, 'HTTP/1.1 200 OK\r\n\r\n#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\n'
                             'https://cdn.example/v/index.m3u8\n')
        item = g.Item(name='x', referer='https://filemoon.org/', media=HLS, cookie=COOKIE)
        runner = ScriptedRunner([master, PLAYLIST, self.succeed])
        g.transfer(item, CONFIG, runner, RecordingNet(), self.work, None)
        (first_argv, first), (second_argv, second) = runner.calls[:2]
        self.assertIn(f'header = "Cookie: {COOKIE}"', first)
        self.assertNotIn('Geheim', second)
        self.assertNotIn('Geheim', ' '.join(map(str, first_argv + second_argv)))
        self.assertIsNone(item.cookie)

    def test_without_cookie_url_only_via_stdin(self):
        item = g.Item(name='x', referer='https://mixdrop.co/', media='https://cdn.example/a.mp4?sig=geheim')
        runner = ScriptedRunner([self.succeed])
        g.transfer(item, CONFIG, runner, RecordingNet(), self.work, None)
        (argv, stdin), = runner.calls
        self.assertEqual(stdin, "'https://cdn.example/a.mp4?sig=geheim'\n")
        self.assertNotIn('sig=geheim', ' '.join(map(str, argv)))
        self.assertNotIn('--', argv)
        self.assertIn('--config-locations', argv)

    def test_cookie_for_foreign_media_is_refused_before_any_transfer(self):
        for item in (g.Item(name='x', referer='https://filemoon.org/', media='https://cdn.example/a.m3u8', cookie=COOKIE),
                     g.Item(name='x', referer='https://filemoon.org/', media=HLS, cookie='a="b"'),
                     g.Item(name='x', referer='https://filemoon.org/', info={'url': HLS}, cookie=COOKIE)):
            runner = ScriptedRunner([])
            with self.assertRaises(g.Failure) as caught:
                g.transfer(item, CONFIG, runner, RecordingNet(), self.work, None)
            self.assertEqual(caught.exception.ident, 'COOKIE_SCOPE_INVALID')
            self.assertEqual(runner.calls, [])
            self.assertIsNone(item.cookie)


def ytdlp_available():
    """Nur das yt-dlp in der Version aus requirements.lock (wie es setup.ps1 einrichtet); andere werden uebersprungen."""
    import re
    lock = Path(g.__file__).with_name('requirements.lock').read_text(encoding='utf-8')
    m = re.search(r'(?im)^yt-dlp==([0-9.]+)', lock)
    try:
        r = subprocess.run(g.YDL + ['--version'], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return False
    return bool(m) and r.returncode == 0 and r.stdout.strip() == m.group(1)


@unittest.skipUnless(ytdlp_available(), 'yt_dlp in der Version aus requirements.lock fehlt (python/python.exe aus setup.ps1 verwenden)')
class TestRealYtDlpScope(unittest.TestCase):
    """Echtes yt-dlp mit genau den Schaltern aus transfer: Cookie kommt nur beim Host der Videoliste an,
    nicht beim Segment-Host und nicht bei einer Weiterleitung auf einen anderen Host."""

    def serve(self, host, routes, seen):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((host, self.path.split('?')[0], self.headers.get('Cookie')))
                status, headers, body = routes(self.path.split('?')[0])
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        server = http.server.ThreadingHTTPServer((host, 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def test_cookie_reaches_only_playlist_host(self):
        try:
            seen = []
            seg = b'\x47' + b'\x00' * 187   # ein TS-Paket
            other = self.serve('127.0.0.2', lambda path: (200, {'Content-Type': 'video/mp2t'}, seg * 50), seen)
        except OSError:
            self.skipTest('127.0.0.2 nicht verfuegbar')
        playlist = ('#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:2\n#EXT-X-MEDIA-SEQUENCE:0\n'
                    f'#EXTINF:2.0,\nhttp://127.0.0.2:{other}/seg0.ts\n#EXTINF:2.0,\n/weiter.ts\n#EXT-X-ENDLIST\n').encode()

        def main(path):
            if path == '/weiter.ts':
                return 302, {'Location': f'http://127.0.0.2:{other}/seg1.ts'}, b''
            return 200, {'Content-Type': 'application/vnd.apple.mpegurl'}, playlist
        port = self.serve('127.0.0.1', main, seen)
        media = f'http://127.0.0.1:{port}/hls/master.m3u8'
        config = dict(CONFIG, filemoon_hosts=['127.0.0.1'])
        calls = []

        class Runner:
            def run(self, argv, **kw):
                calls.append(argv)
                r = subprocess.run(list(map(str, argv)), input=kw.get('input_text'), capture_output=True, text=True,
                                   timeout=120, cwd=kw.get('cwd'))
                return g.Result(r.returncode, r.stdout, r.stderr)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        item = g.Item(name='x', referer=f'http://127.0.0.1:{port}/', media=media, cookie=COOKIE)
        # Lokale Testserver: Host- und HLS-Pruefung (verweigern 127.0.0.x zu Recht) wie in test_local_media aus.
        with patch.object(g, 'FFMPEG', sys.executable), patch.object(g, 'check_media_hosts', lambda item: None), \
                patch.object(g, 'check_hls', lambda *args: None):
            raw = g.transfer(item, config, Runner(), RecordingNet(), Path(directory.name), None)
        self.assertGreater(raw.stat().st_size, 0)
        playlist_cookies = {c for h, p, c in seen if h == '127.0.0.1'}
        foreign_cookies = {c for h, p, c in seen if h == '127.0.0.2'}
        self.assertEqual(playlist_cookies, {COOKIE})
        self.assertEqual(foreign_cookies, {None}, seen)
        self.assertTrue(any(p == '/seg1.ts' for h, p, c in seen))   # Weiterleitung wurde befolgt - ohne Cookie
        self.assertNotIn('Geheim', ' '.join(map(str, calls[0])))


@unittest.skipUnless(ytdlp_available(), 'yt_dlp in der Version aus requirements.lock fehlt (python/python.exe aus setup.ps1 verwenden)')
class TestRealYtDlpEncrypted(TestRealYtDlpScope):
    """AES-128-HLS: ohne pycryptodomex gaebe yt-dlp an ffmpeg ab (Cookie in dessen Befehlszeile). Mit Cookie
    sperrt transfer ffmpeg aus; yt-dlp entschluesselt selbst, der Schluessel-Host ohne Filemoon-Cookie."""

    def test_cookie_reaches_only_playlist_host(self):
        pass   # schon in der Basisklasse

    def test_encrypted_stream_never_goes_to_ffmpeg(self):
        import shutil
        from yt_dlp.aes import aes_cbc_encrypt_bytes
        ffmpeg = shutil.which('ffmpeg') if not Path(g.FFMPEG).is_file() else g.FFMPEG
        if not ffmpeg:
            self.skipTest('ffmpeg fehlt - ohne ffmpeg wuerde yt-dlp ohnehin nicht abgeben')
        key, iv = bytes(range(16)), bytes(16)
        plain = (b'\x47' + b'\x00' * 187) * 50
        seen = []
        try:
            other = self.serve('127.0.0.2', lambda path: (200, {}, key if path == '/key' else aes_cbc_encrypt_bytes(plain, key, iv)), seen)
        except OSError:
            self.skipTest('127.0.0.2 nicht verfuegbar')
        playlist = ('#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:2\n#EXT-X-MEDIA-SEQUENCE:0\n'
                    f'#EXT-X-KEY:METHOD=AES-128,URI="http://127.0.0.2:{other}/key",IV=0x{iv.hex()}\n'
                    f'#EXTINF:2.0,\nhttp://127.0.0.2:{other}/seg0.ts\n#EXT-X-ENDLIST\n').encode()
        port = self.serve('127.0.0.1', lambda path: (200, {'Content-Type': 'application/vnd.apple.mpegurl'}, playlist), seen)
        outputs = []

        class Runner:
            def run(self, argv, **kw):
                r = subprocess.run(list(map(str, argv)), input=kw.get('input_text'), capture_output=True, text=True,
                                   timeout=120, cwd=kw.get('cwd'))
                outputs.append(r.stdout + r.stderr)
                return g.Result(r.returncode, r.stdout, r.stderr)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        item = g.Item(name='x', referer=f'http://127.0.0.1:{port}/', media=f'http://127.0.0.1:{port}/m.m3u8', cookie=COOKIE)
        config = dict(CONFIG, filemoon_hosts=['127.0.0.1'])
        # Lokale Testserver: Host- und HLS-Pruefung (verweigern 127.0.0.x zu Recht) wie in test_local_media aus.
        with patch.object(g, 'FFMPEG', ffmpeg), patch.object(g, 'check_media_hosts', lambda item: None), \
                patch.object(g, 'check_hls', lambda *args: None):
            raw = g.transfer(item, config, Runner(), RecordingNet(), Path(directory.name), None)
        text = '\n'.join(outputs)
        self.assertNotIn('delegated to ffmpeg', text)
        self.assertIn('decryption will be performed natively', text)
        self.assertEqual(raw.read_bytes(), plain)                      # korrekt selbst entschluesselt
        self.assertEqual({c for h, p, c in seen if h == '127.0.0.1'}, {COOKIE})
        self.assertEqual({c for h, p, c in seen if h == '127.0.0.2'}, {None})   # Schluessel/Segment ohne Cookie
        self.assertNotIn('Geheim', text)


class TestConfig(unittest.TestCase):
    def test_filemoon_hosts_optional_and_validated(self):
        old = g.load_config(write_config(self, lambda t: '\n'.join(l for l in t.splitlines() if not l.startswith('filemoon_hosts'))))
        self.assertEqual(old['filemoon_hosts'], ['filemoon.sx', 'filemoon.to', 'filemoon.org'])
        with self.assertRaises(g.Failure):
            g.load_config(write_config(self, lambda t: t.replace('filemoon_hosts = ["filemoon.sx", "filemoon.to", "filemoon.org"]', 'filemoon_hosts = []')))


if __name__ == '__main__':
    unittest.main()
