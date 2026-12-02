"""Paralleler VOE-Download (HTTP-Range) und sein Rueckfall auf yt-dlp - mit lokalem Server, ohne Internet."""
import contextlib
import http.client
import http.server
import io
import os
import shutil
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import grab as g
from helpers import RecordingNet, ScriptedRunner, capture_events, write_config

CONFIG = g.load_config(Path(g.__file__).with_name('config.default.toml'))
DATA = os.urandom(20 * 2**20 + 12345)   # kein Vielfaches der Stueckgroesse


class Server:
    """Lokaler Server. mode steuert Fehlerbilder; requests merkt sich (Pfad, Range, Referer, Cookie)."""

    def __init__(self, case, mode='ok', data=DATA):
        self.mode, self.data, self.requests, self.failed, self.healed = mode, data, [], set(), False
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *a):
                pass

            def do_GET(self):
                rng = self.headers.get('Range')
                outer.requests.append((self.path, rng, self.headers.get('Referer'), self.headers.get('Cookie')))
                status, headers, body = outer.answer(self.path, rng)
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        case.addCleanup(self.httpd.server_close)
        case.addCleanup(self.httpd.shutdown)
        self.url = f'http://127.0.0.1:{self.httpd.server_address[1]}/v.mp4'

    def answer(self, path, rng):
        size = len(self.data)
        if path == '/weiter':
            return 302, {'Location': '/v.mp4'}, b''
        if self.mode == 'no-range' or not rng:
            return 200, {}, self.data
        a, b = rng.split('=')[1].split('-')
        a, b = int(a), min(int(b) if b else size - 1, size - 1)
        body = self.data[a:b + 1]
        headers = {'Content-Range': f'bytes {a}-{b}/{size}', 'ETag': '"v1"', 'Accept-Ranges': 'bytes'}
        if a > 0 and self.mode == '403-once' and a not in self.failed:
            self.failed.add(a)
            return 403, {}, b''
        if a > 0 and self.mode == '403-always' and a == 4 * 2**20:
            return 403, {}, b''
        if self.mode in ('outage', 'no-validator', 'etag-after-outage') and not self.healed and a >= 12 * 2**20:
            return 403, {}, b''   # Leitung weg ab der Mitte, bis resume sie "wiederherstellt"
        if self.mode == 'no-validator':
            headers.pop('ETag')   # ohne ETag/Last-Modified ist "dieselbe Datei" nicht nachweisbar
        if self.mode == 'etag-after-outage' and self.healed:
            headers['ETag'] = '"v2"'
        if a > 0 and self.mode == 'short':
            body = body[:-10]   # Content-Length passt nicht zur angefragten Laenge
            headers['Content-Range'] = f'bytes {a}-{a + len(body) - 1}/{size}'
        if a > 0 and self.mode == 'etag-changes':
            headers['ETag'] = '"v2"'
        if a > 0 and self.mode == 'redirect-chunks':
            return 302, {'Location': 'https://192.168.1.1/v.mp4'}, b''
        return 206, headers, body


def allow_local(url):
    """Testersatz fuer public_https: lokale HTTP-Adresse zulassen, alles andere wie im Programm pruefen."""
    if not url.startswith('http://127.0.0.1:'):
        g.public_https(url)


class TestRangeDownload(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.target = Path(directory.name) / 'raw.mp4'

    def download(self, server, connections=8, **kw):
        return g.range_download(server.url, {'User-Agent': g.UA, 'Referer': g.VOE_REFERER}, self.target, connections,
                                timeout=60, check_url=allow_local, sleep=lambda s: None, **kw)

    def test_206_parallel_is_byte_identical_and_reports_progress(self):
        server = Server(self)
        seen = []
        self.assertEqual(self.download(server, progress=lambda d, s, r: seen.append((d, s))), len(DATA))
        self.assertEqual(self.target.read_bytes(), DATA)
        self.assertEqual(seen[-1], (len(DATA), len(DATA)))
        ranges = [r for p, r, ref, c in server.requests]
        self.assertEqual(ranges[0], 'bytes=0-0')                           # Vorabpruefung
        self.assertGreater(len(ranges), 8)                                  # in Stuecken
        self.assertEqual({ref for p, r, ref, c in server.requests}, {g.VOE_REFERER})
        self.assertEqual({c for p, r, ref, c in server.requests}, {None})   # nie ein Cookie

    def test_200_without_range_falls_back(self):
        with self.assertRaises(g.RangeUnavailable):
            self.download(Server(self, 'no-range'))

    def test_403_mid_download_is_retried(self):
        server = Server(self, '403-once')
        self.download(server)
        self.assertEqual(self.target.read_bytes(), DATA)
        self.assertTrue(server.failed)

    def test_persistent_403_gives_up(self):
        with self.assertRaises(g.RangeUnavailable) as caught:
            self.download(Server(self, '403-always'))
        self.assertIn('403', str(caught.exception))
        self.assertNotIn('127.0.0.1', str(caught.exception))   # keine Adresse in Meldungen

    def heal(self, server, rounds):
        def resume(round_no):
            rounds.append(round_no)
            server.healed = True
            return True
        return resume

    def test_outage_resumes_and_keeps_finished_pieces(self):
        server, rounds = Server(self, 'outage'), []
        self.assertEqual(self.download(server, resume=self.heal(server, rounds)), len(DATA))
        self.assertEqual(self.target.read_bytes(), DATA)
        self.assertEqual(rounds, [1])
        early = [r for p, r, ref, c in server.requests if r and r.startswith('bytes=0-') and r != 'bytes=0-0']
        self.assertEqual(len(early), 1)   # das erste Stueck wurde nicht erneut geladen
        self.assertEqual([r for p, r, ref, c in server.requests].count('bytes=0-0'), 2)   # erneute Vorabpruefung

    def test_outage_without_resume_gives_up_as_before(self):
        with self.assertRaises(g.RangeUnavailable):
            self.download(Server(self, 'outage'))

    def test_resume_refused_when_file_changed_or_unprovable(self):
        for mode in ('etag-after-outage', 'no-validator'):
            server, rounds = Server(self, mode), []
            with self.assertRaises(g.RangeUnavailable, msg=mode):
                self.download(server, resume=self.heal(server, rounds))
            self.assertEqual(rounds, [1] if mode == 'etag-after-outage' else [], mode)

    def test_resume_may_stop_and_failure_propagates(self):
        server = Server(self, 'outage')
        with self.assertRaises(g.RangeUnavailable):
            self.download(server, resume=lambda n: False)
        server = Server(self, 'outage')

        def vpn_gone(n):
            raise g.Failure(2, 'VPN_ADAPTER_MISSING', 'weg')
        with self.assertRaises(g.Failure):
            self.download(server, resume=vpn_gone)

    def test_wrong_length_and_changed_file_are_refused(self):
        for mode in ('short', 'etag-changes'):
            with self.assertRaises(g.RangeUnavailable, msg=mode):
                self.download(Server(self, mode))

    def test_redirects_are_checked_like_everywhere_else(self):
        with self.assertRaises(g.RangeUnavailable):   # Weiterleitung ins Heimnetz
            self.download(Server(self, 'redirect-chunks'))
        server = Server(self)
        checked = []

        def record(url):
            checked.append(url)
            allow_local(url)
        g.range_download(server.url.replace('/v.mp4', '/weiter'), {}, self.target, 4, timeout=60, check_url=record)
        self.assertEqual(self.target.read_bytes(), DATA)
        self.assertIn(server.url, checked)   # Ziel der Weiterleitung wurde geprueft

    def test_public_https_rules(self):
        for bad in ('http://example.com/a', 'https://example.com:8443/a', 'https://127.0.0.1/a', 'https://192.168.1.1/a'):
            with self.assertRaises(ValueError, msg=bad):
                g.public_https(bad)

    def test_small_files_stay_on_old_path(self):
        with self.assertRaises(g.RangeUnavailable):
            self.download(Server(self, data=DATA[:2**20]))

    def test_implausible_size_is_refused_before_creating_the_file(self):
        """Obergrenze: eine riesige Groessenangabe des Servers legt keine Datei an (Rueckfall auf yt-dlp)."""
        with patch.object(g, 'RANGE_MAX_SIZE', len(DATA) - 1), self.assertRaises(g.RangeUnavailable) as caught:
            self.download(Server(self))
        self.assertIn('unplausibel', str(caught.exception))
        self.assertFalse(self.target.exists())

    def test_too_little_free_space_is_refused_before_creating_the_file(self):
        low = shutil._ntuple_diskusage(10**12, 10**12 - len(DATA), len(DATA))   # Datei passt, Reserve nicht
        with patch.object(g.shutil, 'disk_usage', lambda p: low), self.assertRaises(g.RangeUnavailable) as caught:
            self.download(Server(self))
        self.assertIn('freier Speicher', str(caught.exception))
        self.assertFalse(self.target.exists())

    def test_http_client_errors_fall_back_instead_of_crashing(self):
        """IncompleteRead/BadStatusLine (http.client) in Vorabpruefung und Stueck -> geregelt RangeUnavailable."""
        size = 16 * 2**20

        class Response:
            status, url = 206, 'https://cdn.example/v.mp4'
            headers = {'Content-Range': f'bytes 0-0/{size}'}

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class Opener:
            def __init__(self, preflight_ok):
                self.preflight_ok, self.calls = preflight_ok, 0

            def open(self, req, timeout=None):
                self.calls += 1
                if self.preflight_ok and self.calls == 1:
                    return Response()
                raise http.client.IncompleteRead(b'') if self.preflight_ok else http.client.BadStatusLine('kaputt')

        for preflight_ok in (False, True):
            with patch.object(g.urllib.request, 'build_opener', lambda *h, o=Opener(preflight_ok): o), \
                    self.assertRaises(g.RangeUnavailable, msg=preflight_ok):
                g.range_download('https://cdn.example/v.mp4', {}, self.target, 4, timeout=60,
                                 check_url=lambda u: None, sleep=lambda s: None)


class TestTransferChoice(unittest.TestCase):
    """Wann transfer den parallelen Weg nimmt - und dass er sonst unveraendert ueber yt-dlp laeuft."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        # Keine echte DNS-Abfrage im Test; check_media_hosts laeuft auch vor dem parallelen Weg.
        self.checked = []
        self.enterContext(patch.object(g, 'public_host', lambda h: self.checked.append(h) or ['93.184.216.34']))

    def succeed(self, argv, kw):
        raw = self.work / 'raw.mkv'
        raw.write_bytes(b'video')
        (self.work / 'result-path.txt').write_text(str(raw), encoding='utf-8')
        return g.Result(0, '')

    def runner(self, answers, parallel):
        runner = ScriptedRunner(answers)
        runner.parallel_calls = []

        def download_ranges(url, headers, target, connections, *, timeout, resume=None):
            runner.parallel_calls.append((url, headers, target.name, connections))
            runner.resume = resume
            return parallel(target)
        runner.download_ranges = download_ranges
        return runner

    def ok(self, target):
        target.write_bytes(b'video')
        return target

    def test_voe_file_uses_parallel_download_with_check_right_before(self):
        item = g.Item(name='x', referer=g.VOE_REFERER, voe=True, media='https://cdn.voe.example/v.mp4?t=geheim')
        runner, net = self.runner([], self.ok), RecordingNet()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            raw = g.transfer(item, CONFIG, runner, net, self.work, '1.1.1.1')
        self.assertNotIn('Verbindungen', out.getvalue())   # keine Meldung fuer den Nutzer, nur schnellerer Download
        self.assertEqual(raw.name, 'raw.mp4')
        self.assertEqual(net.calls, ['IPv4 unmittelbar vor Transfer'])
        (url, headers, name, conns), = runner.parallel_calls
        self.assertEqual((headers, conns), ({'User-Agent': g.UA, 'Referer': g.VOE_REFERER}, CONFIG['voe_connections']))
        self.assertEqual(runner.calls, [])   # yt-dlp gar nicht gestartet
        self.assertEqual(self.checked, ['cdn.voe.example'])   # Videohost vor dem parallelen Weg geprueft

    def test_resume_repeats_the_checkpoint_before_continuing(self):
        item = g.Item(name='x', referer=g.VOE_REFERER, voe=True, media='https://cdn.voe.example/v.mp4?t=geheim')
        net = RecordingNet()
        answers = []

        def interrupted(target):
            answers.append(runner.resume(1))   # wie range_download nach einem Abbruch
            return self.ok(target)
        runner = self.runner([], interrupted)
        with patch.object(g, 'RANGE_RESUME_WAIT', 0), contextlib.redirect_stdout(io.StringIO()) as out:
            g.transfer(item, CONFIG, runner, net, self.work, '1.1.1.1')
        self.assertEqual(answers, [True])
        self.assertEqual(net.calls, ['IPv4 unmittelbar vor Transfer', 'IPv4 vor Fortsetzen'])
        self.assertEqual(self.checked, ['cdn.voe.example', 'cdn.voe.example'])   # Videohost erneut geprueft
        self.assertIn('Fortsetzen', out.getvalue())
        self.assertNotIn('geheim', out.getvalue())

    def test_failure_falls_back_to_yt_dlp_unchanged(self):
        def broken(target):
            target.write_bytes(b'teil')
            raise g.RangeUnavailable('Abbruch (HTTPError 403)')
        item = g.Item(name='x', referer=g.VOE_REFERER, voe=True, media='https://cdn.voe.example/v.mp4')
        runner, net = self.runner([self.succeed], broken), RecordingNet()
        raw = g.transfer(item, CONFIG, runner, net, self.work, '1.1.1.1')
        self.assertEqual(raw.name, 'raw.mkv')
        self.assertFalse((self.work / 'raw.mp4').exists())   # Teilstand entfernt
        self.assertEqual(net.calls, ['IPv4 unmittelbar vor Transfer', 'IPv4 unmittelbar vor Transfer'])
        self.assertEqual(len(runner.calls), 1)

    def test_other_cases_never_use_parallel_download(self):
        cases = [
            (g.Item(name='x', referer='https://mixdrop.co/', media='https://cdn.example/v.mp4'), CONFIG),   # kein VOE
            (g.Item(name='x', referer=g.VOE_REFERER, voe=True, media='https://cdn.voe.example/m.m3u8'), CONFIG),   # HLS
            (g.Item(name='x', referer=g.VOE_REFERER, voe=True, media='https://cdn.voe.example/v.mp4'), dict(CONFIG, voe_connections=0)),
            (g.Item(name='x', referer=g.VOE_REFERER, voe=True, info={'url': 'https://cdn.voe.example/v.mp4'}), CONFIG),
        ]
        playlist = g.Result(0, 'HTTP/1.1 200 OK\r\n\r\n#EXTM3U\n#EXTINF:4,\nseg0.ts\n')
        for item, config in cases:
            hls = item.media and item.media.endswith('.m3u8')
            runner = self.runner(([playlist] if hls else []) + [self.succeed], self.ok)   # HLS: erst check_hls (curl)
            g.transfer(item, config, runner, RecordingNet(), self.work, None)
            self.assertEqual(runner.parallel_calls, [], item)
            self.assertEqual(len(runner.calls), 2 if hls else 1)


class TestProgress(unittest.TestCase):
    def test_progress_line_is_understood_like_yt_dlp(self):
        line = g._progress_line(50 * 2**20, 200 * 2**20, 12.5 * 2**20)
        self.assertEqual(line, '[download]  25.0% of 200.00MiB at 12.50MiB/s ETA 00:12')
        m = g._PROGRESS.match(line)
        self.assertEqual((m.group('pct'), m.group('total'), m.group('speed'), m.group('eta')), ('25.0', '200.00MiB', '12.50MiB/s', '00:12'))
        self.assertIn('ETA Unknown', g._progress_line(0, 100, 0))


class TestRealRunner(unittest.TestCase):
    def test_runner_download_ranges_emits_progress_events_for_the_ui(self):
        server = Server(self)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        target = Path(directory.name) / 'raw.mp4'
        real = g.range_download

        def local(*args, **kw):
            return real(*args, check_url=allow_local, **kw)
        with patch.object(g, 'range_download', local), capture_events() as captured:
            self.assertEqual(g.Runner().download_ranges(server.url, {'Referer': g.VOE_REFERER}, target, 8, timeout=60), target)
        progress = [e for e in captured.events if e['type'] == 'progress']
        self.assertTrue(progress)
        self.assertEqual(progress[-1]['percent'], 100.0)
        self.assertNotIn('127.0.0.1', captured.output)   # keine Adresse in der Ausgabe
        self.assertEqual(target.read_bytes(), DATA)


class TestConfig(unittest.TestCase):
    def test_voe_connections_optional_and_validated(self):
        old = g.load_config(write_config(self, lambda t: '\n'.join(l for l in t.splitlines() if not l.startswith('voe_connections'))))
        self.assertEqual(old['voe_connections'], g.VOE_CONNECTIONS_DEFAULT)
        self.assertEqual((g.VOE_CONNECTIONS_DEFAULT, CONFIG['voe_connections']), (27, 27))
        for bad in ('-1', '129', '"8"', 'true', '1.5'):
            with self.assertRaises(g.Failure, msg=bad):
                g.load_config(write_config(self, lambda t: t.replace('voe_connections = 27', 'voe_connections = ' + bad)))
        self.assertEqual(g.load_config(write_config(self, lambda t: t.replace('voe_connections = 27', 'voe_connections = 0')))['voe_connections'], 0)


if __name__ == '__main__':
    unittest.main()
