"""HLS: Hosts aller Playlists/Segmente werden hinter dem Pruefpunkt, unmittelbar vor dem Transfer geprueft.

Offline mit Attrappen: ScriptedRunner liefert Playlists (curl --include), public_host ist ersetzt.
"""
import contextlib
import io
from pathlib import Path
import shlex
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import RecordingNet, ScriptedRunner, temp_dir
import grab as g

CONFIG = g.load_config(Path(g.__file__).with_name('config.default.toml'))
PRIVATE = {'192.168.1.10', '127.0.0.1', 'router.local'}
MASTER = 'https://cdn.example/hls/master.m3u8?sig=geheim'
REFERER = 'https://voe.sx/'
ADDR = '93.184.216.34'      # Attrappe fuer die gepruefte DNS-Antwort (public_host)


def ok(text, status='HTTP/1.1 200 OK'):
    return g.Result(0, status + '\r\nContent-Type: application/vnd.apple.mpegurl\r\n\r\n' + text)


def media_playlist(*uris):
    return '#EXTM3U\n#EXT-X-TARGETDURATION:4\n' + ''.join(f'#EXTINF:4.0,\n{u}\n' for u in uris) + '#EXT-X-ENDLIST\n'


def stdin_url(input_text):
    """Adresse aus der curl-Konfiguration auf der Standardeingabe (erste Zeile; danach die Bindung resolve)."""
    first = input_text.split('\n', 1)[0]
    assert first.startswith('url = "') and first.endswith('"')
    return first[len('url = "'):-1]


def stdin_resolve(input_text):
    """Bindung des Hostnamens an die gepruefte DNS-Antwort (curl --resolve) aus der Standardeingabe."""
    lines = [line for line in input_text.splitlines() if line.startswith('resolve = ')]
    assert len(lines) == 1, input_text
    return lines[0][len('resolve = "'):-1]


def transfer_ok(argv, kw):
    raw = kw['cwd'] / 'raw.mp4'
    raw.write_bytes(b'valid')
    (kw['cwd'] / 'result-path.txt').write_text(str(raw) + '\n', encoding='utf-8')
    return g.Result(0, '')


class HlsTest(unittest.TestCase):
    def setUp(self):
        self.checked = []

        def public(host):
            self.checked.append(host)
            if host in PRIVATE:
                raise ValueError('privat')
            return [ADDR]
        self.enterContext(patch.object(g, 'public_host', public))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.work = temp_dir(self)

    def item(self, media=MASTER):
        return {'voe': True, 'referer': REFERER, 'info': None, 'media': media}

    def check(self, answers, media=MASTER):
        runner = ScriptedRunner(answers)
        g.check_hls(self.item(media), g.hls_manifests(self.item(media)), runner, self.work)
        return runner

    def assertFails(self, ident, answers, media=MASTER):
        with self.assertRaises(g.Failure) as caught:
            self.check(answers, media)
        self.assertEqual((caught.exception.code, caught.exception.ident), (4, ident))
        self.assertNotIn('geheim', str(caught.exception))
        self.assertNotIn('://', str(caught.exception))

    def test_private_segment_host_fails_exit4_before_ytdlp(self):
        net = RecordingNet()
        seen = []

        def playlist(argv, kw):
            seen.append(list(net.calls))
            return ok(media_playlist('https://cdn.example/a.ts', 'https://192.168.1.10/b.ts'))
        runner = ScriptedRunner([playlist])
        with self.assertRaises(g.Failure) as caught:
            g.transfer(self.item(), CONFIG, runner, net, self.work, '1.1.1.1')
        self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'HLS_HOST_PRIVATE'))
        self.assertEqual(seen, [['IPv4 unmittelbar vor Transfer']])   # Playlist erst hinter dem Pruefpunkt
        self.assertEqual(len(runner.calls), 1)                         # yt-dlp nie gestartet
        self.assertEqual(Path(runner.calls[0][0][0]).name.lower(), Path(g.CURL).name.lower())

    def test_relative_uris_resolve_against_manifest(self):
        text = ('#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI="key.bin",IV=0x1\n#EXT-X-MAP:URI="init.mp4"\n'
                '#EXTINF:4,\nseg1.ts\n#EXTINF:4,\n../other/seg2.ts?x=1\n#EXTINF:4,\n/abs/seg3.ts\n'
                '#EXTINF:4,\n//cdn2.example/seg4.ts\n#EXTINF:4,\nhttps://cdn3.example/seg5.ts\n')
        children, others = g.parse_hls(text, MASTER)
        self.assertEqual(children, [])
        self.assertEqual(others, ['https://cdn.example/hls/key.bin', 'https://cdn.example/hls/init.mp4',
                                  'https://cdn.example/hls/seg1.ts', 'https://cdn.example/other/seg2.ts?x=1',
                                  'https://cdn.example/abs/seg3.ts', 'https://cdn2.example/seg4.ts',
                                  'https://cdn3.example/seg5.ts'])
        self.check([ok(text)])
        self.assertEqual(self.checked, ['cdn.example', 'cdn2.example', 'cdn3.example'])

    def test_full_transfer_succeeds_with_public_playlist(self):
        net = RecordingNet()
        runner = ScriptedRunner([ok(media_playlist('seg1.ts', 'seg2.ts')), transfer_ok])
        raw = g.transfer(self.item(), CONFIG, runner, net, self.work, '1.1.1.1')
        self.assertEqual(raw.name, 'raw.mp4')
        self.assertEqual(net.calls, ['IPv4 unmittelbar vor Transfer'])
        self.assertIn('--hls-prefer-native', runner.calls[1][0])

    def test_retry_checks_playlist_again(self):
        net = RecordingNet()
        runner = ScriptedRunner([ok(media_playlist('a.ts')), g.Result(1, '', 'HTTP 416'),
                                 ok(media_playlist('a.ts')), transfer_ok])
        g.transfer(self.item(), CONFIG, runner, net, self.work, '1.1.1.1')
        self.assertEqual(net.calls, ['IPv4 unmittelbar vor Transfer', 'IPv4 vor kompatiblem Retry'])
        self.assertEqual([stdin_url(c[1]) for c in (runner.calls[0], runner.calls[2])], [MASTER, MASTER])
        self.assertEqual([shlex.split(c[1])[-1] for c in (runner.calls[1], runner.calls[3])], [MASTER, MASTER])

    def test_url_only_on_stdin_and_curl_limits(self):
        runner = self.check([ok(media_playlist('a.ts'))])
        argv, input_text = runner.calls[0]
        self.assertEqual(stdin_url(input_text), MASTER)
        self.assertFalse(any('geheim' in str(a) or 'cdn.example' in str(a) for a in argv))
        self.assertEqual(argv[argv.index('--max-filesize') + 1], '1048576')
        self.assertEqual(argv[argv.index('--proto') + 1], '=https')
        self.assertEqual(argv[argv.index('--user-agent') + 1], g.UA)
        self.assertEqual(argv[argv.index('--referer') + 1], REFERER)
        self.assertIn('--max-time', argv)
        self.assertIn('--noproxy', argv)
        self.assertEqual(argv[-2:], ['--config', '-'])

    def test_master_follows_variants_one_level(self):
        master = ('#EXTM3U\n#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a",NAME="de",URI="audio/de.m3u8"\n'
                  '#EXT-X-STREAM-INF:BANDWIDTH=800000,AUDIO="a"\nlow/index.m3u8\n'
                  '#EXT-X-STREAM-INF:BANDWIDTH=2000000,AUDIO="a"\nhttps://cdn.example/hls/low/index.m3u8\n'
                  '#EXT-X-I-FRAME-STREAM-INF:BANDWIDTH=90000,URI="https://iframe.example/i.m3u8"\n')
        runner = self.check([ok(master), ok(media_playlist('https://audio.example/a1.aac')),
                             ok(media_playlist('s1.ts'))])
        self.assertEqual([stdin_url(c[1]) for c in runner.calls],
                         [MASTER, 'https://cdn.example/hls/audio/de.m3u8', 'https://cdn.example/hls/low/index.m3u8'])
        self.assertEqual(sorted(self.checked), ['audio.example', 'cdn.example', 'iframe.example'])

    def test_private_variant_host_not_fetched(self):
        master = '#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nhttps://127.0.0.1/v.m3u8\n'
        runner = ScriptedRunner([ok(master)])
        with self.assertRaises(g.Failure) as caught:
            g.check_hls(self.item(), [MASTER], runner, self.work)
        self.assertEqual(caught.exception.ident, 'HLS_HOST_PRIVATE')
        self.assertEqual(len(runner.calls), 1)

    def test_nested_master_too_deep(self):
        master = '#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nv.m3u8\n'
        self.assertFails('HLS_PLAYLIST_NESTED', [ok(master), ok(master.replace('v.m3u8', 'w.m3u8'))])

    def test_too_many_variants(self):
        master = '#EXTM3U\n' + ''.join(f'#EXT-X-STREAM-INF:BANDWIDTH={i}\nv{i}.m3u8\n' for i in range(11))
        self.assertFails('HLS_TOO_MANY_PLAYLISTS', [ok(master)])

    def test_too_many_hosts(self):
        self.assertFails('HLS_TOO_MANY_HOSTS', [ok(media_playlist(*[f'https://h{i}.example/s.ts' for i in range(20)]))])
        # 20 Hosts insgesamt (Manifest-Host + 19) sind erlaubt
        self.checked.clear()
        self.check([ok(media_playlist(*[f'https://h{i}.example/s.ts' for i in range(19)]))])
        self.assertEqual(len(self.checked), 20)

    def test_http_segment_and_other_schemes(self):
        self.assertFails('HLS_SEGMENT_NOT_HTTPS', [ok(media_playlist('http://cdn.example/a.ts'))])
        self.assertFails('HLS_URI_INVALID', [ok(media_playlist('data:video/mp2t;base64,AAAA'))])
        self.assertFails('HLS_URI_INVALID', [ok('#EXTM3U\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://key"\n')])
        self.assertFails('HLS_URI_INVALID', [ok('#EXTM3U\n#EXT-X-MAP:URI=file:///C:/x.mp4\n')])

    def test_http_manifest_refused_without_fetch(self):
        runner = ScriptedRunner([])
        with self.assertRaises(g.Failure) as caught:
            g.check_hls(self.item('http://cdn.example/x.m3u8'), ['http://cdn.example/x.m3u8'], runner, self.work)
        self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'HLS_PLAYLIST_NOT_HTTPS'))
        self.assertEqual(runner.calls, [])

    def test_unreadable_too_large_invalid(self):
        self.assertFails('HLS_PLAYLIST_UNREADABLE', [g.Result(22, '', 'HTTP 404')])
        self.assertFails('HLS_PLAYLIST_UNREADABLE', [g.Result(0, '', '', timed_out=True)])
        self.assertFails('HLS_PLAYLIST_TOO_LARGE', [g.Result(63, '')])
        self.assertFails('HLS_PLAYLIST_TOO_LARGE', [ok('#EXTM3U\n' + 'a' * (g.MAX_HLS_BYTES + 1))])
        self.assertFails('HLS_PLAYLIST_INVALID', [ok('<html>kein HLS</html>')])

    def test_redirects_checked_and_used_as_base(self):
        moved = g.Result(0, 'HTTP/1.1 302 Found\r\nLocation: https://cdn9.example/new/list.m3u8\r\n\r\n')
        runner = self.check([moved, ok(media_playlist('s.ts'))])
        self.assertEqual(stdin_url(runner.calls[1][1]), 'https://cdn9.example/new/list.m3u8')
        self.assertEqual(self.checked, ['cdn.example', 'cdn9.example'])
        to_private = g.Result(0, 'HTTP/1.1 302 Found\r\nLocation: https://router.local/x.m3u8\r\n\r\n')
        self.assertFails('HLS_HOST_PRIVATE', [to_private])

    def test_fetch_pinned_to_checked_address_each_hop(self):
        """DNS-Rebinding: curl loest nicht selbst neu auf, jeder Abruf/Schritt ist an die gepruefte Antwort gebunden."""
        answers = {'cdn.example': ['93.184.216.34', '2606:2800:220:1::1'], 'cdn9.example': ['151.101.1.1']}

        def public(host):
            self.checked.append(host)
            return answers[host]
        moved = g.Result(0, 'HTTP/1.1 302 Found\r\nLocation: https://cdn9.example:8443/new/list.m3u8\r\n\r\n')
        with patch.object(g, 'public_host', public):
            runner = self.check([moved, ok(media_playlist('s.ts'))])
        self.assertEqual(stdin_resolve(runner.calls[0][1]), 'cdn.example:443:93.184.216.34,[2606:2800:220:1::1]')
        self.assertEqual(stdin_resolve(runner.calls[1][1]), 'cdn9.example:8443:151.101.1.1')
        for argv, _ in runner.calls:
            self.assertFalse(any('cdn' in str(a) or '93.184' in str(a) for a in argv))   # nichts davon in der Kommandozeile
            self.assertNotIn('--resolve', argv)

    def test_fetch_refused_when_not_pinnable(self):
        for answer, media in ((None, MASTER), ([], MASTER), (['127.0.0.1'], MASTER),
                              ([ADDR], 'https://cdn.example./hls/master.m3u8')):
            with patch.object(g, 'public_host', lambda host, a=answer: a):
                runner = ScriptedRunner([])
                with self.assertRaises(g.Failure) as caught:
                    g.check_hls(self.item(media), [media], runner, self.work)
            self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'HLS_HOST_PIN_FAILED'))
            self.assertEqual(runner.calls, [])

    def test_media_hosts_rechecked_after_checkpoint_each_attempt(self):
        net = RecordingNet()
        order = []
        real = g.check_media_hosts

        def recheck(item):
            order.append(('media_hosts', list(net.calls)))
            return real(item)
        runner = ScriptedRunner([ok(media_playlist('a.ts')), g.Result(1, '', 'HTTP 416'),
                                 ok(media_playlist('a.ts')), transfer_ok])
        with patch.object(g, 'check_media_hosts', recheck):
            g.transfer(self.item(), CONFIG, runner, net, self.work, '1.1.1.1')
        self.assertEqual(order, [('media_hosts', ['IPv4 unmittelbar vor Transfer']),
                                 ('media_hosts', ['IPv4 unmittelbar vor Transfer', 'IPv4 vor kompatiblem Retry'])])
        # Private Videoquelle: Abbruch hinter dem Pruefpunkt, kein curl, kein yt-dlp
        net, runner = RecordingNet(), ScriptedRunner([])
        with self.assertRaises(g.Failure) as caught:
            g.transfer(self.item('https://router.local/v.mp4'), CONFIG, runner, net, self.work, '1.1.1.1')
        self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'MEDIA_HOST_PRIVATE'))
        self.assertEqual(net.calls, ['IPv4 unmittelbar vor Transfer'])
        self.assertEqual(runner.calls, [])

    def test_detection(self):
        self.assertEqual(g.hls_manifests(self.item()), [MASTER])
        self.assertEqual(g.hls_manifests(self.item('https://cdn.example/x.mp4')), [])
        info = {'url': 'https://cdn.example/v.mp4', 'protocol': 'https',
                'formats': [{'url': 'https://cdn.example/v.mp4', 'protocol': 'https'},
                            {'url': 'https://cdn.example/360.m3u8', 'manifest_url': 'https://cdn.example/m.m3u8',
                             'protocol': 'm3u8_native'},
                            {'url': 'https://cdn.example/720.m3u8', 'manifest_url': 'https://cdn.example/m.m3u8',
                             'protocol': 'm3u8'}]}
        item = {'voe': False, 'referer': 'https://site.example/', 'media': None, 'info': info}
        self.assertEqual(g.hls_manifests(item), ['https://cdn.example/360.m3u8', 'https://cdn.example/m.m3u8',
                                                 'https://cdn.example/720.m3u8'])
        many = dict(info, formats=[{'url': f'https://cdn.example/{i}.m3u8', 'protocol': 'm3u8'} for i in range(11)])
        with self.assertRaises(g.Failure) as caught:
            g.hls_manifests(dict(item, info=many))
        self.assertEqual(caught.exception.ident, 'HLS_TOO_MANY_PLAYLISTS')
        # Ausgewaehlte Formate (z. B. YouTube: bestes Video + Audio direkt per HTTPS) begrenzen die
        # Pruefung auf die tatsaechlich gewaehlten Formate; ungenutzte HLS-Alternativen zaehlen nicht.
        selected = dict(info, requested_formats=[
            {'url': 'https://cdn.example/v.mp4', 'protocol': 'https'},
            {'url': 'https://cdn.example/a.m4a', 'protocol': 'https'}])
        self.assertEqual(g.hls_manifests(dict(item, info=selected)), [])
        selected_hls = dict(info, requested_formats=[
            {'url': 'https://cdn.example/v.mp4', 'protocol': 'https'},
            {'url': 'https://cdn.example/a.m3u8', 'protocol': 'm3u8_native'}])
        self.assertEqual(g.hls_manifests(dict(item, info=selected_hls)), ['https://cdn.example/a.m3u8'])

    def test_info_item_checked_before_ytdlp_and_info_released(self):
        info = {'title': 'T', 'url': 'https://cdn.example/720.m3u8?sig=geheim', 'protocol': 'm3u8_native'}
        item = g.Item(voe=False, referer='https://site.example/', media=None, info=info)
        runner = ScriptedRunner([ok(media_playlist('https://192.168.1.10/a.ts'))])
        with self.assertRaises(g.Failure) as caught:
            g.transfer(item, CONFIG, runner, RecordingNet(), self.work, '1.1.1.1')
        self.assertEqual(caught.exception.ident, 'HLS_HOST_PRIVATE')
        self.assertIsNone(item.info)
        self.assertEqual(stdin_url(runner.calls[0][1]), 'https://cdn.example/720.m3u8?sig=geheim')
        argv = runner.calls[0][0]
        self.assertEqual(argv[argv.index('--referer') + 1], 'https://site.example/')


if __name__ == '__main__':
    unittest.main()
