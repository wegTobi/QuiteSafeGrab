# SPDX-License-Identifier: GPL-3.0-only
"""Aufloesung/Bitrate vorab (grab.media_probe): nur MP4-Kopfbereich per Range, nie die ganze Datei."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import grab as g

PINNED = '93.184.216.34'


def atom(kind, payload=b'', large=False):
    if large:
        return struct.pack('>I4sQ', 1, kind, 16 + len(payload)) + payload
    return struct.pack('>I4s', 8 + len(payload), kind) + payload


FTYP = atom(b'ftyp', b'isom0000isom')


class RangeRunner:
    """Bedient curl --range aus einer Datei im Speicher und ffprobe mit festem JSON."""
    def __init__(self, data, *, status='206', content_range=True, probe_json=None, probe_code=0):
        self.data, self.status, self.content_range = data, status, content_range
        self.probe_json = probe_json if probe_json is not None else json.dumps(
            {'streams': [{'height': 480, 'bit_rate': '480000'}], 'format': {'duration': '1000.0'}})
        self.probe_code = probe_code
        self.ranges, self.written, self.probed = [], [], []

    def run(self, argv, *, timeout=120, live=False, cwd=None, input_text=None):
        argv = list(map(str, argv))
        if argv[0] == g.CURL:
            self.assert_safe(argv, input_text)
            a, b = map(int, argv[argv.index('--range') + 1].split('-'))
            b = min(b, len(self.data) - 1)
            self.ranges.append((a, b))
            out = Path(argv[argv.index('--output') + 1])
            if self.status == '200':
                out.write_bytes(self.data[:int(argv[argv.index('--max-filesize') + 1])])   # Server ignoriert Range
                return g.Result(0, 'HTTP/1.1 200 OK\nContent-Length: %d\n' % len(self.data))
            out.write_bytes(self.data[a:b + 1])
            head = f'HTTP/1.1 {self.status} Partial\n'
            if self.content_range is True:
                head += f'Content-Range: bytes {a}-{b}/{len(self.data)}\n'
            elif self.content_range:
                head += f'Content-Range: {self.content_range}\n'
            return g.Result(0, head)
        self.probed.append(Path(argv[-1]).read_bytes())
        return g.Result(self.probe_code, self.probe_json)

    @staticmethod
    def assert_safe(argv, input_text):
        assert 'sig=geheim' not in ' '.join(argv), 'signierte Adresse in der Befehlszeile'
        assert 'sig=geheim' in input_text
        assert '--max-filesize' in argv and '--proto' in argv


def item(url='https://cdn.example/v.mp4?sig=geheim'):
    it = g.Item(name='x', referer='https://voe.sx/', voe=True, media=url)
    it.size_url = url
    return it


def probe(data, **kw):
    runner = RangeRunner(data, **kw)
    with tempfile.TemporaryDirectory() as tmp, patch.object(g, 'public_host', lambda h: [PINNED]):
        result = g.media_probe(item(), len(data), runner, Path(tmp))
        leftover = sorted(p.name for p in Path(tmp).iterdir())
    return result, runner, leftover


class TestProbe(unittest.TestCase):
    def test_atoms(self):
        data = FTYP + atom(b'mdat', b'x' * 10, large=True) + atom(b'moov', b'm' * 5)
        self.assertEqual([(k, p, s) for k, p, s, h in g.mp4_atoms(data, 100)],
                         [(b'ftyp', 100, len(FTYP)), (b'mdat', 100 + len(FTYP), 26), (b'moov', 100 + len(FTYP) + 26, 13)])
        self.assertEqual(g.mp4_atoms(struct.pack('>I4s', 0, b'mdat') + b'zz', 0), [(b'mdat', 0, None, 8)])   # size 0
        self.assertEqual(g.mp4_atoms(struct.pack('>I4s', 4, b'free'), 0), [(b'free', 0, None, 8)])           # kleiner als der Kopf
        self.assertEqual(g.mp4_atoms(b'\x00\x00', 0), [])

    def test_moov_in_front_one_request(self):
        data = FTYP + atom(b'moov', b'm' * 1000) + atom(b'mdat', b'd' * 5_000_000)
        result, runner, leftover = probe(data)
        self.assertEqual(result, {'height': 480, 'kbps': int(round(len(data) * 8 / 1000 / 1000))})
        self.assertEqual(runner.ranges, [(0, 65535)])
        self.assertEqual(runner.probed, [FTYP + atom(b'moov', b'm' * 1000)])
        self.assertEqual(leftover, [])                       # Teildatei und ffprobe-Datei weg

    def test_moov_larger_than_first_chunk_second_request(self):
        moov = atom(b'moov', b'm' * 300_000)
        data = FTYP + moov + atom(b'mdat', b'd' * 2_000_000)
        result, runner, _ = probe(data)
        self.assertEqual(runner.ranges, [(0, 65535), (len(FTYP), len(FTYP) + len(moov) - 1)])
        self.assertEqual(runner.probed, [FTYP + moov])
        self.assertEqual(result['height'], 480)

    def test_moov_at_end(self):
        moov = atom(b'moov', b'm' * 2000)
        data = FTYP + atom(b'mdat', b'd' * 3_000_000) + moov
        result, runner, _ = probe(data)
        mdat_end = len(FTYP) + 8 + 3_000_000
        self.assertEqual(runner.ranges, [(0, 65535), (mdat_end, mdat_end + 65535 if False else len(data) - 1)])
        self.assertEqual(runner.probed, [FTYP + moov])
        self.assertEqual(result['height'], 480)

    def test_server_ignores_range_or_wrong_content_range(self):
        data = FTYP + atom(b'moov', b'm' * 100) + atom(b'mdat', b'd' * 100_000)
        for kw in ({'status': '200'}, {'content_range': False}, {'content_range': 'bytes 5-65535/%d' % len(data)},
                   {'content_range': 'bytes 0-65535/12345'}):
            result, runner, left = probe(data, **kw)
            self.assertEqual(result, {}, kw)
            self.assertEqual(runner.probed, [], kw)
            self.assertEqual(left, [], kw)

    def test_limits_and_unsupported(self):
        too_big = FTYP + struct.pack('>I4s', g.PROBE_MOOV_MAX + 1, b'moov') + b'm' * 100 + b'x' * 70000
        self.assertEqual(probe(too_big)[0], {})
        unknown_atom = FTYP + atom(b'zzzz', b'q') + atom(b'moov', b'm')
        self.assertEqual(probe(unknown_atom)[0], {})                   # fremdes Atom vor moov: nicht raten
        no_moov = FTYP + atom(b'mdat', b'd' * 200_000)
        result, runner, _ = probe(no_moov)
        self.assertEqual(result, {})
        self.assertEqual(len(runner.ranges), 1)                        # Ende erreicht, kein Endlossuchen
        endless = FTYP + b''.join(atom(b'free', b'f' * 70000) for _ in range(20))
        self.assertLessEqual(len(probe(endless)[1].ranges), g.PROBE_HOPS + 1)   # erster Abruf + Spruenge

    def test_no_request_for_hls_unknown_size_or_missing_url(self):
        runner = RangeRunner(b'')
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            self.assertEqual(g.media_probe(item('https://cdn.example/master.m3u8?sig=geheim'), 5, runner, work), {})
            self.assertEqual(g.media_probe(item(), None, runner, work), {})
            self.assertEqual(g.media_probe(g.Item(media='https://cdn.example/v.mp4'), 5, runner, work), {})
        self.assertEqual(runner.ranges, [])

    def test_bad_ffprobe_output(self):
        data = FTYP + atom(b'moov', b'm' * 100) + atom(b'mdat', b'd' * 1000)
        self.assertEqual(probe(data, probe_json='kein json')[0], {})
        self.assertEqual(probe(data, probe_json=json.dumps({'streams': [], 'format': {}}))[0], {})
        self.assertEqual(probe(data, probe_json=json.dumps({'streams': [{'height': 99999}], 'format': {'duration': '10'}}))[0].get('height'), None)
        no_duration = json.dumps({'streams': [{'height': 720, 'bit_rate': '1500000'}], 'format': {}})
        self.assertEqual(probe(data, probe_json=no_duration)[0], {'height': 720, 'kbps': 1500})

    def test_security_abort_passes_through(self):
        class Boom(RangeRunner):
            def run(self, *a, **k):
                raise g.Failure(2, 'EXIT_IP_CHANGED', 'simuliert')
        data = FTYP + atom(b'moov', b'm' * 10) + atom(b'mdat', b'd' * 100)
        with tempfile.TemporaryDirectory() as tmp, patch.object(g, 'public_host', lambda h: [PINNED]):
            with self.assertRaises(g.Failure):
                g.media_probe(item(), len(data), Boom(data), Path(tmp))

    def test_private_target_is_not_contacted(self):
        data = FTYP + atom(b'moov', b'm' * 10) + atom(b'mdat', b'd' * 100)
        runner = RangeRunner(data)

        def private(host):
            raise ValueError('privat')
        with tempfile.TemporaryDirectory() as tmp, patch.object(g, 'public_host', private):
            self.assertEqual(g.media_probe(item(), len(data), runner, Path(tmp)), {})
        self.assertEqual(runner.ranges, [])
        with tempfile.TemporaryDirectory() as tmp, patch.object(g, 'public_host', lambda h: [PINNED]):
            runner = RangeRunner(data)
            self.assertEqual(g.media_probe(item('http://cdn.example/v.mp4?sig=geheim'), len(data), runner, Path(tmp)), {})
        self.assertEqual(runner.ranges, [])                              # nur HTTPS

    def test_ytdlp_info(self):
        it = g.Item(info={'requested_formats': [{'height': 1080, 'tbr': 4000.4}, {'tbr': 128}]})
        self.assertEqual(g.media_probe(it, 5, RangeRunner(b''), Path('.')), {'height': 1080, 'kbps': 4128})
        self.assertEqual(g.media_probe(g.Item(info={'height': 720}), 5, RangeRunner(b''), Path('.')), {'height': 720})
        self.assertEqual(g.media_probe(g.Item(info={'title': 'x'}), 5, RangeRunner(b''), Path('.')), {})

    def test_media_size_remembers_final_url_only_in_memory(self):
        calls = iter([g.Result(0, 'HTTP/1.1 302 Found\nLocation: https://cdn2.example/v.mp4?sig=zwei\n'),
                      g.Result(0, 'HTTP/1.1 200 OK\nContent-Length: 800\n')])

        class R:
            def run(self, *a, **k):
                return next(calls)
        it = g.Item(voe=True, referer='https://voe.sx/', media='https://cdn.example/v.mp4?sig=eins')
        with patch.object(g, 'public_host', lambda h: [PINNED]):
            self.assertEqual(g.media_size(it, R(), Path('.')), 800)
        self.assertEqual(it.size_url, 'https://cdn2.example/v.mp4?sig=zwei')
        self.assertNotIn('sig=', repr(it))

    def test_resolution_steps(self):
        for (h, w), want in {(720, 1280): 720, (534, 1280): 720, (480, 852): 480, (480, 640): 480, (1080, 1920): 1080,
                             (800, 1920): 1080, (360, 640): 360, (2160, 3840): 2160, (534, None): 576}.items():
            self.assertEqual(g.resolution_step(h, w), want, (h, w))
        for bad in (None, 0, 10, 99999, True, '720'):
            self.assertIsNone(g.resolution_step(bad, 1280))
        data = FTYP + atom(b'moov', b'm' * 100) + atom(b'mdat', b'd' * 1000)
        wide = json.dumps({'streams': [{'width': 1280, 'height': 534}], 'format': {'duration': '100'}})
        self.assertEqual(probe(data, probe_json=wide)[0]['height'], 720)
        it = g.Item(info={'height': 534, 'width': 1280})
        self.assertEqual(g.media_probe(it, 5, RangeRunner(b''), Path('.')), {'height': 720})

    def test_format_probe(self):
        self.assertEqual(g.format_probe({'height': 480, 'kbps': 684}), '480p, 684 kbit/s')
        self.assertEqual(g.format_probe({'height': 720, 'kbps': 1465}), '720p, 1,5 Mbit/s')
        self.assertEqual(g.format_probe({}), '')


if __name__ == '__main__':
    unittest.main()
