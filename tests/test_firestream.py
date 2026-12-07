"""Firestream: Baustein mit Rechenaufgabe, ohne vorgetaeuschte Browser-Signale (ohne Netz)."""
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import grab as g
import firestream_resolver as fs
from helpers import RecordingNet, ScriptedRunner, write_config

CONFIG = g.load_config(Path(g.__file__).with_name('config.default.toml'))
HOSTS = ['firestream.to', 'frstream.life']
PAGE = 'https://firestream.to/e/w_73oaMe'
MP4 = 'https://cdn.firestream.to/v/w_73oaMe.mp4?t=geheim'
HLS = 'https://cdn.firestream.to/v/w_73oaMe/master.m3u8'
HTML = ('<html><body><div id="video-data">{"id":"w_73oaMe","title":"Ein Freier Film","isOriginalBrowserPlayable":false,"__sbx__":"abc"}'
        '</div><script id="token-blob" type="application/json">{"token":"tok-123"}</script></body></html>')


def solved(nonce, counter, zeros):
    return hashlib.sha256(f'{nonce}{counter}'.encode()).digest().startswith(b'\x00' * zeros)


class Response:
    def __init__(self, url, body):
        self.url, self.body = url, body.encode('utf-8')

    def read(self, n=-1):
        return self.body if n < 0 else self.body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Opener:
    """Antwortet je Adresse; merkt sich (Adresse, Methode, Kopfzeilen, Rumpf)."""
    def __init__(self, pages):
        self.pages, self.requests = pages, []

    def open(self, req, timeout=None):
        body = json.loads(req.data) if req.data else None
        self.requests.append((req.full_url, req.get_method(), dict(req.header_items()), body))
        answer = self.pages[req.full_url]
        return Response(*answer) if isinstance(answer, tuple) else Response(req.full_url, answer)


def api(sources, challenge=None):
    return {PAGE: HTML,
            'https://firestream.to/api/videos/w_73oaMe/challenge': json.dumps(challenge or {'nonce': 'n1', 'difficulty': 1}),
            'https://firestream.to/api/videos/w_73oaMe/resolve': json.dumps(sources)}


class Fast:
    """Rechenaufgabe ohne Pausen und Netz-DNS ohne echte Abfrage."""
    def __enter__(self):
        self.patches = [patch.object(fs, 'POW_PAUSE', 0.0), patch.object(fs, 'public_host', lambda host: ['203.0.113.7'])]
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, *a):
        for p in self.patches:
            p.stop()


class TestProofOfWork(unittest.TestCase):
    def test_counter_meets_difficulty_and_is_smallest(self):
        counter = fs.proof_of_work('nonce-1', 8, blocks=1000, pause=0.0)   # 8 Bits = 1 Nullbyte
        self.assertTrue(solved('nonce-1', counter, 1))
        self.assertFalse(any(solved('nonce-1', c, 1) for c in range(counter)))

    def test_bits_check_matches_leading_zero_bytes(self):
        for digest, bits, ok in ((bytes.fromhex('000f') + bytes.fromhex('ff') * 30, 12, True), (bytes.fromhex('0010') + bytes.fromhex('ff') * 30, 12, False),
                                 (bytes.fromhex('0000') + bytes.fromhex('ff') * 30, 16, True), (bytes.fromhex('0001') + bytes.fromhex('ff') * 30, 16, False)):
            self.assertEqual(fs.solved(digest, bits), ok, (digest[:2], bits))

    def test_gives_up_after_limit(self):
        with self.assertRaises(ValueError):
            fs.proof_of_work('n', 32, blocks=10, pause=0.0, limit=50)

    def test_pauses_between_blocks_at_visitor_pace(self):
        self.assertEqual((fs.POW_BLOCKS, fs.POW_PAUSE), (2000, 0.016))
        with patch.object(fs.time, 'sleep') as sleep:
            counter = fs.proof_of_work('nonce-1', 8, blocks=10, pause=0.016)
        self.assertEqual(sleep.call_count, counter // 10)
        for call in sleep.call_args_list:
            self.assertEqual(call.args, (0.016,))

    def test_difficulty_bytes_or_bits(self):
        bits = fs.difficulty_bits
        # difficulty/target: 1-4 = Nullbytes, groesser = Bits (16-Bit-Challenge bricht nicht ab)
        self.assertEqual([bits({'difficulty': v}) for v in (0, 1, 2, '3', 4, 5, 16, 20, 32)], [8, 8, 16, 24, 32, 5, 16, 20, 32])
        self.assertEqual(bits({'target': 2}), 16)
        # difficultyBits/bits: immer Bits, auch kleine Werte
        self.assertEqual([bits({'difficultyBits': 2}), bits({'bits': 16}), bits({'bits': 0})], [2, 16, 1])
        self.assertEqual(bits({}), 16)   # ohne Angabe: 2 Nullbytes wie im Modul
        for bad in ('x', None, True):
            with self.assertRaises(ValueError, msg=bad):
                bits({'difficulty': bad} if bad is not None else {'difficulty': 'x'})

    def test_too_hard_names_the_difficulty(self):
        for challenge, text in (({'difficulty': 33}, '33 Null-Bits (Wert 33)'), ({'bits': 40}, '40 Null-Bits (Wert 40)')):
            with self.assertRaises(fs.TooHard) as caught:
                fs.difficulty_bits(challenge)
            self.assertIn(text, str(caught.exception))
            self.assertIn('hoechstens 32 Bits', str(caught.exception))


REJECTED = ('FIRESTREAM_RESOLUTION_REJECTED: Firestream lehnt die Aufloesung ab '
            '(Schwierigkeit 5, gedeutet als 5 Bits)\n')


class TestRejected(unittest.TestCase):
    def reject(self, challenge):
        opener = Opener(api({'ok': False}, challenge=challenge))
        with Fast(), patch.object(fs.urllib.request, 'build_opener', lambda *handlers: opener):
            with self.assertRaises(fs.Rejected) as caught:
                fs.resolve(PAGE, HOSTS)
        return str(caught.exception)

    def test_message_names_raw_value_and_reading(self):
        for challenge, text in (({'nonce': 'n', 'difficulty': 1}, 'Schwierigkeit 1, gedeutet als 8 Bits'),
                                ({'nonce': 'n', 'difficulty': 5}, 'Schwierigkeit 5, gedeutet als 5 Bits'),
                                ({'nonce': 'n', 'difficulty': 12}, 'Schwierigkeit 12, gedeutet als 12 Bits'),
                                ({'nonce': 'n', 'bits': 2}, 'Schwierigkeit 2, gedeutet als 2 Bits')):
            self.assertEqual(self.reject(challenge), f'Firestream lehnt die Aufloesung ab ({text})', challenge)

    def test_message_has_no_address_token_or_body(self):
        text = self.reject({'nonce': 'n', 'difficulty': 1})
        for secret in ('tok-123', 'firestream.to', 'https://', MP4):
            self.assertNotIn(secret, text)

    def test_stderr_form_is_what_grab_matches(self):
        """Die Kopplung zu grab.py laeuft ueber Text: Ausgabe des Bausteins und Muster in grab.py muessen passen."""
        for challenge in ({'difficulty': 1}, {'difficulty': 5}, {'difficulty': 12}, {'bits': 2}, {'bits': 10}):   # klein genug, dass die Rechenaufgabe sofort fertig ist
            # Genau die Zeile, die der Baustein ausgibt (Kennung + Meldung), muss das Muster in grab.py treffen.
            line = f'FIRESTREAM_RESOLUTION_REJECTED: {self.reject({"nonce": "n", **challenge})}\n'
            match = g.FIRESTREAM_REJECTED_RE.search(line)
            self.assertTrue(match, line)
            self.assertEqual(match.group(1), line.split(': ', 1)[1].rstrip('\n'))


class TestResolve(unittest.TestCase):
    def run_resolve(self, url, pages):
        opener = Opener(pages)
        with Fast(), patch.object(fs.urllib.request, 'build_opener', lambda *handlers: opener):
            return fs.resolve(url, HOSTS), opener.requests

    def test_request_sequence_and_minimal_resolve_body(self):
        result, requests = self.run_resolve(PAGE, api({'sources': [{'url': MP4, 'label': '720p'}]}))
        self.assertEqual(result, {'title': 'Ein Freier Film', 'url': MP4, 'referer': 'https://firestream.to/'})
        (u1, m1, _, b1), (u2, m2, h2, b2), (u3, m3, h3, b3) = requests
        self.assertEqual((u1, m1, b1), (PAGE, 'GET', None))
        self.assertEqual((u2, m2, b2), ('https://firestream.to/api/videos/w_73oaMe/challenge', 'POST', {'token': 'tok-123'}))
        self.assertEqual((u3, m3), ('https://firestream.to/api/videos/w_73oaMe/resolve', 'POST'))
        # token, work, timing (Messwert), __sbx__ (von der Seite) - keine vorgetaeuschten Browser-Signale.
        self.assertEqual(set(b3), {'token', 'work', 'timing', '__sbx__'})
        self.assertEqual((b3['token'], b3['__sbx__']), ('tok-123', 'abc'))
        self.assertTrue(solved('n1', int(b3['work']), 1))
        self.assertIsInstance(b3['timing'], int)
        self.assertGreaterEqual(b3['timing'], 0)
        for headers in (h2, h3):
            self.assertEqual((headers.get('Referer'), headers.get('Origin')), (PAGE, 'https://firestream.to'))
        for _, _, headers, _ in requests:
            self.assertNotIn('Cookie', headers)
            self.assertFalse({k.lower() for k in headers} & {'x-adblock'})

    def test_resolve_body_built_in_one_place_from_signals(self):
        self.assertEqual(fs._signals({'__sbx__': 'abc'}), {})
        self.assertEqual(fs.resolve_body('t', 42, 812, {'__sbx__': 'abc'}), {'token': 't', 'work': '42', 'timing': 812, '__sbx__': 'abc'})
        self.assertEqual(fs.resolve_body('t', 42, 5, {})['__sbx__'], '')
        with patch.object(fs, '_signals', lambda data: {'extra': 1, 'token': 'falsch'}):
            self.assertEqual(fs.resolve_body('t', 42, 5, {}), {'extra': 1, 'token': 't', 'work': '42', 'timing': 5, '__sbx__': ''})
        for name in ('webdriver', 'entropy', 'webglRenderer', 'interactionCount', 'maxTouchPoints'):
            self.assertNotIn(name, fs.resolve_body('t', 1, 1, {'__sbx__': 'x'}))

    def test_timing_is_measured_duration_of_the_work(self):
        clock = iter([100.0, 100.8125])
        with patch.object(fs.time, 'monotonic', lambda: next(clock)):
            _, requests = TestResolve.run_resolve(self, PAGE, api({'sources': [{'url': MP4}]}))
        self.assertEqual(requests[-1][3]['timing'], 812)

    def test_mp4_first_unless_original_playable(self):
        sources = {'sources': [{'url': HLS}, {'url': MP4}]}
        result, _ = self.run_resolve(PAGE, api(sources))
        self.assertEqual(result['url'], MP4)
        pages = api(sources)
        pages[PAGE] = HTML.replace('"isOriginalBrowserPlayable":false', '"isOriginalBrowserPlayable":true')
        result, _ = self.run_resolve(PAGE, pages)
        self.assertEqual(result['url'], HLS)

    def test_foreign_insecure_or_odd_media_dropped(self):
        sources = {'sources': [{'url': 'https://boese.example/v.mp4'}, {'url': 'http://cdn.firestream.to/v.mp4'},
                               {'url': 'https://cdn.firestream.to:8443/v.mp4'}, {'url': 'https://cdn.firestream.to/v.exe'},
                               {'url': 'https://notfirestream.to/v.mp4'}, {'url': MP4}]}
        result, _ = self.run_resolve(PAGE, api(sources))
        self.assertEqual(result['url'], MP4)

    def test_private_media_host_refused(self):
        def only_page_public(host):
            if host.startswith('cdn.'):
                raise ValueError('privat')
            return ['203.0.113.7']
        opener = Opener(api({'sources': [{'url': MP4}]}))
        with Fast(), patch.object(fs, 'public_host', only_page_public), \
                patch.object(fs.urllib.request, 'build_opener', lambda *h: opener):
            with self.assertRaises(ValueError):
                fs.resolve(PAGE, HOSTS)

    def test_refusals(self):
        for url in ('http://firestream.to/e/w_73oaMe', 'https://firestream.to:8443/e/w_73oaMe',
                    'https://fremd.example/e/w_73oaMe', 'https://firestream.to/x/w_73oaMe'):
            with self.assertRaises(ValueError, msg=url):
                self.run_resolve(url, {})
        bad = [api({'sources': []}), api({'ok': False, 'sources': [{'url': MP4}]}),
               api({'sources': [{'url': MP4}]}, challenge={'difficulty': 1}),
               api({'sources': [{'url': MP4}]}, challenge={'nonce': 'n', 'difficulty': 99})]
        no_token = api({'sources': [{'url': MP4}]})
        no_token[PAGE] = '<html></html>'
        not_json = api({})
        not_json['https://firestream.to/api/videos/w_73oaMe/resolve'] = 'Captcha'
        moved = api({'sources': [{'url': MP4}]})
        moved[PAGE] = ('https://evil.example/x', HTML)
        for pages in bad + [no_token, not_json, moved]:
            with self.assertRaises(ValueError):
                self.run_resolve(PAGE, pages)


def answer(url=MP4, referer='https://firestream.to/', **extra):
    return g.Result(0, json.dumps({'url': url, 'referer': referer, 'title': 'Ein Freier Film', **extra}))


class TestGrab(unittest.TestCase):
    def test_resolve_item_uses_firestream_and_drops_cookie(self):
        runner = ScriptedRunner([answer(cookie='a=b')])
        item = g.resolve_item(PAGE, None, CONFIG, runner, RecordingNet(), Path('.'), None)
        (argv, stdin), = runner.calls
        self.assertTrue(str(argv[2]).endswith('firestream_resolver.py'))
        self.assertEqual((item.media, item.referer, item.cookie), (MP4, 'https://firestream.to/', None))

    def test_foreign_media_or_referer_invalid(self):
        for bad in (answer(url='https://cdn.example/a.mp4'), answer(url='http://cdn.firestream.to/a.mp4'),
                    answer(referer='https://evil.example/')):
            with self.assertRaises(g.Failure) as caught:
                g.resolve_item(PAGE, None, CONFIG, ScriptedRunner([bad]), RecordingNet(), Path('.'), None)
            self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'FIRESTREAM_RESOLUTION_INVALID'))

    def test_too_hard_gives_understandable_message(self):
        err = ('FIRESTREAM_DIFFICULTY_TOO_HIGH: Firestream verlangt eine Rechenaufgabe mit 40 Null-Bits (Wert 40); '
               'Quite Safe Grab rechnet hoechstens 32 Bits (4 Nullbytes).\n')
        with self.assertRaises(g.Failure) as caught:
            g.resolve_item(PAGE, None, CONFIG, ScriptedRunner([g.Result(4, '', err)]), RecordingNet(), Path('.'), None)
        self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'FIRESTREAM_DIFFICULTY_TOO_HIGH'))
        self.assertIn('40 Null-Bits', str(caught.exception))
        # Anderer Text im Fehlerkanal wird nie uebernommen.
        for other in ('FIRESTREAM_DIFFICULTY_TOO_HIGH: https://firestream.to/e/x', 'beliebig'):
            with self.assertRaises(g.Failure) as caught:
                g.resolve_item(PAGE, None, CONFIG, ScriptedRunner([g.Result(4, '', other)]), RecordingNet(), Path('.'), None)
            self.assertEqual(caught.exception.ident, 'FIRESTREAM_RESOLUTION_FAILED')

    def test_rejection_gives_understandable_message(self):
        with self.assertRaises(g.Failure) as caught:
            g.resolve_item(PAGE, None, CONFIG, ScriptedRunner([g.Result(4, '', REJECTED)]), RecordingNet(), Path('.'), None)
        self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'FIRESTREAM_RESOLUTION_REJECTED'))
        self.assertEqual(str(caught.exception), 'Firestream lehnt die Aufloesung ab (Schwierigkeit 5, gedeutet als 5 Bits)')
        # Abweichende Form oder fremder Text wird nie uebernommen.
        for other in ('FIRESTREAM_RESOLUTION_REJECTED: https://firestream.to/e/x',
                      'FIRESTREAM_RESOLUTION_REJECTED: Firestream lehnt die Aufloesung ab (Schwierigkeit 5)',
                      'FIRESTREAM_RESOLUTION_REJECTED: Firestream lehnt die Aufloesung ab (Schwierigkeit 5, gedeutet als 5 Bits) token=x',
                      REJECTED.replace('REJECTED', 'ABGELEHNT')):
            with self.assertRaises(g.Failure) as caught:
                g.resolve_item(PAGE, None, CONFIG, ScriptedRunner([g.Result(4, '', other)]), RecordingNet(), Path('.'), None)
            self.assertEqual(caught.exception.ident, 'FIRESTREAM_RESOLUTION_FAILED', other)

    def test_failed_module_is_exit_4(self):
        with self.assertRaises(g.Failure) as caught:
            g.resolve_item(PAGE, None, CONFIG, ScriptedRunner([g.Result(4, '', 'x')]), RecordingNet(), Path('.'), None)
        self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'FIRESTREAM_RESOLUTION_FAILED'))


class TestConfig(unittest.TestCase):
    def test_firestream_hosts_optional_and_validated(self):
        old = g.load_config(write_config(self, lambda t: '\n'.join(l for l in t.splitlines() if not l.startswith('firestream_hosts'))))
        self.assertEqual(old['firestream_hosts'], ['firestream.to', 'firestream.site', 'frstream.life'])
        for bad in ('[]', '[""]', '[1]', '"firestream.to"'):
            with self.assertRaises(g.Failure, msg=bad):
                g.load_config(write_config(self, lambda t: t.replace(
                    'firestream_hosts = ["firestream.to", "firestream.site", "frstream.life"]', f'firestream_hosts = {bad}')))


if __name__ == '__main__':
    unittest.main()
