"""Neue VOE-Domain: voe_resolver akzeptiert neue Spiegel automatisch; die alte Freigabe-Logik bleibt als Fallback."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import grab as g
import ui
import voe_resolver as voe
from helpers import capture_events, make_state, write_config

HOSTS = ['voe.sx', 'bekannt.example']


class TestResolverAcceptsNewMirror(unittest.TestCase):
    def accepted(self, url):
        with patch.object(voe, 'public_host', return_value=['93.184.216.34']):
            try:
                return voe.next_page(url, HOSTS)
            except ValueError:
                return None

    def test_new_mirror_is_accepted(self):
        self.assertEqual(self.accepted('https://neuer-spiegel.example/e/AbC123'),
                         'https://neuer-spiegel.example/e/AbC123')
        self.assertEqual(self.accepted('https://neuer-spiegel.example/abc123'),
                         'https://neuer-spiegel.example/abc123')
        self.assertEqual(self.accepted('https://voe.sx/e/abc'), 'https://voe.sx/e/abc')

    def test_anything_unusual_is_not_accepted(self):
        for url in ('http://neu.example/e/abc', 'https://neu.example:8443/e/abc', 'https://u@neu.example/e/abc',
                    'https://neu.example/e/abc?x=1', 'https://neu.example/e/abc#x', 'https://neu.example/werbung/abc',
                    'https://neu.example/', 'https://10.0.0.1/e/abc', 'https://localhost/e/abc', 'https://NEU.example/e/abc'):
            self.assertIsNone(self.accepted(url), url)

    def test_redirect_handler_accepts_new_mirror(self):
        with patch.object(voe, 'public_host', return_value=['93.184.216.34']), \
             patch.object(voe.urllib.request.HTTPRedirectHandler, 'redirect_request', return_value='ok'):
            self.assertEqual(voe.Redirect(HOSTS).redirect_request(
                None, None, 302, 'Found', {}, 'https://neu.example/e/abc'), 'ok')


class TestGrabOffers(unittest.TestCase):
    config = {'voe_hosts': HOSTS}

    def test_offer_event_and_hint(self):
        with capture_events() as cap:
            host = g.offer_voe_host('VOE_UNKNOWN_HOST neu.example\n', self.config)
            self.assertEqual(host, 'neu.example')
            self.assertEqual(g.SESSION.voe_unknown_host, 'neu.example')
        self.assertEqual([e for e in cap.events if e['type'] == 'voe_host_offer'][0]['host'], 'neu.example')
        self.assertIn('voe_hosts', cap.output)

    def test_garbage_is_ignored(self):
        for err in ('', 'VOE_RESOLUTION_FAILED: x', 'VOE_UNKNOWN_HOST voe.sx', 'VOE_UNKNOWN_HOST Böse.example',
                    'VOE_UNKNOWN_HOST a b.example', 'x VOE_UNKNOWN_HOST neu.example', None):
            with patch.object(g, 'SESSION', g.Session()):
                self.assertIsNone(g.offer_voe_host(err, self.config), err)


class TestUiAllow(unittest.TestCase):
    def state(self, change=lambda text: text):
        s = make_state(self)
        s.config_path = write_config(self, change)
        s.schedule_locked = lambda **kw: self.scheduled.append(kw)
        self.scheduled = []
        return s

    def test_only_offered_hosts_can_be_allowed(self):
        s = self.state()
        before = s.config_path.read_bytes()
        with self.assertRaises(ValueError):
            s.allow_voe_host_locked('neu.example')
        for bad in ('voe.sx', '../x', 'a b.example', 123, None):
            s.handle_event({'type': 'voe_host_offer', 'host': bad})
        self.assertEqual(s.voe_host_offers, [])
        self.assertEqual(s.config_path.read_bytes(), before)

    def test_allow_writes_config_and_retries_failed_links(self):
        s = self.state()
        before = s.config_path.read_text(encoding='utf-8')
        s.queue = [{'id': 'a', 'status': 'failed', 'title_state': 'failed', 'error': {'ident': 'VOE_RESOLUTION_FAILED'}},
                   {'id': 'b', 'status': 'failed', 'title_state': 'failed', 'error': {'ident': 'LINK_RESOLUTION_FAILED'}}]
        s.handle_event({'type': 'voe_host_offer', 'host': 'neu.example'})
        self.assertEqual(s.snapshot()['voe_host_offers'], ['neu.example'])
        self.assertEqual(s.allow_voe_host_locked('neu.example'), 1)
        config = g.load_config(s.config_path)
        self.assertEqual(config['voe_hosts'][-1], 'neu.example')
        self.assertIn('neu.example', s.config['voe_hosts'])
        self.assertEqual(s.voe_host_offers, [])
        self.assertEqual([x['status'] for x in s.queue], ['waiting', 'failed'])
        self.assertEqual(self.scheduled, [{'titles': True}])
        # Nur die voe_hosts-Zeile hat sich geaendert, keine Zusatzdateien
        old_lines, new_lines = before.splitlines(), s.config_path.read_text(encoding='utf-8').splitlines()
        self.assertEqual([i for i, (a, b) in enumerate(zip(old_lines, new_lines)) if a != b],
                         [next(i for i, l in enumerate(old_lines) if l.startswith('voe_hosts'))])
        self.assertEqual(sorted(p.name for p in s.config_path.parent.iterdir()), ['config.toml'])
        # Bereits bekannte Domain wird nicht mehr angeboten
        s.handle_event({'type': 'voe_host_offer', 'host': 'neu.example'})
        self.assertEqual(s.voe_host_offers, [])

    def test_crlf_bom_and_multiline_entry(self):
        def multiline(text):
            line = next(l for l in text.splitlines() if l.startswith('voe_hosts'))
            hosts = json.loads(line.split('=', 1)[1])
            return text.replace(line, 'voe_hosts = [\n' + ''.join(f'  "{h}",\n' for h in hosts) + ']  # Spiegel')
        s = self.state(multiline)
        s.config_path.write_bytes(b'\xef\xbb\xbf' + s.config_path.read_bytes().replace(b'\r\n', b'\n').replace(b'\n', b'\r\n'))
        s.voe_host_offers = ['neu.example']
        s.allow_voe_host_locked('neu.example')
        raw = s.config_path.read_bytes()
        self.assertTrue(raw.startswith(b'\xef\xbb\xbf'))
        self.assertNotIn(b'\n', raw.replace(b'\r\n', b''))
        self.assertEqual(g.load_config(s.config_path)['voe_hosts'][-1], 'neu.example')

    def test_unclear_config_is_left_alone(self):
        def twice(text):
            return text + '\n# voe_hosts = ["alt"]\n'   # Kommentar zaehlt nicht, also eindeutig
        s = self.state(twice)
        s.voe_host_offers = ['neu.example']
        s.allow_voe_host_locked('neu.example')   # geht

        def comment_inside(text):
            line = next(l for l in text.splitlines() if l.startswith('voe_hosts'))
            return text.replace(line, line[:-1] + ',  # alte ] Liste\n]')
        s = self.state(comment_inside)
        before = s.config_path.read_bytes()
        s.voe_host_offers = ['neu.example']
        with self.assertRaises(ValueError):
            s.allow_voe_host_locked('neu.example')
        self.assertEqual(s.config_path.read_bytes(), before)
        self.assertEqual(s.voe_host_offers, ['neu.example'])


if __name__ == '__main__':
    unittest.main()
