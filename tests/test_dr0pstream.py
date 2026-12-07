"""dr0pstream-Baustein und seine Zuordnung in grab.py (ohne Netz, mit Attrappen)."""
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest
import urllib.parse
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import grab as g
import dr0pstream_resolver as dr
from helpers import RecordingNet, ScriptedRunner, write_config

CONFIG = g.load_config(Path(g.__file__).with_name('config.default.toml'))
HOSTS = ['dr0pstream.com', 'dropload.io']
CODE = 'ab12cd34ef56_n'
PAGE = f'https://dr0pstream.com/d/{CODE}'
HASH = '1700000000-0123456789abcdef0123456789abcdef'
FIELDS = {'op': 'download_orig', 'id': 'ab12cd34ef56', 'mode': 'n', 'hash': HASH}
MEDIA = 'https://ds1.dropcdn.example/v/03/00042/abcdef_n/Ein_Freier_Film_2012.mp4?t=geheim&s=1&e=2&v=3&sp=4&i=5'


def download_page(title='Ein Freier Film 2012.mp4', size='1.9 GB', action='', fields=None, extra=''):
    """Nachbau der Downloadseite (gekuerzt auf die Stellen, die der Baustein liest; Aufbau wie am 07.12.2026)."""
    fields = FIELDS if fields is None else fields
    hidden = ''.join(f'<input type="hidden" name="{k}" value="{v}">\n' for k, v in fields.items())
    label = f'{title} (<small>{size}</small>)' if title else f'(<small>{size}</small>)'
    return ('<html><head><title>Dropload - Fast Video Hosting Online</title></head><body><main><center>\n'
            f'<Form method="POST" id="F1" action="{action}">\n{hidden}'
            '<button class="btn"><div class="col-auto text-start"><div><b class="text-uppercase">Download File</b></div>\n'
            f'\t{label}\n</div></button>\n</Form>{extra}</center></main></body></html>')


def link_page(media=MEDIA, title='Dropload - Fast Video Hosting Online', links=1):
    anchors = ''.join(f'<a class="btn btn-gradient" href="{media.replace("&", "&amp;")}{"" if i == 0 else f"&x={i}"}">'
                      'Direct Download Link</a>' for i in range(links))
    return (f'<html><head><title>{title}</title></head><body><h3>File Download Link Generated</h3>'
            f'<table><tr><td>Filesize</td><td>1.9 GB</td></tr></table>{anchors}</body></html>')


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
    """Antwortet je (Methode, Adresse) mit (Endadresse, Text); merkt sich Methode, Adresse, Kopfzeilen, Rumpf."""
    def __init__(self, pages):
        self.pages, self.requests = pages, []

    def open(self, req, timeout=None):
        self.requests.append((req.get_method(), req.full_url, dict(req.header_items()), req.data, timeout))
        final, body = self.pages[(req.get_method(), req.full_url)]
        return Response(final, body)


def public_only_for_known(host):
    if host in ('privat.example', 'localhost'):
        raise ValueError('privat')
    return ['203.0.113.7']


def run_resolve(case, url, pages, hosts=HOSTS):
    opener = Opener(pages)
    with patch.object(dr, 'public_host', public_only_for_known), \
            patch.object(dr.urllib.request, 'build_opener', lambda *handlers: opener):
        return dr.resolve(url, hosts), opener.requests


def pages(page_text=None, link_text=None):
    return {('GET', PAGE): (PAGE, download_page() if page_text is None else page_text),
            ('POST', PAGE): (PAGE, link_page() if link_text is None else link_text)}


class TestUrls(unittest.TestCase):
    def test_video_id_for_d_e_subpath_and_junk(self):
        for url, code in ((PAGE, CODE), (f'https://dr0pstream.com/e/{CODE}', CODE), ('https://dr0pstream.com/d/abc123', 'abc123'),
                          (f'{PAGE}/Name.mp4', CODE), ('https://dropload.io/d/AbC9_x', 'AbC9_x')):
            self.assertEqual(dr.video_id(url), code, url)
        for junk in ('https://dr0pstream.com/', 'https://dr0pstream.com/d/', 'https://dr0pstream.com/x/abc', 'https://dr0pstream.com/d/a b',
                     'https://dr0pstream.com/d/a_toolong', 'https://dr0pstream.com/d/../abc', 'https://dr0pstream.com/v/abc'):
            with self.assertRaises(ValueError, msg=junk):
                dr.video_id(junk)

    def test_page_url_is_always_the_download_page(self):
        self.assertEqual(dr.page_url(f'https://dropload.io/e/{CODE}?x=1#y'), f'https://dropload.io/d/{CODE}')
        self.assertEqual(dr.page_url(f'{PAGE}/name'), PAGE)


class TestParse(unittest.TestCase):
    def test_real_page_title_size_target_and_fields(self):
        self.assertEqual(dr.parse_page(download_page()), ('Ein Freier Film 2012', '1.9 GB', '', FIELDS))

    def test_title_missing_in_button(self):
        self.assertEqual(dr.parse_page(download_page(title='')), ('', '1.9 GB', '', FIELDS))

    def test_only_the_expected_post_form_counts(self):
        self.assertIsNone(dr.parse_page('<html>Captcha</html>'))
        self.assertIsNone(dr.parse_page(download_page().replace('method="POST"', 'method="GET"')))
        self.assertIsNone(dr.parse_page(download_page(fields={**FIELDS, 'extra': 'x'})))               # fremdes Feld
        self.assertIsNone(dr.parse_page(download_page(fields={k: v for k, v in FIELDS.items() if k != 'hash'})))
        self.assertIsNone(dr.parse_page(download_page(fields={**FIELDS, 'op': 'download1'})))
        self.assertIsNone(dr.parse_page(download_page(fields={**FIELDS, 'hash': 'zu kurz'})))
        self.assertIsNone(dr.parse_page(download_page(fields={**FIELDS, 'id': '../x'})))
        double = download_page().replace('</Form>', '<input type="hidden" name="op" value="download_orig"></Form>')
        self.assertIsNone(dr.parse_page(double))

    def test_link_exactly_one(self):
        self.assertEqual(dr.parse_link(link_page()), MEDIA)   # &amp; wird aufgeloest
        self.assertIsNone(dr.parse_link('<html>nichts</html>'))
        self.assertIsNone(dr.parse_link(link_page(links=2)))   # mehrdeutig

    def test_check_media_refuses_odd_addresses(self):
        with patch.object(dr, 'public_host', public_only_for_known):
            self.assertEqual(dr.check_media(MEDIA + '\n'), MEDIA)
            for bad in ('http://cdn.example/a.mp4', 'https://cdn.example:8443/a.mp4', 'https://user:pw@cdn.example/a.mp4',
                        'https://privat.example/a.mp4', 'https://localhost/a.mp4', 'kein link', 'https://cdn.example/a b'):
                with self.assertRaises(ValueError, msg=bad):
                    dr.check_media(bad)

    def test_check_media_refuses_loopback_and_private_literals(self):
        for bad in ('https://127.0.0.1/a.mp4', 'https://[::1]/a.mp4', 'https://10.0.0.5/a.mp4', 'https://192.168.1.2/a.mp4'):
            with self.assertRaises(ValueError, msg=bad):
                dr.check_media(bad)


class TestResolve(unittest.TestCase):
    def test_get_then_post_with_hidden_fields_and_download_page_referer(self):
        result, requests = run_resolve(self, PAGE, pages())
        self.assertEqual(result, {'title': 'Ein Freier Film 2012', 'url': MEDIA, 'referer': PAGE, 'size': '1.9 GB'})
        (m1, u1, h1, d1, t1), (m2, u2, h2, d2, t2) = requests
        self.assertEqual((m1, u1, d1, h1.get('Referer'), t1), ('GET', PAGE, None, 'https://dr0pstream.com/', 20))
        self.assertEqual((m2, u2, h2.get('Referer'), t2), ('POST', PAGE, PAGE, 20))
        self.assertEqual(h2.get('Content-type'), 'application/x-www-form-urlencoded')
        self.assertEqual(dict(urllib.parse.parse_qsl(d2.decode())), FIELDS)
        for headers in (h1, h2):
            self.assertEqual(headers.get('User-agent'), dr.UA)
            self.assertNotIn('Cookie', headers)

    def test_embed_link_becomes_download_page(self):
        result, requests = run_resolve(self, f'https://dr0pstream.com/e/{CODE}', pages())
        self.assertEqual([r[1] for r in requests], [PAGE, PAGE])
        self.assertEqual(result['referer'], PAGE)

    def test_title_from_page_title_when_button_has_none(self):
        page = download_page(title='')
        done = pages(page, link_page(title='Film aus dem Titel.mp4 - Hoster'))
        self.assertEqual(run_resolve(self, PAGE, done)[0]['title'], 'Film aus dem Titel.mp4 - Hoster')

    def test_generic_site_title_falls_back_to_file_name(self):
        result, _ = run_resolve(self, PAGE, pages(download_page(title='')))   # <title> der Seite ist nur der Seitenname
        self.assertEqual(result['title'], 'Ein_Freier_Film_2012')

    def test_redirect_to_other_mirror_is_followed_once(self):
        other = f'https://dropload.io/d/{CODE}'
        done = {('GET', PAGE): (other, '<html>nichts</html>'), ('GET', other): (other, download_page()),
                ('POST', other): (other, link_page())}
        result, requests = run_resolve(self, PAGE, done)
        self.assertEqual(result['referer'], other)
        self.assertEqual([(r[0], r[1]) for r in requests], [('GET', PAGE), ('GET', other), ('POST', other)])

    def test_refusals(self):
        for url in ('https://evil.example/d/abc', 'http://dr0pstream.com/d/abc', 'https://dr0pstream.com:8443/d/abc',
                    'https://dr0pstream.com/v/abc', 'https://dr0pstream.com/d/'):
            with self.assertRaises(ValueError, msg=url):
                run_resolve(self, url, {})
        cases = {
            'riesige Seite': pages('x' * (dr.MAX_PAGE_BYTES + 1)),
            'fremder Host nach Weiterleitung': {('GET', PAGE): ('https://evil.example/d/' + CODE, download_page())},
            'Captcha statt Formular': pages('<div class="cf-turnstile" data-sitekey="0x4AAA"></div>'),
            'Captcha neben Formular': pages(download_page(extra='<div class="g-recaptcha" data-sitekey="k"></div>')),
            'Captcha nach dem POST': pages(link_text='<div class="cf-turnstile"></div>'),
            'kein Formular': pages('<html>Datei nicht gefunden</html>'),
            'Formular fuehrt woandershin': pages(download_page(action='/d/anders')),
            'Formular mit Abfrage': pages(download_page(action='?op=download1')),
            'Formular fuer fremden Host': pages(download_page(action='https://evil.example/d/' + CODE)),
            'Formular zu anderer Kennung': pages(download_page(fields={**FIELDS, 'id': 'andere'})),
            'kein Link nach POST': pages(link_text='<html>Please wait</html>'),
            'zwei Links nach POST': pages(link_text=link_page(links=2)),
            'Link ohne HTTPS': pages(link_text=link_page('http://cdn.example/a.mp4')),
            'Link auf privaten Host': pages(link_text=link_page('https://privat.example/a.mp4')),
            'POST auf fremden Host umgeleitet': {('GET', PAGE): (PAGE, download_page()), ('POST', PAGE): ('https://evil.example/x', link_page())},
        }
        for name, case in cases.items():
            with self.assertRaises(ValueError, msg=name):
                run_resolve(self, PAGE, case)

    def test_old_assumption_is_not_used(self):
        """Kein POST auf ?op=download1 und keine Suche nach sources: [{file: ...}]."""
        done = pages(link_text='<script>sources: [{file: "https://cdn.example/a.mp4"}]</script>')
        with self.assertRaises(ValueError):
            run_resolve(self, PAGE, done)
        _, requests = run_resolve(self, PAGE, pages())
        self.assertFalse(any('op=download1' in r[1] for r in requests))

    def test_command_line_exit_4_on_broken_link_without_details(self):
        for url in ('https://evil.example/d/abc', 'kein link'):
            proc = subprocess.run([sys.executable, '-I', str(Path(dr.__file__)), url, '["dr0pstream.com"]'],
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 4)
            self.assertTrue(proc.stderr.startswith('DR0PSTREAM_RESOLUTION_FAILED'))
            self.assertEqual(proc.stdout, '')
            self.assertNotIn(url, proc.stderr)


class TestResolveItem(unittest.TestCase):
    def answer(self, **data):
        base = {'url': MEDIA, 'title': 'Ein Freier Film 2012', 'referer': PAGE, 'size': '1.9 GB'}
        base.update(data)
        return g.Result(0, json.dumps(base))

    def test_link_uses_only_the_dr0pstream_resolver(self):
        runner, net = ScriptedRunner([self.answer()]), RecordingNet()
        item = g.resolve_item(PAGE, None, CONFIG, runner, net, Path('.'), '1.1.1.1')
        (argv, stdin), = runner.calls
        self.assertTrue(str(argv[2]).endswith('dr0pstream_resolver.py'))
        self.assertEqual(argv[3], PAGE)
        self.assertEqual(json.loads(argv[4]), CONFIG['dr0pstream_hosts'])
        self.assertEqual(net.calls, [])
        self.assertEqual((item.name, item.referer, item.voe, item.info), ('Ein_Freier_Film_2012', PAGE, False, None))   # grab.py macht den Namen dateitauglich
        self.assertEqual(item.media_hosts, {'ds1.dropcdn.example'})   # fremder Videoserver ist erlaubt

    def test_sister_domains_and_embed_links_are_routed(self):
        for host in ('dropload.io', 'dropload.co', 'dropload.tv', 'dropload.pro'):
            url = f'https://{host}/e/{CODE}'
            runner = ScriptedRunner([self.answer(referer=f'https://{host}/d/{CODE}')])
            g.resolve_item(url, None, CONFIG, runner, RecordingNet(), Path('.'), None)
            self.assertTrue(str(runner.calls[0][0][2]).endswith('dr0pstream_resolver.py'), host)

    def test_failures_and_invalid_output_are_refused(self):
        with self.assertRaises(g.Failure) as caught:
            g.resolve_item(PAGE, None, CONFIG, ScriptedRunner([g.Result(4, '', 'x')]), RecordingNet(), Path('.'), None)
        self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'DR0PSTREAM_RESOLUTION_FAILED'))
        for bad in (self.answer(url=MEDIA.replace('https:', 'http:')), self.answer(url='kein link'),
                    self.answer(referer=f'https://evil.example/d/{CODE}'), self.answer(referer='https://dr0pstream.com/'),
                    self.answer(referer=f'https://dr0pstream.com/e/{CODE}'), self.answer(referer=PAGE + '?x=1'),
                    self.answer(referer=PAGE + '/../x'), g.Result(0, 'kein json')):
            with self.assertRaises(g.Failure) as caught:
                g.resolve_item(PAGE, None, CONFIG, ScriptedRunner([bad]), RecordingNet(), Path('.'), None)
            self.assertEqual((caught.exception.code, caught.exception.ident), (4, 'DR0PSTREAM_RESOLUTION_INVALID'))


class TestConfig(unittest.TestCase):
    def test_dr0pstream_hosts_optional_and_validated(self):
        def without(text):
            return '\n'.join(l for l in text.splitlines() if not l.startswith('dr0pstream_hosts'))
        old = g.load_config(write_config(self, without))
        self.assertEqual(old['dr0pstream_hosts'], list(g.DR0PSTREAM_HOSTS))
        self.assertEqual(CONFIG['dr0pstream_hosts'], list(g.DR0PSTREAM_HOSTS))
        for change in (lambda t: t.replace('dr0pstream_hosts = [', 'dr0pstream_hosts = [1, '),
                       lambda t: re.sub(r'(?m)^dr0pstream_hosts = \[.*\]$', 'dr0pstream_hosts = []', t)):
            with self.assertRaises(g.Failure) as caught:
                g.load_config(write_config(self, change))
            self.assertEqual(caught.exception.ident, 'CONFIG_INVALID')

    def test_builtin_list(self):
        self.assertEqual(list(g.DR0PSTREAM_HOSTS), ['dr0pstream.com', 'dropload.io', 'dropload.co', 'dropload.tv', 'dropload.pro'])
        self.assertIn(('dr0pstream_hosts', g.run_dr0pstream_resolver), g.HOST_RESOLVERS)


if __name__ == '__main__':
    unittest.main()
