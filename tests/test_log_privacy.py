"""Protokoll: keine Reste signierter Adressen; Fortsetzen mit weniger Verbindungen."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import common
import grab as g


class TestSignedQueryRemoved(unittest.TestCase):
    def test_ytdlp_lines_without_scheme(self):
        lines = ['[generic] tem6v2z0qz9t_n.mp4?t=YI0z-S1&s=1796&e=14400&i=205.147&asn=208172'
                 '&n=Spiel der Rosen.S01E05.mkv: Downloading webpage',
                 '[info] x.mp4?t=abc&node=y3+q=&n=a b: Downloading 1 format(s): mp4\r',
                 'x.mp4?t=geheim']
        for line in lines:
            out = common.safe_text(line)
            for secret in ('YI0z', '205.147', '208172', 'geheim', 'node=', 't=abc'):
                self.assertNotIn(secret, out)
            self.assertIn('[URL entfernt]', out)
        self.assertTrue(common.safe_text(lines[0]).endswith(': Downloading webpage'))

    def test_normal_text_stays(self):
        for text in ('Normaler Text? Ja.', 'Warum? x=1', '[download] 12.5% of 1.2GiB at 3MiB/s',
                     'Name: Spiel der Rosen.S01E05', r'C:\Users\x\Videos\PiGrab.work\a\raw.mp4'):
            self.assertEqual(common.safe_text(text), text)


class TestResumeConnections(unittest.TestCase):
    def test_halved_each_round(self):
        self.assertEqual([g.resume_connections(27, r) for r in range(4)], [27, 13, 6, 3])
        self.assertEqual(g.resume_connections(1, 3), 1)


if __name__ == '__main__':
    unittest.main()
