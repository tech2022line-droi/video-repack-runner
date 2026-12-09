import unittest
from retry_targets import resolve_prefixes, media_failure


class RetryTargets(unittest.TestCase):
    def setUp(self):
        self.a = {'asset_id': 'v-1234567890' + 'a'*30}
        self.b = {'asset_id': 'v-abcdef0123' + 'b'*30}
        self.rows = [self.a, self.b]

    def test_exact(self):
        self.assertEqual(resolve_prefixes(self.rows, 'v-abcdef0123,v-1234567890'), [self.b, self.a])

    def test_invalid(self):
        for p in ('', 'v-1234', 'v-1234567890,', 'v-1234567890,v-1234567890', 'V-1234567890', 'v-0000000000'):
            with self.subTest(p=p), self.assertRaises(ValueError):
                resolve_prefixes(self.rows, p)

    def test_ambiguous(self):
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            resolve_prefixes(self.rows + [{'asset_id': 'v-1234567890'+'c'*30}], 'v-1234567890')

    def test_diagnostics(self):
        for cmd, expected in [(['ffprobe','-read_intervals','SECRET'], 'seek-probe'), (['ffmpeg','-c:v','libx264','SECRET'], 'encode'), (['ffmpeg','-f','concat','SECRET'], 'switch-decode'), (['ffmpeg','SECRET'], 'decode')]:
            with self.subTest(stage=expected):
                s = media_failure(cmd, 1)
                self.assertIn(expected, s)
                self.assertIn('exit=1', s)
                self.assertNotIn('SECRET', s)
        self.assertIn('timeout', media_failure(['ffprobe'], timed_out=True))


if __name__ == '__main__':
    unittest.main(verbosity=2)
