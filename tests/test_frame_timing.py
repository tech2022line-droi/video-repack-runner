import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'stage2'))
from frame_timing import verify_frame_timing


class FrameTiming(unittest.TestCase):
    def packets(self):
        return [{'pts_time': '1.000000', 'duration_time': '0.033367'},
                {'pts_time': '1.033367', 'duration_time': '0.033367'},
                {'pts_time': '1.066733', 'duration_time': '0.033367'}]

    def test_correct_fractional_rate(self):
        self.assertAlmostEqual(verify_frame_timing(self.packets(), 29.970)['end'], 1.100100, places=6)

    def test_b_frame_order(self):
        a, b, c = self.packets()
        self.assertAlmostEqual(verify_frame_timing([a, c, b], 29.970)['start'], 1.0)

    def test_wrong_advertisement(self):
        for fps in (25, 30, 59.940):
            with self.subTest(fps=fps), self.assertRaises(ValueError):
                verify_frame_timing(self.packets(), fps)

    def test_wrong_cadence(self):
        for pts in ('1.000000', '1.050000', '1.100100', 'N/A', 'NaN'):
            p = self.packets(); p[1]['pts_time'] = pts
            with self.subTest(pts=pts), self.assertRaises(ValueError):
                verify_frame_timing(p, 29.970)

    def test_single_frame(self):
        p = self.packets()[:1]
        verify_frame_timing(p, 29.970)
        del p[0]['duration_time']
        with self.assertRaises(ValueError):
            verify_frame_timing(p, 29.970)

    def test_bad_duration(self):
        for d in ('0', '-0.033367', '0.016683', 'Infinity'):
            p = self.packets(); p[0]['duration_time'] = d
            with self.subTest(duration=d), self.assertRaises(ValueError):
                verify_frame_timing(p, 29.970)

    @unittest.skipUnless(shutil.which('ffmpeg') and shutil.which('ffprobe'), 'media tools required')
    def test_real_short_ts_segment(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subprocess.run(['ffmpeg', '-hide_banner', '-loglevel', 'error', '-y', '-f', 'lavfi', '-i', 'testsrc2=size=160x90:rate=30000/1001:duration=4.0374', '-f', 'lavfi', '-i', 'sine=frequency=440:sample_rate=48000:duration=4.0374', '-c:v', 'libx264', '-preset', 'ultrafast', '-g', '120', '-sc_threshold', '0', '-c:a', 'aac', '-f', 'hls', '-hls_time', '4', '-hls_playlist_type', 'vod', '-hls_flags', 'independent_segments', '-hls_segment_filename', str(root/'s%03d.ts'), str(root/'test.m3u8')], check=True, timeout=60)
            for path, count in [(root/'s000.ts', 120), (root/'s001.ts', 2)]:
                raw = subprocess.check_output(['ffprobe', '-v', 'error', '-select_streams', 'v:0', '-show_entries', 'stream=r_frame_rate:packet=pts_time,duration_time', '-of', 'json', str(path)], timeout=20)
                j = json.loads(raw); self.assertEqual(len(j['packets']), count)
                verify_frame_timing(j['packets'], 29.970)
                with self.assertRaises(ValueError):
                    verify_frame_timing(j['packets'], 59.940)
                print('TS packets:', count, 'ffprobe r_frame_rate:', j['streams'][0]['r_frame_rate'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
