import json, tempfile, pathlib, unittest
from unittest.mock import patch
from package_abr import first_packet_is_key, run

class PacketCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.root=pathlib.Path(cls.tmp.name)
        run(['ffmpeg','-nostdin','-v','error','-y','-f','lavfi','-i','color=c=black:s=160x90:r=25:d=4.04','-c:v','libx264','-preset','ultrafast','-g','100','-sc_threshold','0','-f','hls','-hls_time','4','-hls_playlist_type','vod','-hls_segment_filename',str(cls.root/'v_%03d.ts'),str(cls.root/'v.m3u8')])
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def test_full(self):self.assertTrue(first_packet_is_key(self.root/'v_000.ts'))
    def test_single_frame(self):self.assertTrue(first_packet_is_key(self.root/'v_001.ts'))
    def test_invalid(self):
        p=self.root/'bad.ts';p.write_bytes(b'\x00'*752)
        try: ok=first_packet_is_key(p)
        except ValueError: ok=False
        self.assertFalse(ok)
    def test_no_video(self):
        p=self.root/'audio.ts';run(['ffmpeg','-nostdin','-v','error','-y','-f','lavfi','-i','sine=frequency=440:duration=1','-c:a','aac','-f','mpegts',str(p)])
        self.assertFalse(first_packet_is_key(p))
    def test_flags(self):
        for flags,expected in [('K__',True),('___',False),('KC_',False),('',False)]:
            with patch('package_abr.run',return_value=json.dumps({'packets':[{'flags':flags},{'flags':'K__'}]})):
                self.assertEqual(first_packet_is_key('synthetic.ts'),expected)
    def test_no_packets(self):
        with patch('package_abr.run',return_value='{"packets":[]}'):self.assertFalse(first_packet_is_key('synthetic.ts'))
if __name__=='__main__':unittest.main(verbosity=2)
