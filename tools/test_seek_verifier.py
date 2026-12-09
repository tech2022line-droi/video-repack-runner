import json, os, re, subprocess, tempfile, unittest
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from seek_verifier import verify_hls_seek
LOCAL=['-allowed_extensions','ALL','-protocol_whitelist','file,crypto,data']

def run(cmd):
    p=subprocess.run(cmd,capture_output=True,timeout=60)
    if p.returncode: raise ValueError('media command failed')
    return p.stdout.decode()

def entries(text,uri):
    out=[];iv=None
    for line in text.splitlines():
        if line.startswith('#EXT-X-KEY:'):
            m=re.fullmatch(r'#EXT-X-KEY:METHOD=AES-128,URI="([^"\r\n]+)",IV=0x([a-f0-9]{32})',line)
            assert m and m[1]==uri
            iv=bytes.fromhex(m[2])
        elif line and not line.startswith('#'):
            assert iv is not None
            out.append((line,iv));iv=None
    return out

class Seek(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t=tempfile.TemporaryDirectory();cls.root=Path(cls.t.name); cls.raw=cls.root/'key.bin'; cls.key=os.urandom(16);cls.raw.write_bytes(cls.key);cls.uri='/api/hls-key/synthetic'
        run(['ffmpeg','-hide_banner','-v','error','-y','-f','lavfi','-i','testsrc2=size=160x90:rate=30000/1001:duration=12.4','-f','lavfi','-i','sine=frequency=440:sample_rate=48000:duration=12.4','-c:v','libx264','-preset','ultrafast','-g','120','-sc_threshold','0','-c:a','aac','-f','hls','-hls_time','4','-hls_playlist_type','vod','-hls_flags','independent_segments','-hls_segment_filename',str(cls.root/'v360_%03d.ts'),str(cls.root/'v360.m3u8')])
        p=cls.root/'v360.m3u8';lines=p.read_text().splitlines();seg=[];dur=[];out=[];pending=None
        for l in lines:
            if l.startswith('#EXTINF:'): pending=l;dur.append(float(l[8:].split(',')[0]));continue
            if l and not l.startswith('#'):
                seg.append(l);iv=os.urandom(16);s=cls.root/l;pad=padding.PKCS7(128).padder();d=pad.update(s.read_bytes())+pad.finalize();enc=Cipher(algorithms.AES(cls.key),modes.CBC(iv)).encryptor();s.write_bytes(enc.update(d)+enc.finalize());out += [f'#EXT-X-KEY:METHOD=AES-128,URI="{cls.uri}",IV=0x{iv.hex()}',pending]
            out.append(l)
        p.write_text('\n'.join(out)+'\n');cls.variant={'name':'v360','segments':seg,'durations':dur};cls.original=p.read_bytes()
    @classmethod
    def tearDownClass(cls):cls.t.cleanup()
    def go(self, v=None, source=12.4, raw=None):return verify_hls_seek(self.root,v or self.variant,raw or self.raw,self.uri,source,4,run,LOCAL,entries)
    def test_real_encrypted_seek(self):
        r=self.go();self.assertEqual(r['seek_segment_index'],1);self.assertAlmostEqual(r['seek_first_frame_s'],4.004,places=2);self.assertTrue(r['seek_within_one_segment'])
    def test_wrong_timeline(self):
        v={**self.variant,'durations':[3.5]+self.variant['durations'][1:]}
        with self.assertRaisesRegex(ValueError,'outside the target'):self.go(v)
    def test_wrong_segment_identity(self):
        v={**self.variant,'segments':list(reversed(self.variant['segments']))}
        with self.assertRaisesRegex(ValueError,'identity mismatch'):self.go(v)
    def test_wrong_key(self):
        p=self.root/'wrong.bin';p.write_bytes(os.urandom(16))
        with self.assertRaises(ValueError):self.go(raw=p)
    def test_out_of_bounds(self):
        with self.assertRaisesRegex(ValueError,'outside playlist'):self.go(source=100)
    def test_corrupt_encrypted_segment(self):
        p=self.root/self.variant['segments'][1];orig=p.read_bytes()
        try:
            p.write_bytes(b'\x00'*len(orig))
            with self.assertRaises(ValueError):self.go()
        finally:p.write_bytes(orig)
    def test_no_temporary_playlist_left(self):
        self.go();self.assertFalse(list(self.root.glob('.seek-*')))
if __name__=='__main__':unittest.main(verbosity=2)
