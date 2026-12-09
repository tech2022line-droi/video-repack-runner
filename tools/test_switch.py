import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from switch_verifier import verify_switch, NULL_TS, PROBE_MIN


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, timeout=90)
    if p.returncode:
        raise ValueError('media exit=' + str(p.returncode))
    return p.stdout.decode().strip()


def private_file(p, data):
    with os.fdopen(os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as f:
        f.write(data)


def entries(text, uri):
    import re
    result, iv = [], None
    for l in text.splitlines():
        if l.startswith('#EXT-X-KEY:'):
            m = re.fullmatch(r'#EXT-X-KEY:METHOD=AES-128,URI="([^"\r\n]+)",IV=0x([a-f0-9]{32})', l)
            assert m and m[1] == uri and iv is None
            iv = bytes.fromhex(m[2])
        elif l and not l.startswith('#'):
            assert iv is not None
            result.append((l, iv)); iv = None
    assert iv is None
    return result


def encrypt(key, iv, data):
    pad = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(pad.update(data) + pad.finalize()) + enc.finalize()


class Switch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = tempfile.TemporaryDirectory(); cls.root = Path(cls.t.name)
        cls.work = cls.root/'work'; cls.work.mkdir(); cls.priv = cls.root/'private'; cls.priv.mkdir(mode=0o700)
        cls.raw = cls.priv/'media.key'; cls.key = os.urandom(16); private_file(cls.raw, cls.key)
        cls.uri = '/api/hls-key/synthetic'; cls.variants = []; cls.clear = {}
        for h in (360, 720):
            name = f'v{h}'; p = cls.work/(name+'.m3u8')
            run(['ffmpeg','-nostdin','-v','error','-y','-f','lavfi','-i','color=c=black:s=1280x720:r=25:d=8.04',
                 '-f','lavfi','-i','anullsrc=r=48000:cl=stereo:d=8.04','-vf',f'scale=-2:{h}',
                 '-c:v','libx264','-preset','slow','-threads','2','-g','100','-sc_threshold','0',
                 '-force_key_frames','expr:gte(t,n_forced*4)','-c:a','aac','-ac','2','-ar','48000',
                 '-f','hls','-hls_time','4','-hls_playlist_type','vod','-hls_flags','independent_segments',
                 '-hls_segment_filename',str(cls.work/(name+'_%03d.ts')),str(p)])
            lines, segs, durs, pending = [], [], [], None
            for l in p.read_text().splitlines():
                if l.startswith('#EXTINF:'):
                    pending=l; durs.append(float(l[8:].split(',')[0])); continue
                if l and not l.startswith('#'):
                    segs.append(l); iv=os.urandom(16); s=cls.work/l; cls.clear[l]=s.read_bytes()
                    s.write_bytes(encrypt(cls.key, iv, cls.clear[l]))
                    lines += [f'#EXT-X-KEY:METHOD=AES-128,URI="{cls.uri}",IV=0x{iv.hex()}',pending]
                lines.append(l)
            p.write_text('\n'.join(lines)+'\n'); cls.variants.append({'name':name,'segments':segs,'durations':durs})
    @classmethod
    def tearDownClass(cls): cls.t.cleanup()
    def go(self, variants=None, runner=run, raw=None):
        return verify_switch(self.work,variants or self.variants,raw or self.raw,self.uri,runner,entries,private_file)
    def test_strict_real_decode_and_unchanged(self):
        before={p.name:hashlib.sha256(p.read_bytes()).digest() for p in self.work.iterdir()}
        captured=[]
        def runner(cmd):
            check=Path(cmd[cmd.index('-i')+1]); probe=list(check.parent.glob('probe-*.ts'))
            self.assertEqual(len(probe),1)
            data=probe[0].read_bytes(); tail=self.clear['v360_002.ts']
            self.assertTrue(data.startswith(tail)); self.assertGreaterEqual(len(data),PROBE_MIN)
            self.assertEqual(data[len(tail):],NULL_TS*((len(data)-len(tail))//188))
            self.assertEqual(probe[0].stat().st_mode & 0o777,0o600)
            self.assertIn('-xerror',cmd); self.assertIn('0:a:0',cmd); self.assertIn('0:v:0',cmd)
            p=subprocess.run(cmd[:-3]+['-progress','pipe:1','-nostats']+cmd[-3:],capture_output=True,timeout=90)
            self.assertEqual(p.returncode,0); captured.extend(p.stdout.decode().splitlines()); return ''
        r=self.go(runner=runner)
        self.assertEqual(r['switches'],2);self.assertEqual(r['path'],['v360','v720','v360']);self.assertEqual(r['private_probe_padded_segments'],1)
        self.assertEqual([x for x in captured if x.startswith('frame=')][-1],'frame=201')
        self.assertEqual(before,{p.name:hashlib.sha256(p.read_bytes()).digest() for p in self.work.iterdir()});self.assertFalse(list(self.priv.glob('.switch-*')))
    def test_wrong_key(self):
        p=self.priv/'wrong.key'; p.write_bytes(os.urandom(16))
        with self.assertRaises(ValueError):self.go(raw=p)
        self.assertFalse(list(self.priv.glob('.switch-*')))
    def test_invalid_small_ciphertext(self):
        p=self.work/'v360_002.ts';orig=p.read_bytes()
        try:
            iv=entries((self.work/'v360.m3u8').read_text(),self.uri)[2][1];p.write_bytes(encrypt(self.key,iv,b'not transport stream'))
            with self.assertRaisesRegex(ValueError,'Invalid decrypted'):self.go()
        finally:p.write_bytes(orig)
    def test_corrupt_large_segment(self):
        p=self.work/'v720_001.ts';orig=p.read_bytes()
        try:
            p.write_bytes(b'\x00'*len(orig))
            with self.assertRaises(ValueError):self.go()
        finally:p.write_bytes(orig)
    def test_bad_inventory(self):
        vs=[dict(x) for x in self.variants];vs[0]['segments']=list(reversed(vs[0]['segments']))
        with self.assertRaisesRegex(ValueError,'inventory'):self.go(vs)
    def test_failure_cleanup(self):
        def fail(_):raise ValueError('decoder failed')
        with self.assertRaisesRegex(ValueError,'decoder failed'):self.go(runner=fail)
        self.assertFalse(list(self.priv.glob('.switch-*')))
    def test_single_rendition(self):
        self.assertEqual(self.go(self.variants[:1]),{'skipped':'single rendition'})

if __name__=='__main__':unittest.main(verbosity=2)
