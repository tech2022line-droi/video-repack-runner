import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from tail_keyframes import terminal_gop


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, timeout=90)
    if p.returncode:
        raise ValueError('media exit=' + str(p.returncode))
    return p.stdout.decode().strip()


def encrypt(key, iv, data):
    pad = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(pad.update(data) + pad.finalize()) + enc.finalize()


class TailKeyframes(unittest.TestCase):
    def test_real_hls_and_switch(self):
        for duration in ('4.04','8.04','12.04'):
            with self.subTest(duration=duration), tempfile.TemporaryDirectory() as d:
                root = Path(d); raw = root/'key'; key = os.urandom(16); raw.write_bytes(key)
                variants = []
                force, gop = terminal_gop(25,4,float(duration))
                for h in (360,720):
                    name = f'v{h}'; p = root/(name+'.m3u8')
                    vk, ak, profile = (800,96,'main') if h==360 else (2500,128,'high')
                    run(['ffmpeg','-nostdin','-v','error','-f','lavfi','-i',f'color=c=black:s=1280x720:r=25:d={duration}',
                         '-f','lavfi','-i',f'anullsrc=r=48000:cl=stereo:d={duration}', '-vf',f'fps=25,scale=-2:{h}:flags=lanczos,format=yuv420p',
                         '-c:v','libx264','-preset','slow','-threads','2','-profile:v',profile,'-crf','23','-maxrate',f'{vk}k','-bufsize',f'{int(vk*1.5)}k','-g',gop,'-sc_threshold','0',
                         '-force_key_frames',force,'-c:a','aac','-b:a',f'{ak}k','-ac','2','-ar','48000',
                         '-f','hls','-hls_time','4','-hls_playlist_type','vod','-hls_flags','independent_segments',
                         '-hls_segment_filename',str(root/(name+'_%03d.ts')),str(p)])
                    lines, segs, durs, inf = [], [], [], None
                    for l in p.read_text().splitlines():
                        if l.startswith('#EXTINF:'):
                            inf=l; durs.append(float(l[8:].split(',')[0])); continue
                        if l and not l.startswith('#'):
                            s=root/l; before=s.read_bytes()
                            self.assertGreaterEqual(len(before),8192)
                            plain=before; iv=os.urandom(16); cipher=encrypt(key,iv,plain)
                            s.write_bytes(cipher)
                            dec=Cipher(algorithms.AES(key),modes.CBC(iv)).decryptor(); unpad=padding.PKCS7(128).unpadder()
                            self.assertEqual(unpad.update(dec.update(cipher)+dec.finalize())+unpad.finalize(),plain)
                            segs.append((l,iv)); lines += [f'#EXT-X-KEY:METHOD=AES-128,URI="{raw.as_posix()}",IV=0x{iv.hex()}',inf]
                        lines.append(l)
                    p.write_text('\n'.join(lines)+'\n'); variants.append((segs,durs))
                    progress=run(['ffmpeg','-nostdin','-v','error','-xerror','-allowed_extensions','ALL','-protocol_whitelist','file,crypto,data','-i',str(p),'-map','0:v:0','-map','0:a:0','-progress','pipe:1','-nostats','-f','null','-'])
                    self.assertEqual([x for x in progress.splitlines() if x.startswith('frame=')][-1],f'frame={round(float(duration)*25)}')
                self.assertEqual(len(variants[0][0]),int(float(duration)//4))
                self.assertEqual(variants[0][1],variants[1][1])
                self.assertAlmostEqual(sum(variants[0][1]),float(duration),places=3)
                self.assertGreater(variants[0][1][-1],4)
                self.assertLessEqual(variants[0][1][-1],4.25)
                peaks=[max((root/s).stat().st_size*8/d for (s,_),d in zip(segs,durs)) for segs,durs in variants]
                averages=[sum((root/s).stat().st_size*8 for s,_ in segs)/sum(durs) for segs,durs in variants]
                self.assertLess(peaks[0],peaks[1]); self.assertLess(averages[0],averages[1])
                concat=['ffconcat version 1.0']
                for i in range(len(variants[0][0])):
                    s,iv=variants[i%2][0][i];concat += [f"file 'crypto:{(root/s).as_posix()}'", f'option key {key.hex()}', f'option iv {iv.hex()}']
                p=root/'switch.ffconcat';p.write_text('\n'.join(concat)+'\n')
                progress=run(['ffmpeg','-nostdin','-v','error','-xerror','-f','concat','-safe','0','-protocol_whitelist','file,crypto','-i',str(p),'-map','0:v:0','-map','0:a:0','-progress','pipe:1','-nostats','-f','null','-'])
                self.assertEqual([x for x in progress.splitlines() if x.startswith('frame=')][-1],f'frame={round(float(duration)*25)}')
                print(f'PASS duration={duration}: both encrypted renditions and original concat switch, all frames',flush=True)

    def test_timing_validation(self):
        for rate,seg,duration in ((0,4,8),(25,1,8),(25,4,0),(25,4,float('nan'))):
            with self.assertRaises(ValueError): terminal_gop(rate,seg,duration)
        self.assertEqual(terminal_gop(25,4,8.05,'8.04')[0], 'expr:gte(t,n_forced*4)*lt(t,7.790000000)')


if __name__=='__main__': unittest.main(verbosity=2)
