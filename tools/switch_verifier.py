"""Strict concat decode with private TS probe padding for tiny encrypted segments."""
import re
import tempfile
from pathlib import Path


# MPEG-TS null packets (PID 0x1FFF) carry no video, audio or timestamps.
NULL_TS = b'\x47\x1f\xff\x10' + b'\xff' * 184
PROBE_MIN = 8192


def verify_switch(work, variants, raw, uri, run, segment_ivs, private_file):
    if len(variants) < 2:
        return {'skipped': 'single rendition'}
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding
    work, raw = Path(work), Path(raw)
    per = [segment_ivs((work / f'{x["name"]}.m3u8').read_text(encoding='utf-8'), uri) for x in variants]
    count = len(variants[0]['durations'])
    if count < 1 or any(len(entries) != count or [s for s, _ in entries] != x['segments'] for x, entries in zip(variants, per)):
        raise ValueError('Switch segment inventory mismatch')
    order = list(range(len(variants))) + list(range(len(variants) - 2, 0, -1))
    key = raw.read_bytes()
    if len(key) != 16:
        raise ValueError('Invalid switch key')
    path, padded = [], 0
    # The temporary playlist and any decrypted probe copies stay in the private key directory.
    with tempfile.TemporaryDirectory(prefix='.switch-', dir=raw.parent) as tmp:
        tmp = Path(tmp)
        lines = ['ffconcat version 1.0']
        def quote(p):
            value = str(p)
            if '\n' in value or '\r' in value:
                raise ValueError('Invalid switch path')
            return "'" + value.replace("'", "'\\''") + "'"
        for i in range(count):
            r = order[i % len(order)]
            s, iv = per[r][i]
            if not re.fullmatch(r'v\d{3,4}_\d{3,4}\.ts', s) or not s.startswith(variants[r]['name'] + '_') or len(iv) != 16:
                raise ValueError('Invalid switch segment')
            src = work / s
            if src.is_symlink() or not src.is_file():
                raise ValueError('Missing switch segment')
            size = src.stat().st_size
            if size < 16 or size % 16:
                raise ValueError('Invalid switch ciphertext size')
            path.append(variants[r]['name'])
            if size < PROBE_MIN:
                # Small static/silent tail segments can be valid TS but too short for
                # FFmpeg concat's nested automatic demuxer probe. Decrypt the actual
                # selected ciphertext, strictly remove PKCS#7, and retain every TS
                # byte. Append only transport null packets to a PRIVATE probe copy.
                cipher = src.read_bytes()
                if len(cipher) != size:
                    raise ValueError('Switch segment changed')
                dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
                unpad = padding.PKCS7(128).unpadder()
                plain = unpad.update(dec.update(cipher) + dec.finalize()) + unpad.finalize()
                if not plain or len(plain) % 188 or any(plain[n] != 0x47 for n in range(0, len(plain), 188)):
                    raise ValueError('Invalid decrypted switch transport stream')
                probe = tmp / f'probe-{i:04d}.ts'
                padding_count = max(0, (PROBE_MIN - len(plain) + 187) // 188)
                private_file(probe, plain + NULL_TS * padding_count)
                lines.append('file ' + quote(probe))
                padded += 1
            else:
                lines += ['file ' + quote('crypto:' + str(src)), f'option key {key.hex()}', f'option iv {iv.hex()}']
        check = tmp / 'switch.ffconcat'
        private_file(check, ('\n'.join(lines) + '\n').encode())
        # Decode the entire alternating rendition path; video and audio are mandatory.
        run(['ffmpeg', '-nostdin', '-v', 'error', '-xerror', '-f', 'concat', '-safe', '0', '-protocol_whitelist', 'file,crypto',
             '-i', str(check), '-map', '0:v:0', '-map', '0:a:0', '-f', 'null', '-'])
    return {'decoded': True, 'switches': sum(a != b for a, b in zip(path, path[1:])), 'path': path, 'private_probe_padded_segments': padded}
