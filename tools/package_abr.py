#!/usr/bin/env python3
"""Isolated multi-rendition (ABR) AES-128 HLS packager. Never modifies the source.

Additive to tools/package_hls.py (single-rendition stream copy), which stays unchanged.
Output layout is FLAT so that segment names still match the existing Worker SEGMENT
pattern: index.m3u8 (master), v<height>.m3u8 (variant playlists), v<height>_NNN.ts.
One random 128-bit key per asset, shared by all renditions so quality switches need
no extra key request. Every segment gets its OWN random 128-bit explicit IV (EXT-X-KEY ...,IV=0x..
before each segment), gated unique across all segments of all renditions. Implicit media-sequence
IVs are NOT used here: with one shared key they would repeat the same (key, IV) pair in every
rendition (fixed after review of 2f8a8f2 in #24).
AES-128 HLS is not DRM and cannot prevent screen recording.
"""
import argparse, hashlib, json, os, re, secrets, subprocess, sys, tempfile, time
from pathlib import Path
from fractions import Fraction

# height -> (video kbps, audio kbps, H.264 profile). Rungs above the source height are dropped (no upscaling).
LADDER = {360: (800, 96, 'main'), 540: (1400, 128, 'high'), 720: (2500, 128, 'high'), 1080: (4500, 160, 'high')}
ASSET = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
MAX_SEGMENTS = 2000
VARIANT = re.compile(r'v\d{3,4}\.m3u8')
SEGMENT_NAME = re.compile(r'v\d{3,4}_\d{3,4}\.ts')
KEYLINE = re.compile(r'#EXT-X-KEY:METHOD=AES-128,URI="([^"\r\n]+)",IV=0x([0-9a-f]{32})')

def digest(p):
    h = hashlib.sha256()
    with Path(p).open('rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''): h.update(b)
    return h.hexdigest()

def fingerprint(p):
    s = Path(p).stat(); return (s.st_size, s.st_mtime_ns, digest(p))

def media_failure(cmd, returncode=None, timed_out=False):
    # Never include arguments, stdout or stderr: they can contain keys or private paths.
    if cmd[0] == 'ffprobe':
        stage = 'seek-probe' if '-read_intervals' in cmd else 'probe'
    elif cmd[0] == 'ffmpeg':
        stage = 'switch-decode' if 'concat' in cmd else ('encode' if 'libx264' in cmd else 'decode')
    else:
        stage = 'media'
    result = 'timeout' if timed_out else 'exit=' + str(int(returncode))
    return 'Media command failed (' + stage + ', ' + result + '); source unchanged'

def run(cmd, timeout=7200):
    try:
        r = subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    except subprocess.CalledProcessError as e:
        raise ValueError(media_failure(cmd, e.returncode)) from None
    except subprocess.TimeoutExpired:
        raise ValueError(media_failure(cmd, timed_out=True)) from None
    return r.stdout.decode('utf-8', errors='replace').strip()

LOCAL = ['-allowed_extensions', 'ALL', '-protocol_whitelist', 'file,crypto,data']

def probe(p, local=False):
    return json.loads(run(['ffprobe', '-v', 'error', *(LOCAL if local else []), '-show_streams', '-show_format', '-of', 'json', str(p)]))

def private_file(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as f: f.write(data)

def overlap(a, b): return a == b or a in b.parents or b in a.parents

def avc_codec(stream):
    prof = {'Baseline': (0x42, 0xE0), 'Constrained Baseline': (0x42, 0xE0), 'Main': (0x4D, 0x40), 'High': (0x64, 0x00)}.get(stream.get('profile'))
    if not prof or not stream.get('level'): raise ValueError('Unexpected H.264 profile/level in rendition')
    return 'avc1.%02X%02X%02X' % (prof[0], prof[1], int(stream['level']))

def fps_of(stream):
    n, d = (stream.get('avg_frame_rate') or '0/1').split('/')
    return float(n) / float(d) if float(d) else 0.0

def output_rate(stream):
    avg = fps_of(stream)
    if not 1 <= avg <= 120: raise ValueError('Unsupported source frame rate')
    nominal = Fraction(stream.get('r_frame_rate') or '0/1')
    if 1 <= nominal <= 120 and abs(float(nominal) - avg) <= 0.1:
        return nominal
    return Fraction(round(avg), 1)


def plan(src_height, heights=None):
    wanted = sorted(heights or LADDER)
    if any(h not in LADDER for h in wanted): raise ValueError('Unsupported rendition height')
    rungs = [h for h in wanted if h <= src_height]
    # Low-resolution sources still get one rendition at (even-rounded) source height.
    if not rungs: rungs = [src_height - src_height % 2]
    return rungs

def parse_playlist(text, prefix):
    lines = text.strip().splitlines()
    segs = [x for x in lines if x and not x.startswith('#')]
    if (not lines or lines[0] != '#EXTM3U' or lines[-1] != '#EXT-X-ENDLIST' or '#EXT-X-MEDIA-SEQUENCE:0' not in lines
            or any(x.startswith('#EXT-X-KEY') for x in lines) or not segs or len(segs) > MAX_SEGMENTS
            or len(set(segs)) != len(segs) or any(not re.fullmatch(prefix + r'_\d{3,4}\.ts', s) for s in segs)):
        raise ValueError('Unexpected rendition playlist')
    durs = [float(x.split(':', 1)[1].split(',', 1)[0]) for x in lines if x.startswith('#EXTINF:')]
    if len(durs) != len(segs): raise ValueError('Unexpected rendition playlist')
    return lines, segs, durs

def new_iv(used):
    # Fresh random IV per segment; the asset-wide set makes reuse impossible even in the 2^-128 collision case.
    while True:
        iv = secrets.token_bytes(16)
        if iv not in used and int.from_bytes(iv, 'big') >= MAX_SEGMENTS: used.add(iv); return iv

def segment_ivs(text, uri=None):
    """Strict per-segment parse of a packaged variant playlist: exactly one explicit-IV key line before every segment."""
    out, pending = [], None
    for line in text.strip().splitlines():
        if line.startswith('#EXT-X-KEY'):
            m = KEYLINE.fullmatch(line)
            if not m or pending is not None or (uri is not None and m.group(1) != uri): raise ValueError('Unexpected key line')
            pending = bytes.fromhex(m.group(2))
        elif line and not line.startswith('#'):
            if pending is None: raise ValueError('Segment without its own explicit IV')
            out.append((line, pending)); pending = None
    if pending is not None or not out: raise ValueError('Unexpected key line')
    return out

def audit_ivs(asset_dir, uri=None):
    """Asset-wide gate: every segment of every rendition has an explicit IV and no IV repeats anywhere."""
    asset_dir = Path(asset_dir); seen = {}; total = 0
    variants = sorted(p for p in asset_dir.iterdir() if VARIANT.fullmatch(p.name))
    if not variants: raise ValueError('No variant playlists')
    for v in variants:
        for seg, iv in segment_ivs(v.read_text(encoding='utf-8'), uri):
            total += 1
            if iv in seen: raise ValueError(f'IV reused: {seen[iv]} and {v.name}:{seg}')
            if int.from_bytes(iv, 'big') < MAX_SEGMENTS: raise ValueError('IV looks like a media-sequence number')
            seen[iv] = f'{v.name}:{seg}'
    return {'variants': len(variants), 'segments': total, 'unique_ivs': len(seen)}

def verify_encrypted_segment(key, iv, src, dst):
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    ciphertext = dst.read_bytes()
    if len(ciphertext) < 16 or len(ciphertext) % 16:
        raise ValueError('Invalid encrypted segment length')
    try:
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        unpad = padding.PKCS7(128).unpadder()
        plain = unpad.update(dec.update(ciphertext) + dec.finalize()) + unpad.finalize()
    except ValueError:
        raise ValueError('Encrypted segment verification failed') from None
    if plain != src.read_bytes(): raise ValueError('Encrypted segment differs from source')


def encrypt_segment(key, iv, src, dst):
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    pad = padding.PKCS7(128).padder()
    with src.open('rb') as i, dst.open('xb') as o:
        for b in iter(lambda: i.read(1024 * 1024), b''): o.write(enc.update(pad.update(b)))
        o.write(enc.update(pad.finalize()) + enc.finalize())
    verify_encrypted_segment(key, iv, src, dst)

def first_packet_is_key(path):
    out = run(['ffprobe', '-v', 'error', '-select_streams', 'v:0', '-read_intervals', '%+#1', '-show_entries', 'packet=flags', '-of', 'csv=p=0', str(path)])
    return out.startswith('K')

def package(source, asset, output, keys, heights=None, segment_seconds=4, preset='medium', key_uri='/api/hls-key/{asset_id}', crf=None):
    if not ASSET.fullmatch(asset): raise ValueError('Invalid asset ID')
    if not (2 <= int(segment_seconds) <= 10): raise ValueError('Segment length must be 2..10 s')
    if not re.fullmatch(r'/[A-Za-z0-9/_{}.-]{1,200}', key_uri) or '..' in key_uri: raise ValueError('Key URI must be a same-origin path')
    uri = key_uri.replace('{asset_id}', asset)
    source = Path(source).resolve(strict=True); output = Path(output).resolve(); keys = Path(keys).resolve()
    if overlap(output, keys) or source.is_relative_to(output) or source.is_relative_to(keys):
        raise ValueError('Use separate source, output and private-key directories')
    output.mkdir(parents=True, exist_ok=True); keys.mkdir(parents=True, exist_ok=True, mode=0o700)
    final = output / asset; finalkey = keys / (asset + '.hex'); lock = output / (asset + '.lock')
    if final.exists() or finalkey.exists(): raise ValueError('Asset or key already exists; refusing overwrite')
    private_file(lock, b'packaging\n')
    t0 = time.monotonic()
    try:
        start = fingerprint(source); info = probe(source)
        v = [s for s in info['streams'] if s['codec_type'] == 'video']; a = [s for s in info['streams'] if s['codec_type'] == 'audio']
        if len(v) != 1 or len(a) != 1: raise ValueError('Exactly one video and one audio stream required')
        src_dur = float(info['format']['duration']); src_h = int(v[0]['height']); rate = output_rate(v[0]); fps = float(rate)
        if src_dur <= 0 or fps <= 0: raise ValueError('Unreadable source timing')
        rungs = plan(src_h, heights); seg = int(segment_seconds)
        key = secrets.token_bytes(16)
        with tempfile.TemporaryDirectory(prefix='.tl-abr-', dir=output) as temp, tempfile.TemporaryDirectory(prefix='.tl-abrkey-', dir=keys) as kt:
            work = Path(temp); priv = Path(kt); raw = priv / 'media.key'; private_file(raw, key)
            clear = priv / 'clear'; clear.mkdir(mode=0o700)
            variants = []; used_ivs = set()
            for h in rungs:
                vk, ak, profile = LADDER.get(h, (min(800, max(200, h * 2)), 96, 'main')); name = f'v{h}'
                t = time.monotonic()
                # Identical forced keyframe times in every rendition => aligned segment boundaries for seamless switching.
                run(['ffmpeg', '-nostdin', '-v', 'error', '-n', '-i', str(source), '-map', '0:v:0', '-map', '0:a:0',
                     '-vf', f'fps={rate},scale=-2:{h}:flags=lanczos,format=yuv420p', '-c:v', 'libx264', '-preset', preset, '-profile:v', profile,
                     # crf=None keeps the original fixed-bitrate rungs. With crf, quality-based rate control is capped at the
                     # rung bitrate: same ceiling, far smaller files for screen/board recordings (owner size request 2026-12-08).
                     *(['-b:v', f'{vk}k', '-maxrate', f'{int(vk * 1.1)}k', '-bufsize', f'{int(vk * 1.5)}k'] if crf is None else
                       ['-crf', str(int(crf)), '-maxrate', f'{vk}k', '-bufsize', f'{int(vk * 1.5)}k']),
                     '-force_key_frames', f'expr:gte(t,n_forced*{seg})', '-sc_threshold', '0', '-g', str(max(1, round(fps * seg))),
                     '-c:a', 'aac', '-b:a', f'{ak}k', '-ac', '2', '-ar', '48000',
                     '-f', 'hls', '-hls_time', str(seg), '-hls_playlist_type', 'vod', '-hls_flags', 'independent_segments',
                     '-hls_segment_filename', str(clear / f'{name}_%03d.ts'), str(clear / f'{name}.m3u8')])
                lines, segs, durs = parse_playlist((clear / f'{name}.m3u8').read_text(encoding='utf-8'), name)
                ivs = {}
                for s in segs:
                    if not first_packet_is_key(clear / s): raise ValueError('Segment does not start on a keyframe')
                    ivs[s] = new_iv(used_ivs); encrypt_segment(key, ivs[s], clear / s, work / s)
                # One key line per segment: same key URI, that segment's own IV (EXT-X-VERSION >= 2 required).
                out, last_inf = [], None
                for x in lines:
                    if x.startswith('#EXT-X-VERSION:'): x = '#EXT-X-VERSION:%d' % max(3, int(x.split(':')[1]))
                    if x.startswith('#EXTINF:'): last_inf = x; continue
                    if x and not x.startswith('#'):
                        out += [f'#EXT-X-KEY:METHOD=AES-128,URI="{uri}",IV=0x{ivs[x].hex()}', last_inf]
                    out.append(x)
                lines = out
                (work / f'{name}.m3u8').write_text('\n'.join(lines) + '\n', encoding='utf-8')
                sizes = [(work / s).stat().st_size for s in segs]
                rp = probe(clear / segs[0])['streams']; rv = next(s for s in rp if s['codec_type'] == 'video')
                variants.append({'name': name, 'height': h, 'width': int(rv['width']), 'codecs': f'{avc_codec(rv)},mp4a.40.2',
                                 'segments': segs, 'durations': durs, 'sizes': sizes, 'encode_seconds': round(time.monotonic() - t, 2),
                                 'peak_bps': max(int(sz * 8 / d) for sz, d in zip(sizes, durs) if d > 0),
                                 'avg_bps': int(sum(sizes) * 8 / sum(durs))})
            # Alignment gate: every rendition must have identical segment count and boundaries.
            ref = variants[0]['durations']
            for x in variants[1:]:
                if len(x['durations']) != len(ref) or any(abs(p - q) > 0.05 for p, q in zip(ref, x['durations'])):
                    raise ValueError('Rendition segment boundaries are not aligned')
            master = ['#EXTM3U', '#EXT-X-VERSION:3', '#EXT-X-INDEPENDENT-SEGMENTS']
            for x in sorted(variants, key=lambda y: y['avg_bps']):
                master += [f'#EXT-X-STREAM-INF:BANDWIDTH={x["peak_bps"]},AVERAGE-BANDWIDTH={x["avg_bps"]},'
                           f'RESOLUTION={x["width"]}x{x["height"]},FRAME-RATE={fps:.3f},CODECS="{x["codecs"]}"', f'{x["name"]}.m3u8']
            (work / 'index.m3u8').write_text('\n'.join(master) + '\n', encoding='utf-8')
            checks = validate(work, variants, raw, uri, src_dur, key, seg)
            checks['iv_audit'] = audit_ivs(work, uri)
            if checks['iv_audit']['unique_ivs'] != sum(len(x['segments']) for x in variants): raise ValueError('IV audit mismatch')
            checks['cross_rendition_switch'] = switch_check(work, variants, raw, uri)
            if start != fingerprint(source): raise ValueError('Source changed during packaging')
            expected = {'index.m3u8'} | {f'{x["name"]}.m3u8' for x in variants} | {s for x in variants for s in x['segments']}
            if {p.name for p in work.iterdir()} != expected: raise ValueError('Unexpected output file')
            report = {'asset_id': asset, 'source_bytes': start[0], 'source_sha256': start[2], 'source_unchanged': True,
                      'source_height': src_h, 'source_duration_s': src_dur, 'segment_seconds': seg, 'key_uri': uri,
                      'encryption': 'AES-128 HLS, one key per asset shared by renditions (not DRM)', 'iv_mode': 'explicit random 128-bit IV per segment, unique across all renditions',
                      'renditions': [{k: x[k] for k in ('name', 'width', 'height', 'codecs', 'avg_bps', 'peak_bps', 'encode_seconds')} | {'segments': len(x['segments']), 'bytes': sum(x['sizes'])} for x in variants],
                      'checks': checks, 'key_in_assets': False, 'package_seconds': round(time.monotonic() - t0, 2),
                      'files': {n: {'size': (work / n).stat().st_size, 'sha256': digest(work / n)} for n in sorted(expected)}}
            private_file(finalkey, (key.hex() + '\n').encode())
            os.rename(work, final)
            return report
    finally:
        lock.unlink(missing_ok=True)

def switch_check(work, variants, raw, uri):
    """Player-independent switching proof: a playlist that changes rendition at EVERY segment boundary
    (cycling through the ladder, each segment with its own key line) must decode with zero errors."""
    if len(variants) < 2: return {'skipped': 'single rendition'}
    per = [segment_ivs((work / f'{x["name"]}.m3u8').read_text(encoding='utf-8'), uri) for x in variants]
    order = list(range(len(variants))) + list(range(len(variants) - 2, 0, -1))
    # Each segment is opened as its own input (like a player re-initialising its demuxer on a level switch)
    # through the crypto protocol with the key and THAT segment's playlist IV; -xerror fails on any bad packet.
    key = raw.read_bytes().hex(); lines = ['ffconcat version 1.0']; path = []
    for i in range(len(variants[0]['durations'])):
        r = order[i % len(order)]; s, iv = per[r][i]; path.append(variants[r]['name'])
        lines += [f"file 'crypto:{(work / s).as_posix()}'", f'option key {key}', f'option iv {iv.hex()}']
    check = raw.parent / 'switch.ffconcat'; private_file(check, ('\n'.join(lines) + '\n').encode())
    try: run(['ffmpeg', '-nostdin', '-v', 'error', '-xerror', '-f', 'concat', '-safe', '0', '-protocol_whitelist', 'file,crypto',
              '-i', str(check), '-f', 'null', '-'])
    finally: check.unlink(missing_ok=True)
    return {'decoded': True, 'switches': sum(a != b for a, b in zip(path, path[1:])), 'path': path}

def verify_output(asset_dir, report):
    """Integrity gate for publication/registry (A): exact file set, allowlisted names, sha256 + size of every
    file, master references only listed variants, every variant passes the asset-wide IV audit."""
    d = Path(asset_dir); files = report['files']
    names = {p.name for p in d.iterdir()}
    if names != set(files): raise ValueError('File set differs from report')
    for n in names:
        if not (n == 'index.m3u8' or VARIANT.fullmatch(n) or SEGMENT_NAME.fullmatch(n)): raise ValueError('Name not allowlisted')
        if (d / n).stat().st_size != files[n]['size'] or digest(d / n) != files[n]['sha256']: raise ValueError(f'Integrity mismatch: {n}')
    refs = [x for x in (d / 'index.m3u8').read_text(encoding='utf-8').splitlines() if x and not x.startswith('#')]
    if not refs or any(not VARIANT.fullmatch(r) or r not in names for r in refs) or len(set(refs)) != len(refs): raise ValueError('Master references unexpected playlist')
    for r in refs:
        for seg, _ in segment_ivs((d / r).read_text(encoding='utf-8'), report['key_uri']):
            if seg not in names or not seg.startswith(r[:-5] + '_'): raise ValueError('Variant references foreign segment')
    return audit_ivs(d, report['key_uri']) | {'files_verified': len(names)}

def validate(work, variants, raw, uri, src_dur, key, seg):
    checks = {}
    for x in variants:
        for s in x['segments']:
            b = (work / s).read_bytes()
            # CBC ciphertext can coincidentally contain TS sync bytes. encrypt_segment already
            # verified every segment by decrypting it and comparing it to the original bytes.
            if len(b) < 16 or len(b) % 16: raise ValueError('Invalid encrypted segment length')
            if key in b or key.hex().encode() in b: raise ValueError('Key material found in publishable assets')
        pl = (work / f'{x["name"]}.m3u8').read_text(encoding='utf-8')
        if key.hex() in pl: raise ValueError('Key material found in playlist')
        check = work / f'.check-{x["name"]}.m3u8'
        check.write_text(pl.replace(f'URI="{uri}",', f'URI="{raw.as_posix()}",'), encoding='utf-8')
        try:
            # Full decode through the decrypted path; any corrupt packet fails the gate.
            run(['ffmpeg', '-nostdin', '-v', 'error', '-xerror', *LOCAL, '-i', str(check), '-f', 'null', '-'])
            fmt = probe(check, local=True)['format']; dur = float(fmt['duration']); t0 = float(fmt.get('start_time') or 0)
            if abs(dur - src_dur) > 0.35: raise ValueError('Rendition duration mismatch')
            # Seek accuracy: decode one frame at ~60% and verify its timestamp is near the target.
            target = round(src_dur * 0.6, 2)
            pts = run(['ffprobe', '-v', 'error', *LOCAL, '-read_intervals', f'{target + t0}%+#1', '-select_streams', 'v:0',
                       '-show_entries', 'frame=pts_time', '-of', 'csv=p=0', str(check)]).splitlines()
            # MPEG-TS timestamps start at start_time (~1.4 s); report the seek relative to presentation start.
            got = float(pts[0].split(',')[0]) - t0 if pts else -1  # FFmpeg 8 csv may append an empty field
        finally:
            check.unlink(missing_ok=True)
        checks[x['name']] = {'decoded': True, 'duration_s': round(dur, 3), 'seek_target_s': target, 'seek_first_frame_s': round(got, 3),
                             'seek_within_one_segment': -0.05 <= target - got <= seg + 0.1}
        if not checks[x['name']]['seek_within_one_segment']: raise ValueError('Seek landed outside the target segment')
    return checks

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('source', help='source MP4, or the packaged asset directory with --verify-report')
    p.add_argument('--verify-report', help='verify a packaged asset directory against its JSON report; packages nothing')
    p.add_argument('--asset-id'); p.add_argument('--output-dir'); p.add_argument('--key-dir')
    p.add_argument('--heights', default='', help='comma list from 360,540,720,1080 (default: all <= source)')
    p.add_argument('--segment-seconds', type=int, default=4); p.add_argument('--preset', default='medium')
    p.add_argument('--crf', type=int, choices=range(18, 29), default=None, help='quality-based rate control capped at the rung bitrate')
    p.add_argument('--key-uri', default='/api/hls-key/{asset_id}')
    a = p.parse_args()
    if a.verify_report:
        print(json.dumps(verify_output(a.source, json.loads(Path(a.verify_report).read_text())), indent=2)); return
    if not (a.asset_id and a.output_dir and a.key_dir): p.error('--asset-id, --output-dir and --key-dir are required to package')
    hs = [int(x) for x in a.heights.split(',') if x] or None
    print(json.dumps(package(a.source, a.asset_id, a.output_dir, a.key_dir, hs, a.segment_seconds, a.preset, a.key_uri, a.crf), indent=2))

if __name__ == '__main__':
    try: main()
    except Exception as e:
        print('FAILED:', str(e) if isinstance(e, ValueError) else type(e).__name__, file=sys.stderr); sys.exit(1)
