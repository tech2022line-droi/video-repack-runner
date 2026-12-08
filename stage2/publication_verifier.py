"""Stage 2 (Codex #31 B1/B2): authoritative offline publication verifier + verifier-gated registry batches.

Nothing here contacts Cloudflare, writes media, or prints keys. Synthetic/local evidence only until owner approval.

verify_publication() is the ONLY producer of a trusted verification report. It proves, from the exact bytes on disk:
  * identity: publication_asset_id = H(source_asset_id, source byte SHA, profile SHA, generation) (TRACK01 v2 formula);
    canonical profile -> profile_sha256; packager report pinned by a trusted digest and bound to the source SHA;
    the AES-GCM key envelope (AAD = asset/version/kid) opens with the supplied KEK and names this publication, disabled;
  * structure (SEC-048 verify_abr, unchanged contract): master -> every variant -> every segment, exact object inventory
    (no missing/orphan), contiguous numbering, SHA-256 + size of every object, private snapshot reads, decrypt + TS sync,
    cross-rendition explicit-IV uniqueness, EXTINF alignment;
  * semantics (new): each decrypted segment is probed: one H.264 + one AAC-LC stream, width/height == RESOLUTION,
    profile_idc/level == CODECS, frame rate == FRAME-RATE, segment starts on a key frame, decoded segment start/length
    == EXTINF, starts aligned across renditions, BANDWIDTH/AVERAGE-BANDWIDTH == bytes/EXTINF actually measured,
    ladder strictly increasing, heights == profile ladder (no upscale), total duration == packager source duration;
  * packager report renditions == the master and the measured values.
The trusted report binds everything above (no media key, no KEK). Its SHA-256 is the publication report_sha256.

reserve_statements()/seal_statements() take the raw inputs and RE-RUN verify_publication themselves: a caller cannot
substitute a boolean, a proof dict or a SQL row count for verifier success. SQL triggers stay defense-in-depth only.
"""
import hashlib, hmac, json, math, os, re, subprocess, sys, tempfile
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEC032 = HERE.parent / 'sec032'
sys.path.insert(0, str(SEC032))
from cryptography.hazmat.primitives import padding  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from abr_playlist_contract import STREAM, master as parse_master, variant as parse_variant  # noqa: E402
from abr_recovery_gate import verify_abr  # noqa: E402
from private_io import read_private, platform_mode  # noqa: E402

SCHEMA = 'tl-publication-verification-v1'
ASSET = re.compile(r'v-[0-9a-f]{40}\Z')
SHA = re.compile(r'[0-9a-f]{64}\Z')
GEN = re.compile(r'[0-9a-f]{32}\Z')
NAME = re.compile(r'(?:index\.m3u8|v[1-9][0-9]{2,3}\.m3u8|v[1-9][0-9]{2,3}_[0-9]{3,4}\.ts)\Z')
KEY_FIELDS = ('asset_id', 'version', 'kid', 'iv', 'ciphertext', 'source_sha256', 'manifest_sha256', 'enabled')
ID_FIELDS = ('publication_id', 'source_asset_id', 'source_sha256', 'profile_sha256', 'generation', 'report_sha256')
AVC_PROFILE = {66: ('Baseline', 'Constrained Baseline'), 77: ('Main',), 100: ('High',)}
VERIFIER_SOURCES = (HERE / 'publication_verifier.py', SEC032 / 'abr_playlist_contract.py', SEC032 / 'abr_recovery_gate.py', SEC032 / 'private_io.py')

def sha(raw): return hashlib.sha256(raw).hexdigest()
def canon(obj): return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
def require(ok, why):
    if not ok: raise ValueError(why)

def verifier_sha256():
    return sha(b''.join(sha(p.read_bytes()).encode() for p in VERIFIER_SOURCES))

def publication_identity(source_asset, source_sha, profile_sha, generation):
    require(ASSET.fullmatch(source_asset or '') and SHA.fullmatch(source_sha or '') and SHA.fullmatch(profile_sha or ''), 'identity format')
    require(GEN.fullmatch(generation or '') and generation != '0' * 32, 'generation')
    pid = 'v-' + sha(json.dumps(['TECH-LINE-ABR-PUBLICATION-v2', source_asset, source_sha, profile_sha, generation], separators=(',', ':')).encode('ascii'))[:40]
    require(pid != source_asset, 'source/publication collision')
    return pid

def profile_sha256(profile):
    require(isinstance(profile, dict) and set(profile) - {'crf'} == {'packager_sha256', 'heights', 'segment_seconds', 'preset'}, 'profile shape')
    require('crf' not in profile or (type(profile['crf']) is int and 18 <= profile['crf'] <= 28), 'profile crf')
    require(SHA.fullmatch(profile['packager_sha256']) and isinstance(profile['preset'], str) and re.fullmatch(r'[a-z]{4,10}', profile['preset']), 'profile values')
    require(isinstance(profile['heights'], list) and profile['heights'] == sorted(set(profile['heights'])) and all(h in (360, 540, 720, 1080) for h in profile['heights']), 'profile ladder')
    require(type(profile['segment_seconds']) is int and 2 <= profile['segment_seconds'] <= 10, 'profile segment length')
    return sha(canon({'schema': 'tl-abr-profile-v1', **profile}))

def strict_json(raw):
    def pairs(items):
        out = {}
        for k, v in items:
            require(k not in out, 'duplicate JSON field'); out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: require(False, 'JSON constant'))

def _frac(text):
    n, d = text.split('/')
    return Fraction(int(n), int(d)) if int(d) else Fraction(0)

def _probe(ffprobe, path):
    out = subprocess.run([ffprobe, '-v', 'error', '-show_entries',
                          'stream=index,codec_type,codec_name,profile,level,width,height,r_frame_rate,sample_rate,channels:packet=stream_index,pts_time,duration_time,flags',
                          '-of', 'json', str(path)], capture_output=True, timeout=120)
    require(out.returncode == 0, 'decoded segment unreadable')
    return json.loads(out.stdout)

def _segment_media(info, want):
    streams = info.get('streams', [])
    v = [s for s in streams if s.get('codec_type') == 'video']; a = [s for s in streams if s.get('codec_type') == 'audio']
    require(len(v) == 1 and len(a) == 1 and len(streams) == 2, 'segment must carry exactly one video and one audio stream')
    v, a = v[0], a[0]
    require(v.get('codec_name') == 'h264' and a.get('codec_name') == 'aac' and a.get('profile') == 'LC', 'codec differs from CODECS')
    require((v.get('width'), v.get('height')) == (want['width'], want['height']), 'decoded resolution differs from RESOLUTION')
    require(v.get('profile') in AVC_PROFILE.get(want['profile_idc'], ()) and v.get('level') == want['level'], 'decoded H.264 profile/level differs from CODECS')
    fps = _frac(v.get('r_frame_rate', '0/1'))
    require(fps > 0 and abs(float(fps) - want['fps']) <= 0.01, 'decoded frame rate differs from FRAME-RATE')
    vp = [p for p in info.get('packets', []) if p.get('stream_index') == v['index'] and p.get('pts_time') not in (None, 'N/A')]
    require(vp, 'segment without video')
    require(vp[0].get('flags', '').startswith('K'), 'segment does not start with an independent key frame')
    pts = [float(p['pts_time']) for p in vp]
    last = max(range(len(vp)), key=lambda i: pts[i])
    frame = float(vp[last].get('duration_time') or 1 / fps)
    return {'start': min(pts), 'end': pts[last] + frame, 'frame': 1 / float(fps)}

def _decrypt(raw, key, iv):
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor(); unpad = padding.PKCS7(128).unpadder()
    return unpad.update(dec.update(raw) + dec.finalize()) + unpad.finalize()

def verify_publication(asset_dir, packager_report_raw, trusted_packager_report_sha256, identity, profile, key_row, kek, *,
                       ffprobe='ffprobe', source_path=None):
    """Return (trusted_report_bytes, trusted_report_sha256, files). Raises ValueError on any mismatch."""
    root = Path(asset_dir)
    # --- identity -------------------------------------------------------------------------------------------
    require(isinstance(identity, dict) and set(identity) == {'publication_asset_id', 'source_asset_id', 'source_sha256', 'profile_sha256', 'generation'}, 'identity shape')
    pid = identity['publication_asset_id']
    require(profile_sha256(profile) == identity['profile_sha256'], 'profile digest mismatch')
    require(publication_identity(identity['source_asset_id'], identity['source_sha256'], identity['profile_sha256'], identity['generation']) == pid, 'publication identity mismatch')
    require(isinstance(packager_report_raw, bytes) and 0 < len(packager_report_raw) <= 8 * 1024 * 1024, 'packager report size')
    require(SHA.fullmatch(trusted_packager_report_sha256 or '') and hmac.compare_digest(sha(packager_report_raw), trusted_packager_report_sha256), 'untrusted packager report')
    report = strict_json(packager_report_raw)
    uri = '/api/hls-key/' + pid
    require(report.get('asset_id') == pid and report.get('source_sha256') == identity['source_sha256'] and report.get('key_uri') == uri
            and report.get('source_unchanged') is True and report.get('key_in_assets') is False, 'packager report identity')
    require(report.get('segment_seconds') == profile['segment_seconds'], 'packager report profile')
    if source_path is not None:
        raw_source = Path(source_path).read_bytes()
        require(sha(raw_source) == identity['source_sha256'] and len(raw_source) == report.get('source_bytes'), 'source bytes differ from identity')
    # --- key envelope ---------------------------------------------------------------------------------------
    require(isinstance(key_row, dict) and set(key_row) == set(KEY_FIELDS), 'envelope shape')
    require(key_row['asset_id'] == pid and key_row['version'] == 'v1' and key_row['kid'] == 'kek-1' and type(key_row['enabled']) is int and key_row['enabled'] == 0
            and key_row['source_sha256'] == identity['source_sha256'] and re.fullmatch(r'[0-9a-f]{24}', key_row['iv']) and SHA.fullmatch(key_row['ciphertext'])
            and SHA.fullmatch(key_row['manifest_sha256']), 'envelope identity')
    require(isinstance(kek, bytes) and len(kek) == 32, 'KEK')
    aad = json.dumps(['TECH-LINE-HLS-KEY', 1, pid, key_row['version'], key_row['kid']], separators=(',', ':')).encode()
    media = AESGCM(kek).decrypt(bytes.fromhex(key_row['iv']), bytes.fromhex(key_row['ciphertext']), aad)
    require(len(media) == 16, 'media key length')
    # --- exact inventory, one private snapshot ----------------------------------------------------------------
    files = report.get('files')
    require(isinstance(files, dict) and all(NAME.fullmatch(n) for n in files), 'report object names')
    require(not root.is_symlink() and root.is_dir() and root.name == pid and {p.name for p in root.iterdir()} == set(files), 'object inventory differs from report')
    blob = {}
    for n, m in files.items():
        require(isinstance(m, dict) and set(m) == {'size', 'sha256'} and type(m['size']) is int and SHA.fullmatch(m['sha256']), 'report object entry')
        raw, _ = read_private(root / n, 262144 if n.endswith('.m3u8') else 8 * 1024 * 1024)
        require(len(raw) == m['size'] and hmac.compare_digest(sha(raw), m['sha256']), 'object digest mismatch')
        blob[n] = raw
    require(sha(blob['index.m3u8']) == key_row['manifest_sha256'], 'envelope manifest mismatch')
    # --- SEC-048 structural/crypto contract (independent re-read) -----------------------------------------------
    proof = verify_abr(root, report, key_row, media)
    require(proof.get('files_verified') == len(files) and proof.get('activated') is False, 'structural verification')
    # --- semantic reconciliation -------------------------------------------------------------------------------
    names = parse_master(blob['index.m3u8'])
    lines = blob['index.m3u8'].decode('utf-8').replace('\r\n', '\n').rstrip('\n').split('\n')
    ladder = []
    for i, n in enumerate(names):
        m = STREAM.fullmatch(lines[3 + 2 * i]); codecs = re.search(r'CODECS="avc1\.([0-9A-Fa-f]{2})([0-9A-Fa-f]{2})([0-9A-Fa-f]{2})', lines[3 + 2 * i])
        ladder.append({'name': n[:-5], 'bandwidth': int(m[1]), 'average_bandwidth': int(m[2]), 'width': int(m[3]), 'height': int(m[4]),
                       'fps': float(m[5]), 'profile_idc': int(codecs[1], 16), 'level': int(codecs[3], 16),
                       'codecs': re.search(r'CODECS="([^"]+)"', lines[3 + 2 * i])[1]})
    heights = [r['height'] for r in ladder]
    require(heights == sorted(set(heights)) and all(a['average_bandwidth'] < b['average_bandwidth'] and a['bandwidth'] < b['bandwidth'] for a, b in zip(ladder, ladder[1:])), 'ladder not strictly increasing')
    src_h = report.get('source_height')
    require(type(src_h) is int and heights == [h for h in profile['heights'] if h <= src_h] and max(heights) <= src_h, 'ladder differs from profile/source (no upscaling)')
    require(all(r['width'] % 2 == 0 and r['height'] % 2 == 0 for r in ladder), 'odd dimensions')
    rendition_out, starts_ref, total_ref = [], None, None
    with tempfile.TemporaryDirectory(prefix='.tl-verify-') as td:
        os.chmod(td, 0o700)
        for r in ladder:
            entries = parse_variant(blob[r['name'] + '.m3u8'], r['name'] + '.m3u8', uri)
            durs = [d for _, _, d in entries]; sizes = [len(blob[n]) for n, _, _ in entries]
            segs = []
            for n, iv, d in entries:
                clear = Path(td) / n
                clear.write_bytes(_decrypt(blob[n], media, iv))
                try: segs.append(_segment_media(_probe(ffprobe, clear), r))
                finally: clear.unlink()
            tol = max(0.05, 1.5 * segs[0]['frame'])
            for i, (s, d) in enumerate(zip(segs, durs)):
                actual = (segs[i + 1]['start'] if i + 1 < len(segs) else s['end']) - s['start']
                require(abs(actual - d) <= tol, 'decoded segment duration differs from EXTINF')
            starts = [s['start'] - segs[0]['start'] for s in segs]
            if starts_ref is None: starts_ref = starts
            else: require(len(starts) == len(starts_ref) and all(abs(a - b) <= tol for a, b in zip(starts, starts_ref)), 'segment starts not aligned across renditions')
            total = sum(durs)
            total_ref = total if total_ref is None else total_ref
            require(abs(total - total_ref) <= tol * len(durs), 'rendition durations differ')
            peak = max(sz * 8 / d for sz, d in zip(sizes, durs)); avg = sum(sizes) * 8 / total
            require(math.floor(peak) <= r['bandwidth'] <= math.ceil(peak * 1.25), 'BANDWIDTH differs from measured peak')
            require(abs(r['average_bandwidth'] - avg) <= max(1.0, 0.02 * avg), 'AVERAGE-BANDWIDTH differs from measured average')
            pr = [x for x in report.get('renditions', []) if x.get('name') == r['name']]
            require(len(pr) == 1 and pr[0].get('width') == r['width'] and pr[0].get('height') == r['height'] and pr[0].get('codecs') == r['codecs']
                    and pr[0].get('segments') == len(entries) and pr[0].get('bytes') == sum(sizes) and pr[0].get('avg_bps') == r['average_bandwidth']
                    and pr[0].get('peak_bps') == r['bandwidth'], 'packager report rendition differs from master/measurement')
            rendition_out.append({'name': r['name'], 'width': r['width'], 'height': r['height'], 'codecs': r['codecs'], 'frame_rate': r['fps'],
                                  'bandwidth': r['bandwidth'], 'average_bandwidth': r['average_bandwidth'], 'measured_peak_bps': int(peak),
                                  'measured_avg_bps': int(avg), 'segments': len(entries), 'duration_s': round(total, 3),
                                  'playlist_sha256': sha(blob[r['name'] + '.m3u8'])})
    require(len(report.get('renditions', [])) == len(ladder), 'packager report rendition count')
    src_dur = report.get('source_duration_s')
    require(isinstance(src_dur, (int, float)) and abs(total_ref - src_dur) <= 0.35, 'duration differs from source')
    trusted = {
        'schema': SCHEMA, 'verifier_sha256': verifier_sha256(), 'private_io_mode': platform_mode(),
        'publication': {'publication_asset_id': pid, 'source_asset_id': identity['source_asset_id'], 'source_sha256': identity['source_sha256'],
                        'source_bytes': report.get('source_bytes'), 'profile_sha256': identity['profile_sha256'], 'profile': profile,
                        'generation': identity['generation'], 'r2_prefix': 'protected/' + pid + '/'},
        'packager_report_sha256': trusted_packager_report_sha256,
        'key_envelope': {'asset_id': pid, 'version': key_row['version'], 'kid': key_row['kid'], 'iv': key_row['iv'],
                         'ciphertext_sha256': sha(bytes.fromhex(key_row['ciphertext'])), 'manifest_sha256': key_row['manifest_sha256'], 'enabled': 0},
        'key_uri': uri, 'master_sha256': sha(blob['index.m3u8']), 'renditions': rendition_out,
        'segments_verified': proof['segments_decrypted'], 'explicit_ivs_unique': proof['segments_decrypted'],
        'duration_s': round(total_ref, 3), 'object_count': len(files), 'total_bytes': sum(m['size'] for m in files.values()),
        'objects': {n: {'size': files[n]['size'], 'sha256': files[n]['sha256']} for n in sorted(files)},
        'activated': False, 'upload_authorized': False}
    raw = canon(trusted)
    return raw, sha(raw), {n: dict(files[n]) for n in files}

def _insert(table, fields, row):
    return ('INSERT INTO ' + table + ' (' + ','.join(fields) + ') VALUES (' + ','.join('?' for _ in fields) + ')', tuple(row[k] for k in fields))

def _identity_row(inputs, digest):
    i = inputs['identity']
    return {'publication_id': i['publication_asset_id'], 'source_asset_id': i['source_asset_id'], 'source_sha256': i['source_sha256'],
            'profile_sha256': i['profile_sha256'], 'generation': i['generation'], 'report_sha256': digest}

def reserve_statements(inputs):
    """Re-verifies, then: disabled key envelope + immutable identity + verification attestation (one atomic batch)."""
    raw, digest, files = verify_publication(**inputs)
    t = json.loads(raw)
    row = dict(inputs['key_row'])
    ver = {'publication_id': row['asset_id'], 'report_sha256': digest, 'verifier_sha256': t['verifier_sha256'],
           'object_count': t['object_count'], 'total_bytes': t['total_bytes'], 'manifest_sha256': t['master_sha256']}
    return raw, digest, [_insert('media_key_records', KEY_FIELDS, row), _insert('media_abr_identity', ID_FIELDS, _identity_row(inputs, digest)),
                         _insert('media_abr_verification', tuple(ver), ver)]

def seal_statements(inputs, remote_receipt):
    """Re-verifies the local snapshot NOW, requires the read-back R2 receipt to equal it exactly, then seals (disabled)."""
    raw, digest, files = verify_publication(**inputs)
    require(remote_receipt == files, 'R2 receipt differs from verified snapshot')
    row = inputs['key_row']; ident = _identity_row(inputs, digest); a = row['asset_id']
    where = ' AND '.join('i.' + k + '=?' for k in ID_FIELDS) + ' AND ' + ' AND '.join('k.' + k + '=?' for k in KEY_FIELDS)
    sql = ('INSERT INTO media_abr_publications(asset_id,report_sha256,sealed,ready) VALUES((SELECT i.publication_id FROM media_abr_identity i '
           'JOIN media_key_records k ON k.asset_id=i.publication_id JOIN media_abr_verification v ON v.publication_id=i.publication_id AND v.report_sha256=i.report_sha256 '
           'WHERE ' + where + '),?,0,0)')
    out = [(sql, tuple(ident[k] for k in ID_FIELDS) + tuple(row[k] for k in KEY_FIELDS) + (digest,))]
    for n, m in sorted(files.items()): out.append(_insert('media_abr_objects', ('asset_id', 'name', 'size', 'sha256'), {'asset_id': a, 'name': n, **m}))
    out.append(('UPDATE media_abr_publications SET sealed=1 WHERE asset_id=? AND sealed=0 AND ready=0 AND report_sha256=?', (a, digest)))
    return raw, digest, out
