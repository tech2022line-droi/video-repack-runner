#!/usr/bin/env python3
"""Re-package the verified originals already stored in the private R2 bucket as encrypted ABR HLS (360/720).

Per original (one shard of the catalog): download from R2 -> SHA-256 check -> tools/package_abr.py
(--preset slow --crf 23, 4 s segments) -> seal the per-video media key with the owner KEK (AES-GCM) ->
stage2/publication_verifier.py (full structural + semantic verification) -> upload every object
(If-None-Match) -> read every object back and compare SHA-256 -> write an immutable receipt.

Nothing here prints a key, a secret or a media byte. Logs carry only counters, sizes and digests.
The sealed media key lives only in the receipt (useless without the KEK, which is a GitHub secret
and an offline owner copy). Originals are never modified or deleted. Re-runs skip finished videos.
"""
import argparse, hashlib, json, os, re, secrets, subprocess, sys, tempfile, time
from pathlib import Path
from retry_targets import resolve_prefixes

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'stage2'))
import publication_verifier as pv  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

BUCKET = 'techline-videos'
CATALOG_KEY = 'migration-catalog/v1/catalog.json'
CATALOG_SHA = '7ef4f339782661a77ba643688d0cf4a3baaadc60e976f2ad9816f3fd1bfee774'
EXPECTED_COUNT = 354
PACKAGER = HERE / 'tools' / 'package_abr.py'
HEIGHTS = (360, 720)
SEGMENT_SECONDS = 4
PRESET = 'slow'
CRF = 23
OUT_PREFIX = 'abr/'                 # abr/<publication id>/<file>
RECEIPT_PREFIX = 'abr-move/v1/done/'  # abr-move/v1/done/<source asset id>.json
ASSET = re.compile(r'v-[0-9a-f]{40}\Z')
HEX64 = re.compile(r'[0-9a-f]{64}\Z')


def check(ok, why):
    if not ok: raise ValueError(why)


def canonical(obj): return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()


def client():
    import boto3
    from botocore.config import Config
    account = os.environ['CLOUDFLARE_ACCOUNT_ID'].strip(); check(re.fullmatch(r'[0-9a-fA-F]{32}', account) is not None, 'account id format')
    return boto3.client('s3', endpoint_url='https://' + account + '.r2.cloudflarestorage.com', region_name='auto',
                        aws_access_key_id=os.environ['AWS_ACCESS_KEY_ID'].strip(), aws_secret_access_key=os.environ['AWS_SECRET_ACCESS_KEY'].strip(),
                        config=Config(signature_version='s3v4', s3={'addressing_style': 'path'}, retries={'total_max_attempts': 5, 'mode': 'standard'},
                                      connect_timeout=15, read_timeout=300, request_checksum_calculation='when_required',
                                      response_checksum_validation='when_required'))


def missing(e): return str(getattr(e, 'response', {}).get('Error', {}).get('Code')) in ('NoSuchKey', '404', 'NotFound')


def get_small(s3, key, limit, missing_ok=False):
    try: r = s3.get_object(Bucket=BUCKET, Key=key)
    except Exception as e:
        if missing_ok and missing(e): return None
        raise
    body = r['Body']
    try:
        n = r['ContentLength']; check(type(n) is int and 0 < n <= limit, 'object size bound')
        b = body.read(limit + 1); check(len(b) == n, 'object truncated'); return b
    finally: body.close()


def remote_sha(s3, key, n):
    r = s3.get_object(Bucket=BUCKET, Key=key); body = r['Body']; h = hashlib.sha256(); size = 0
    try:
        check(r['ContentLength'] == n, 'remote size')
        for chunk in body.iter_chunks(chunk_size=1 << 20):
            size += len(chunk); check(size <= n, 'remote overflow'); h.update(chunk)
    finally: body.close()
    check(size == n, 'remote truncated'); return h.hexdigest()


def load_catalog(s3):
    raw = get_small(s3, CATALOG_KEY, 8 << 20)
    check(hashlib.sha256(raw).hexdigest() == CATALOG_SHA, 'catalog digest mismatch')
    rows = json.loads(raw)['records']; check(isinstance(rows, list) and len(rows) == EXPECTED_COUNT, 'catalog count')
    seen = set()
    for r in rows:
        a = r.get('asset_id')
        check(isinstance(a, str) and ASSET.fullmatch(a) is not None and a not in seen, 'catalog asset id')
        check(type(r.get('source_bytes')) is int and r['source_bytes'] > 0 and HEX64.fullmatch(r.get('sha256') or '') is not None, 'catalog source')
        check(r.get('object_key') == 'originals/' + a + '/source.mp4', 'catalog object key'); seen.add(a)
    return rows


def shard(rows, count, index):
    check(1 <= count <= 64 and 0 <= index < count, 'shard bounds')
    groups = [[] for _ in range(count)]; totals = [0] * count
    for r in sorted(rows, key=lambda r: (-r['source_bytes'], r['asset_id'])):
        i = min(range(count), key=lambda j: (totals[j], j)); groups[i].append(r); totals[i] += r['source_bytes']
    return sorted(groups[index], key=lambda r: (r['source_bytes'], r['asset_id']))


def download(s3, row, target):
    n = row['source_bytes']; r = s3.get_object(Bucket=BUCKET, Key=row['object_key']); body = r['Body']; h = hashlib.sha256(); size = 0
    try:
        check(r['ContentLength'] == n, 'original length mismatch')
        with open(target, 'xb') as f:
            for chunk in body.iter_chunks(chunk_size=1 << 20):
                size += len(chunk); check(size <= n, 'oversized original'); h.update(chunk); f.write(chunk)
    finally: body.close()
    check(size == n and h.hexdigest() == row['sha256'], 'original digest mismatch')


def source_height(path):
    out = subprocess.run(['ffprobe', '-v', 'error', '-select_streams', 'v:0', '-show_entries', 'stream=height', '-of', 'json', str(path)],
                         capture_output=True, timeout=300)
    check(out.returncode == 0, 'ffprobe failed')
    return int(json.loads(out.stdout)['streams'][0]['height'])


def verify_receipt(s3, row, raw):
    rec = json.loads(raw)
    check(rec.get('schema') == 'tl-abr-move-v1' and rec.get('source_asset_id') == row['asset_id'] and rec.get('source_sha256') == row['sha256'], 'receipt identity')
    pid = rec['publication_asset_id']; prefix = OUT_PREFIX + pid + '/'
    listed = {}
    for page in s3.get_paginator('list_objects_v2').paginate(Bucket=BUCKET, Prefix=prefix):
        for x in page.get('Contents', []): listed[x['Key'][len(prefix):]] = x['Size']
    check(listed == {n: f['size'] for n, f in rec['files'].items()}, 'receipt listing mismatch')
    check(remote_sha(s3, prefix + 'index.m3u8', rec['files']['index.m3u8']['size']) == rec['key_row']['manifest_sha256'], 'receipt manifest mismatch')
    return rec


def process(s3, row, kek, temp):
    a = row['asset_id']; receipt_key = RECEIPT_PREFIX + a + '.json'
    old = get_small(s3, receipt_key, 4 << 20, missing_ok=True)
    if old is not None:
        rec = verify_receipt(s3, row, old)
        return 'already_done', rec['total_bytes'], len(rec['files'])
    with tempfile.TemporaryDirectory(prefix='tl-move-', dir=temp) as td:
        root = Path(td); src = root / 'source.mp4'; out = root / 'out'; keys = root / 'keys'
        download(s3, row, src)
        src_h = source_height(src)
        heights = [h for h in HEIGHTS if h <= src_h]
        check(bool(heights), 'source below 360p (needs manual handling)')
        profile = {'packager_sha256': sha_file(PACKAGER), 'heights': heights, 'segment_seconds': SEGMENT_SECONDS, 'preset': PRESET, 'crf': CRF}
        ident = {'source_asset_id': a, 'source_sha256': row['sha256'], 'profile_sha256': pv.profile_sha256(profile), 'generation': secrets.token_hex(16)}
        pid = ident['publication_asset_id'] = pv.publication_identity(a, row['sha256'], ident['profile_sha256'], ident['generation'])
        t0 = time.monotonic()
        res = subprocess.run([sys.executable, '-I', str(PACKAGER), str(src), '--asset-id', pid, '--output-dir', str(out), '--key-dir', str(keys),
                              '--heights', ','.join(map(str, heights)), '--segment-seconds', str(SEGMENT_SECONDS), '--preset', PRESET, '--crf', str(CRF)],
                             capture_output=True)
        if res.returncode != 0:
            tail = res.stderr.decode('utf-8', 'replace').strip().splitlines()[-1:] or ['']
            raise ValueError('packager failed: ' + tail[0][:200])
        report_raw = res.stdout; asset_dir = out / pid; keyfile = keys / (pid + '.hex')
        media = bytes.fromhex(keyfile.read_text().strip()); keyfile.unlink()
        iv = os.urandom(12)
        aad = json.dumps(['TECH-LINE-HLS-KEY', 1, pid, 'v1', 'kek-1'], separators=(',', ':')).encode()
        key_row = dict(asset_id=pid, version='v1', kid='kek-1', iv=iv.hex(), ciphertext=AESGCM(kek).encrypt(iv, media, aad).hex(),
                       source_sha256=row['sha256'], manifest_sha256=pv.sha((asset_dir / 'index.m3u8').read_bytes()), enabled=0)
        media = None
        trusted, tdigest, _ = pv.verify_publication(asset_dir, report_raw, pv.sha(report_raw), ident, profile, key_row, kek, ffprobe='ffprobe')
        t = json.loads(trusted); report = json.loads(report_raw); files = report['files']
        check({p.name for p in asset_dir.iterdir()} == set(files), 'unexpected local files')
        src.unlink()
        prefix = OUT_PREFIX + pid + '/'
        for name, f in sorted(files.items(), key=lambda x: (x[0] == 'index.m3u8', x[0])):  # master playlist last
            p = asset_dir / name
            check(p.stat().st_size == f['size'] and sha_file(p) == f['sha256'], 'local object mismatch')
            with p.open('rb') as body:
                s3.put_object(Bucket=BUCKET, Key=prefix + name, Body=body, ContentLength=f['size'], IfNoneMatch='*', CacheControl='private, no-store',
                              ContentType='application/vnd.apple.mpegurl' if name.endswith('.m3u8') else 'video/mp2t')
        for name, f in files.items():
            check(remote_sha(s3, prefix + name, f['size']) == f['sha256'], 'readback mismatch')
        total = sum(f['size'] for f in files.values())
        rec = {'schema': 'tl-abr-move-v1', 'source_asset_id': a, 'video_id': row.get('video_id'), 'source_sha256': row['sha256'],
               'source_bytes': row['source_bytes'], 'publication_asset_id': pid, 'generation': ident['generation'], 'profile': profile,
               'profile_sha256': ident['profile_sha256'], 'key_row': key_row, 'packager_report_sha256': pv.sha(report_raw),
               'verification_report_sha256': tdigest, 'duration_s': t['duration_s'],
               'renditions': [{k: r[k] for k in ('name', 'width', 'height', 'bandwidth', 'average_bandwidth', 'segments')} for r in t['renditions']],
               'files': files, 'total_bytes': total, 'encode_seconds': round(time.monotonic() - t0, 1), 'activation_authorized': False}
        raw = canonical(rec)
        s3.put_object(Bucket=BUCKET, Key=receipt_key, Body=raw, ContentLength=len(raw), ContentType='application/json',
                      CacheControl='private, no-store', IfNoneMatch='*')
        check(get_small(s3, receipt_key, 4 << 20) == raw, 'receipt readback')
        return 'new', total, len(files)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--shards', type=int, default=1); p.add_argument('--shard-index', type=int, default=0)
    p.add_argument('--limit', type=int, default=EXPECTED_COUNT); p.add_argument('--only', default='', help='comma list of source asset ids')
    p.add_argument('--only-prefix', default='', help='comma list of exact log asset prefixes (unique match against verified catalog)')
    a = p.parse_args()
    if a.only_prefix and (a.only or a.limit != EXPECTED_COUNT): p.error('--only-prefix cannot be combined with --only or --limit')
    os.umask(0o077)
    secret = os.environ.pop('MEDIA_KEK_HEX', '').strip()
    check(re.fullmatch(r'[0-9a-f]{64}', secret) is not None, 'MEDIA_KEK_HEX missing or not 64 lowercase hex')
    kek = bytes.fromhex(secret); del secret
    s3 = client(); rows = load_catalog(s3)
    sel = shard(rows, a.shards, a.shard_index)
    if a.only:
        want = set(a.only.split(',')); sel = [r for r in rows if r['asset_id'] in want]; check(len(sel) == len(want), 'unknown --only id')
    if a.only_prefix:
        sel = resolve_prefixes(rows, a.only_prefix)
    sel = sel[:a.limit]
    temp = os.environ.get('RUNNER_TEMP') or tempfile.gettempdir()
    print('MOVE START: shard %d/%d, videos=%d, source_bytes=%d' % (a.shard_index, a.shards, len(sel), sum(r['source_bytes'] for r in sel)), flush=True)
    done = failed = 0; out_bytes = 0
    for i, row in enumerate(sel, 1):
        t = time.monotonic()
        try:
            state, n, count = process(s3, row, kek, temp); done += 1; out_bytes += n
            print('%d/%d %s %s in=%d out=%d files=%d %.0fs' % (i, len(sel), row['asset_id'][:12], state, row['source_bytes'], n, count, time.monotonic() - t), flush=True)
        except Exception as e:
            failed += 1
            print('%d/%d %s FAILED: %s' % (i, len(sel), row['asset_id'][:12], str(e)[:200] if isinstance(e, ValueError) else type(e).__name__), flush=True)
    print('MOVE END: ok=%d failed=%d out_bytes=%d' % (done, failed, out_bytes), flush=True)
    if failed: sys.exit(1)


if __name__ == '__main__':
    try: main()
    except Exception as e:
        print('MOVE STOP: ' + (str(e) if isinstance(e, ValueError) else type(e).__name__), file=sys.stderr, flush=True); sys.exit(1)
