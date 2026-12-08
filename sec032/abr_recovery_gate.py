"""SEC-046: offline ABR recovery gate. Never deploys, writes media or prints keys."""
import argparse, hashlib, hmac, json, os, re, stat
from pathlib import Path
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parent))  # works under python -I (no script-dir path)
from abr_playlist_contract import master as parse_master, variant as parse_variant
from private_io import read_private as _read_private
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAR = re.compile(r'v[0-9]{3,4}\.m3u8\Z')
SEG = re.compile(r'v[0-9]{3,4}_[0-9]{3,4}\.ts\Z')
KEY = re.compile(r'#EXT-X-KEY:METHOD=AES-128,URI="([^"]+)",IV=0x([0-9a-f]{32})\Z')
HEX = re.compile(r'[0-9a-f]{64}\Z')

def sha(raw): return hashlib.sha256(raw).hexdigest()

def read_private(path, limit):
    # Stage 2: shared strict reader (POSIX 0600/O_NOFOLLOW; Windows only for flagged synthetic tests).
    return _read_private(path, limit)[0]

def verify_abr(root, report, row, media):
    root = Path(root)
    asset = row['asset_id']; uri = '/api/hls-key/' + asset
    if not re.fullmatch(r'v-[0-9a-f]{40}', asset) or len(media) != 16:
        raise ValueError('invalid asset/key')
    if root.is_symlink() or not root.is_dir() or root.name != asset:
        raise ValueError('asset directory mismatch')
    if report['asset_id'] != asset or report['source_sha256'] != row['source_sha256'] or report['key_uri'] != uri:
        raise ValueError('report identity mismatch')
    files = report['files']
    if not isinstance(files, dict) or not 5 <= len(files) <= 20000 or set(files) != {p.name for p in root.iterdir()}:
        raise ValueError('file set mismatch')
    for name in files:
        if name != 'index.m3u8' and not VAR.fullmatch(name) and not SEG.fullmatch(name):
            raise ValueError('unexpected filename')
    def checked(name):
        raw = read_private(root / name, 262144 if name.endswith('.m3u8') else 8*1024*1024)
        meta = files[name]
        if type(meta['size']) is not int or meta['size'] != len(raw) or not hmac.compare_digest(sha(raw), meta['sha256']):
            raise ValueError('file digest mismatch')
        return raw
    master = checked('index.m3u8')
    if sha(master) != row['manifest_sha256']:
        raise ValueError('registry master mismatch')
    variants = parse_master(master)
    if any(v not in files for v in variants): raise ValueError('variant missing')
    used = {'index.m3u8', *variants}; ivs = set(); reference = None
    for variant in variants:
        entries = parse_variant(checked(variant),variant,uri)
        durations = [d for _,_,d in entries]
        if reference is None: reference = durations
        elif len(reference)!=len(durations) or any(abs(a-b)>0.05 for a,b in zip(reference,durations)):
            raise ValueError('unaligned ABR segments')
        for name,iv,_ in entries:
            if iv in ivs or name in used or name not in files: raise ValueError('IV reuse or segment missing')
            raw = checked(name)
            if len(raw) % 16: raise ValueError('invalid ciphertext')
            dec = Cipher(algorithms.AES(media), modes.CBC(iv)).decryptor()
            unpad = padding.PKCS7(128).unpadder()
            plain = unpad.update(dec.update(raw) + dec.finalize()) + unpad.finalize()
            if len(plain) < 188 or len(plain) % 188 or any(plain[i] != 0x47 for i in range(0, len(plain), 188)):
                raise ValueError('TS sync mismatch')
            ivs.add(iv); used.add(name)
    if used != set(files): raise ValueError('orphan files')
    return {'renditions': len(variants), 'segments_decrypted': len(ivs), 'files_verified': len(used), 'activated': False, 'live_recovery': False}

def disabled_sql(root, report, row, media, report_digest):
    # The caller must supply a trusted report digest. Execute only as one atomic batch.
    verify_abr(root, report, row, media)
    if not HEX.fullmatch(report_digest) or not HEX.fullmatch(row['source_sha256']) or not HEX.fullmatch(row['manifest_sha256']):
        raise ValueError('invalid publication identity')
    asset = row['asset_id']
    lines = ["INSERT INTO media_abr_publications(asset_id,report_sha256,sealed,ready) VALUES((SELECT asset_id FROM media_key_records WHERE asset_id='"+asset+"' AND source_sha256='"+row['source_sha256']+"' AND manifest_sha256='"+row['manifest_sha256']+"' AND enabled=0),'"+report_digest+"',0,0);"]
    for name, meta in sorted(report['files'].items()):
        # verify_abr already restricts names, sizes and hashes to the exact snapshot.
        lines.append("INSERT INTO media_abr_objects(asset_id,name,size,sha256) VALUES('"+asset+"','"+name+"',"+str(meta['size'])+",'"+meta['sha256']+"');")
    lines.append("UPDATE media_abr_publications SET sealed=1 WHERE asset_id='"+asset+"' AND ready=0 AND sealed=0;")
    return '\n'.join(lines)+'\n'

def write_draft(path, content):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o600)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(content.encode('utf-8')); f.flush(); os.fsync(f.fileno())
    except Exception:
        Path(path).unlink(missing_ok=True); raise

def main():
    # Existing recovery_gate checks two independent KEK copies and every sealed envelope.
    from recovery_gate import verify, keyfile, strict_json
    p = argparse.ArgumentParser(description=__doc__)
    for k in ('backup','trusted-sha256','kek-copy-a','kek-copy-b','asset-dir','report','trusted-report-sha256'):
        p.add_argument('--' + k, required=True)
    p.add_argument('--expected-count', type=int, required=True)
    p.add_argument('--private-sql-draft')
    a = p.parse_args()
    try:
        rows, _ = verify(a.backup, a.trusted_sha256, a.kek_copy_a, a.kek_copy_b, a.expected_count)
        raw = read_private(a.report, 8*1024*1024)
        if not HEX.fullmatch(a.trusted_report_sha256) or not hmac.compare_digest(sha(raw), a.trusted_report_sha256): raise ValueError('untrusted report')
        report = strict_json(raw)
        row, = [r for r in rows if r['asset_id'] == report['asset_id']]
        k1, i1 = keyfile(a.kek_copy_a); k2, i2 = keyfile(a.kek_copy_b)
        if i1 == i2 or not hmac.compare_digest(k1,k2): raise ValueError('KEK copies mismatch')
        aad = json.dumps(['TECH-LINE-HLS-KEY',1,row['asset_id'],row['version'],row['kid']],separators=(',',':')).encode()
        media = AESGCM(k1).decrypt(bytes.fromhex(row['iv']),bytes.fromhex(row['ciphertext']),aad)
        result = verify_abr(a.asset_dir, report, row, media)
        if a.private_sql_draft:
            write_draft(a.private_sql_draft, disabled_sql(a.asset_dir, report, row, media, a.trusted_report_sha256))
        print(json.dumps({**result, 'disabled_sql_draft_created': bool(a.private_sql_draft)}))
    except Exception:
        raise SystemExit('ABR RECOVERY BLOCKED: integrity, key custody or media verification failed.') from None

if __name__ == '__main__': main()
