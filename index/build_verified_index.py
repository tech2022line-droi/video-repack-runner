#!/usr/bin/env python3
"""Read-only R2 audit; produces a local final index only for a complete catalogue."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path

BUCKET = 'techline-videos'
CATALOG = 'migration-catalog/v1/catalog.json'
CATALOG_SHA = '7ef4f339782661a77ba643688d0cf4a3baaadc60e976f2ad9816f3fd1bfee774'
COUNT = 354
RECEIPTS = 'abr-move/v1/done/'
ASSET = re.compile(r'v-[0-9a-f]{40}\Z')
VID = re.compile(r'[0-9a-f]{32}\Z')
SHA = re.compile(r'[0-9a-f]{64}\Z')
NAME = re.compile(r'(?:index\.m3u8|v(?:360|720)\.m3u8|v(?:360|720)_[0-9]{3,4}\.ts)\Z')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def strict(raw):
    def pairs(items):
        out = {}
        for k, v in items:
            require(k not in out, 'duplicate JSON field')
            out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: require(False, 'invalid JSON constant'))


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def catalogue(raw, digest=CATALOG_SHA, count=COUNT):
    require(sha(raw) == digest, 'catalogue digest mismatch')
    rows = strict(raw)['records']
    require(isinstance(rows, list) and len(rows) == count, 'catalogue count mismatch')
    assets, vids = set(), set()
    for r in rows:
        a, v = r.get('asset_id'), r.get('video_id')
        require(matches(ASSET, a) and a not in assets and matches(VID, v) and v not in vids, 'catalogue identity or duplicate')
        require(matches(SHA, r.get('sha256')) and type(r.get('source_bytes')) is int and r['source_bytes'] > 0, 'catalogue source')
        require(r.get('object_key') == 'originals/'+a+'/source.mp4', 'catalogue path')
        assets.add(a); vids.add(v)
    return rows


def receipt(row, raw):
    r = strict(raw)
    require(r.get('schema') == 'tl-abr-move-v1' and r.get('source_asset_id') == row['asset_id'] and r.get('video_id') == row['video_id'] and r.get('source_sha256') == row['sha256'] and r.get('source_bytes') == row['source_bytes'], 'receipt source mismatch')
    pid, profile, gen = r.get('publication_asset_id'), r.get('profile'), r.get('generation')
    require(matches(ASSET, pid) and pid != row['asset_id'] and isinstance(profile, dict) and matches(re.compile(r'[0-9a-f]{32}\Z'), gen) and gen != '0'*32, 'publication identity')
    heights = profile.get('heights')
    require(heights in ([360], [360,720]) and profile.get('segment_seconds') == 4 and profile.get('preset') == 'slow' and profile.get('crf') == 23 and matches(SHA, profile.get('packager_sha256')), 'unexpected packaging profile')
    pd = sha(canonical({'schema':'tl-abr-profile-v1', **profile}))
    expected = 'v-'+sha(json.dumps(['TECH-LINE-ABR-PUBLICATION-v2',row['asset_id'],row['sha256'],pd,gen],separators=(',',':')).encode())[:40]
    require(r.get('profile_sha256') == pd and pid == expected, 'publication digest mismatch')
    require(matches(SHA,r.get('packager_report_sha256')) and matches(SHA,r.get('verification_report_sha256')) and r.get('activation_authorized') is False, 'verification receipt missing')
    files = r.get('files')
    require(isinstance(files,dict) and 'index.m3u8' in files, 'missing master')
    for n,f in files.items():
        require(matches(NAME,n) and isinstance(f,dict) and type(f.get('size')) is int and f['size'] > 0 and matches(SHA,f.get('sha256')), 'invalid file metadata')
        if n.endswith('.ts'): require(f['size'] % 16 == 0, 'ciphertext length')
    renditions = r.get('renditions')
    require(isinstance(renditions,list) and [x.get('height') for x in renditions] == heights, 'rendition mismatch')
    expected_names = {'index.m3u8'}
    for x,h in zip(renditions,heights):
        n = 'v'+str(h); count = x.get('segments')
        require(x.get('name') == n and type(count) is int and 1 <= count <= 2000, 'segment count')
        expected_names.add(n+'.m3u8')
        expected_names.update(f'{n}_{i:03d}.ts' for i in range(count))
    require(set(files) == expected_names, 'file inventory mismatch')
    require(r.get('total_bytes') == sum(f['size'] for f in files.values()), 'total size mismatch')
    k = r.get('key_row')
    require(isinstance(k,dict) and k.get('asset_id') == pid and k.get('kid') == 'kek-1' and k.get('version') == 'v1' and k.get('enabled') == 0 and k.get('source_sha256') == row['sha256'] and k.get('manifest_sha256') == files['index.m3u8']['sha256'] and matches(re.compile(r'[0-9a-f]{24}\Z'),k.get('iv')) and matches(SHA,k.get('ciphertext')), 'key envelope mismatch')
    return r


def audit(reader, rows):
    mapping, pubs, issues = {}, set(), []
    total_bytes = objects = single = 0
    for row in rows:
        a = row['asset_id']
        try:
            raw = reader.read(RECEIPTS+a+'.json',4<<20)
            if raw is None:
                issues.append({'asset_id':a,'reason':'missing receipt'}); continue
            r = receipt(row,raw); pid = r['publication_asset_id']; prefix = 'abr/'+pid+'/'
            require(pid not in pubs, 'duplicate publication')
            listed = reader.list(prefix)
            require(listed == {n:f['size'] for n,f in r['files'].items()}, 'remote inventory mismatch')
            # Recheck all playlists; original runner already checked every uploaded segment hash.
            for n,f in r['files'].items():
                if n.endswith('.m3u8'):
                    data = reader.read(prefix+n,4<<20)
                    require(data is not None and len(data)==f['size'] and sha(data)==f['sha256'], 'playlist digest mismatch')
            pubs.add(pid); mapping[row['video_id']] = a
            objects += len(listed); total_bytes += r['total_bytes']; single += int(len(r['renditions'])==1)
        except Exception as e:
            issues.append({'asset_id':a,'reason':str(e) if type(e) is ValueError else type(e).__name__})
    ready = len(mapping)==len(rows) and not issues
    report = {'schema':'tl-index-audit-v1','expected':len(rows),'verified':len(mapping),'ready':ready,'objects':objects,'encrypted_bytes':total_bytes,'single_quality':single,'issues':issues,'verification_scope':'receipt identity, current object inventory and playlist SHA-256; segment SHA-256 relies on runner readback receipts'}
    index = canonical({'schema':'tl-abr-move-index-v1','videos':mapping}) if ready else None
    if index is not None: report['index_sha256']=sha(index)
    return report,index


class R2Reader:
    def __init__(self):
        import boto3
        from botocore.config import Config
        account=os.environ['CLOUDFLARE_ACCOUNT_ID']
        require(matches(re.compile(r'[0-9a-fA-F]{32}\Z'),account),'invalid account')
        self.s3=boto3.client('s3',endpoint_url='https://'+account+'.r2.cloudflarestorage.com',region_name='auto',config=Config(signature_version='s3v4',s3={'addressing_style':'path'},retries={'total_max_attempts':5,'mode':'standard'},connect_timeout=15,read_timeout=120,request_checksum_calculation='when_required',response_checksum_validation='when_required'))
    def read(self,key,limit):
        try: r=self.s3.get_object(Bucket=BUCKET,Key=key)
        except self.s3.exceptions.ClientError as e:
            if e.response.get('Error',{}).get('Code') in ('NoSuchKey','404','NotFound'): return None
            raise
        with r['Body'] as body:
            n=r['ContentLength']; require(type(n) is int and 0<n<=limit,'remote object length')
            data=body.read(limit+1); require(len(data)==n,'remote object truncated'); return data
    def list(self,prefix):
        result={}
        for page in self.s3.get_paginator('list_objects_v2').paginate(Bucket=BUCKET,Prefix=prefix):
            for x in page.get('Contents',[]):
                name=x['Key'][len(prefix):]; require(name not in result,'duplicate remote object'); result[name]=x['Size']
        return result


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--out',type=Path,required=True,help='new private local directory'); a=p.parse_args()
    os.umask(0o077); a.out.mkdir(mode=0o700,parents=False,exist_ok=False)
    reader=R2Reader(); raw=reader.read(CATALOG,8<<20); require(raw is not None,'missing catalogue')
    report,index=audit(reader,catalogue(raw))
    (a.out/'audit.json').write_bytes(canonical(report))
    if index is not None: (a.out/'video-index.json').write_bytes(index)
    print(json.dumps({k:report[k] for k in ('expected','verified','ready','objects','encrypted_bytes','single_quality')}))
    return 0 if index is not None else 2


if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as e:
        print('AUDIT STOP:',type(e).__name__); raise SystemExit(1)
