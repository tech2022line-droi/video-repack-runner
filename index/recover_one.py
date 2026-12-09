#!/usr/bin/env python3
"""Owner-dispatched recovery of exactly one previously omitted video. No activation."""
import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

BASE_PIN = 'e26d3bafcf88b3c0be9797757a5daff6c12be1892e3074557f554abee5ce771a'
BUCKET = 'techline-videos'
PREFIX = 'abr-move/v1/index-candidates/'


def require(ok):
    if not ok:
        raise ValueError('recovery validation failed')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def match(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def strict(raw):
    def pairs(items):
        d = {}
        for k, v in items:
            require(k not in d)
            d[k] = v
        return d
    return json.loads(raw, object_pairs_hook=pairs)


def parse_spec(raw, pin):
    require(match(r'[a-f0-9]{64}', pin) and 0 < len(raw) <= 8192 and sha(raw) == pin)
    s = strict(raw)
    require(isinstance(s, dict) and set(s) == {'schema','video_id','source_digest','source_sha256','source_bytes','source_key','base_index_sha256'})
    require(s['schema'] == 'tl-one-video-recovery-v1' and s['base_index_sha256'] == BASE_PIN)
    v = s['video_id']
    require(match(r'[a-f0-9]{32}', v) and match(r'[a-f0-9]{64}', s['source_digest']))
    require(sha(b'TECHLINE-VDOCIPHER-ID-v1\0' + v.encode('ascii')) == s['source_digest'])
    require(match(r'[a-f0-9]{64}', s['source_sha256']) and type(s['source_bytes']) is int and 0 < s['source_bytes'] <= 32*1024*1024)
    require(match(r'test/original-video-[1-9][0-9]{0,17}', s['source_key']))
    file_id = int(s['source_key'].rsplit('-',1)[1])
    asset = 'v-' + sha(json.dumps([v,file_id],separators=(',',':')).encode())[:40]
    return {'video_id':v,'asset_id':asset,'sha256':s['source_sha256'],'source_bytes':s['source_bytes'],'object_key':s['source_key']}


def extend_index(raw, row, pin=BASE_PIN):
    require(sha(raw)==pin and 0 < len(raw) <= 262144)
    j = strict(raw)
    require(isinstance(j,dict) and set(j)=={'schema','videos'} and j['schema']=='tl-abr-move-index-v1')
    m = j['videos']
    require(isinstance(m,dict) and len(m)==354 and all(match(r'[a-f0-9]{32}',v) and match(r'v-[a-f0-9]{40}',a) for v,a in m.items()) and len(set(m.values()))==354)
    v,a = row['video_id'],row['asset_id']
    require(match(r'[a-f0-9]{32}',v) and match(r'v-[a-f0-9]{40}',a) and v not in m and a not in m.values())
    return canonical({'schema':j['schema'],'videos':{**m,v:a}})


def stage_new(s3, get_small, data):
    pin=sha(data); key=PREFIX+pin+'.json'
    old=get_small(s3,key,262144,missing_ok=True)
    if old is None:
        try:
            s3.put_object(Bucket=BUCKET,Key=key,Body=data,ContentLength=len(data),ContentType='application/json',CacheControl='private, no-store',IfNoneMatch='*')
        except Exception as exc:
            if str(getattr(exc,'response',{}).get('Error',{}).get('Code')) not in ('PreconditionFailed','412'):
                raise
    require(get_small(s3,key,262144)==data)
    return pin


def main():
    p=argparse.ArgumentParser();p.add_argument('--spec-sha256',required=True);a=p.parse_args()
    require(match(r'[a-f0-9]{64}',a.spec_sha256));os.umask(0o077)
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    import move_abr as move
    from build_verified_index import receipt
    kek_hex=os.environ.pop('MEDIA_KEK_HEX','').strip();require(match(r'[a-f0-9]{64}',kek_hex));kek=bytes.fromhex(kek_hex);del kek_hex
    s3=move.client();spec=move.get_small(s3,'abr-move/v1/recovery-candidates/'+a.spec_sha256+'.json',8192)
    row=parse_spec(spec,a.spec_sha256)
    base=move.get_small(s3,PREFIX+BASE_PIN+'.json',262144)
    merged=extend_index(base,row)
    require(move.remote_sha(s3,row['object_key'],row['source_bytes'])==row['sha256'])
    # The existing mover handles packaging, sealing and conditional writes.
    move.process(s3,row,kek,os.environ.get('RUNNER_TEMP') or tempfile.gettempdir())
    rec=receipt(row,move.get_small(s3,move.RECEIPT_PREFIX+row['asset_id']+'.json',4<<20))
    require(rec['video_id']==row['video_id'])
    prefix='abr/'+rec['publication_asset_id']+'/'
    listed={}
    for page in s3.get_paginator('list_objects_v2').paginate(Bucket=BUCKET,Prefix=prefix):
        for obj in page.get('Contents',[]):
            name=obj['Key'][len(prefix):];require(name not in listed);listed[name]=obj['Size']
    require(listed=={n:f['size'] for n,f in rec['files'].items()})
    for name,f in rec['files'].items():
        require(move.remote_sha(s3,prefix+name,f['size'])==f['sha256'])
    pin=stage_new(s3,move.get_small,merged)
    print(json.dumps({'base_verified':354,'recovered_verified':1,'index_entries':355,'index_sha256':pin,'objects':len(listed),'encrypted_bytes':rec['total_bytes'],'activation_authorized':False}),flush=True)


if __name__=='__main__':
    try: main()
    except Exception:
        print('RECOVERY STOP: validation, media verification or authorized storage operation failed',flush=True)
        sys.exit(1)
