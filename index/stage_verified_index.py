#!/usr/bin/env python3
"""Audit the complete library, then stage only its private immutable index."""
import json
from build_verified_index import (ASSET, VID, SHA, COUNT, BUCKET, CATALOG,
                                  R2Reader, audit, catalogue, sha, strict,
                                  matches, require)

PREFIX = 'abr-move/v1/index-candidates/'


def stage_index(reader, report, index):
    require(report.get('ready') is True and report.get('verified') == COUNT
            and report.get('expected') == COUNT and report.get('issues') == []
            and isinstance(index, bytes), 'incomplete index')
    digest = sha(index)
    require(report.get('index_sha256') == digest and matches(SHA, digest), 'index digest mismatch')
    parsed = strict(index)
    require(isinstance(parsed, dict) and set(parsed) == {'schema', 'videos'}
            and parsed['schema'] == 'tl-abr-move-index-v1', 'index schema')
    mapping = parsed['videos']
    require(isinstance(mapping, dict) and len(mapping) == COUNT
            and all(matches(VID, v) and matches(ASSET, a) for v, a in mapping.items())
            and len(set(mapping.values())) == COUNT, 'index identities')
    key = PREFIX + digest + '.json'
    old = reader.read(key, 262144)
    if old is None:
        try:
            reader.s3.put_object(Bucket=BUCKET, Key=key, Body=index,
                                 ContentLength=len(index), ContentType='application/json',
                                 CacheControl='private, no-store', IfNoneMatch='*')
        except Exception as exc:
            if str(getattr(exc, 'response', {}).get('Error', {}).get('Code')) not in ('PreconditionFailed', '412'):
                raise
    require(reader.read(key, 262144) == index, 'staged index readback mismatch')
    return digest


def main():
    reader = R2Reader()
    raw = reader.read(CATALOG, 8 << 20)
    require(raw is not None, 'missing catalogue')
    report, index = audit(reader, catalogue(raw))
    summary = {k: report[k] for k in ('expected', 'verified', 'ready', 'objects', 'encrypted_bytes', 'single_quality')}
    print(json.dumps(summary), flush=True)
    if not report['ready'] or index is None:
        return 2
    digest = stage_index(reader, report, index)
    print(json.dumps({'index_sha256': digest, 'private_candidate_staged': True,
                      'activation_authorized': False}), flush=True)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as exc:
        print('INDEX STOP:', type(exc).__name__)
        raise SystemExit(1) from None
