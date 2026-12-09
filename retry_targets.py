"""Resolve exact short IDs printed by the runner against the pinned catalog."""
import re


def resolve_prefixes(rows, value):
    prefixes = value.split(',')
    if not 1 <= len(prefixes) <= 354 or len(set(prefixes)) != len(prefixes):
        raise ValueError('invalid or duplicate retry prefixes')
    if any(re.fullmatch(r'v-[0-9a-f]{10}', p) is None for p in prefixes):
        raise ValueError('retry prefixes must match log format')
    result = []
    for prefix in prefixes:
        hits = [r for r in rows if r['asset_id'].startswith(prefix)]
        if len(hits) != 1:
            raise ValueError('missing or ambiguous retry prefix: ' + prefix)
        result.append(hits[0])
    return result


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
