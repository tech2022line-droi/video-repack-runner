"""Validate playlist-directed random access to a real encrypted HLS segment."""
import json
import math
from pathlib import Path


def verify_hls_seek(work, variant, raw, uri, source_duration, segment_seconds, run, local_args, segment_ivs):
    work, raw = Path(work), Path(raw)
    name = variant['name']
    segments = variant['segments']
    durations = variant['durations']
    if not segments or len(segments) != len(durations) or any(not math.isfinite(d) or d <= 0 for d in durations):
        raise ValueError('invalid seek segment timeline')
    target = round(source_duration * 0.6, 2)
    start = 0.0
    selected = None
    for i, d in enumerate(durations):
        if start <= target < start + d:
            selected = i
            break
        start += d
    if selected is None:
        raise ValueError('seek target outside playlist timeline')
    playlist = (work / f'{name}.m3u8').read_text(encoding='utf-8')
    entries = segment_ivs(playlist, uri)
    if [s for s, _ in entries] != segments:
        raise ValueError('seek playlist segment identity mismatch')

    def first_frame(i):
        s, iv = entries[i]
        # A standalone encrypted segment is precisely what an HLS client fetches at a seek.
        # Explicit IV and key are unchanged. The private temporary playlist is not published.
        check = work / f'.seek-{name}-{i}.m3u8'
        d = durations[i]
        data = ('#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:' + str(math.ceil(d)) +
                '\n#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-PLAYLIST-TYPE:VOD\n#EXT-X-INDEPENDENT-SEGMENTS\n' +
                f'#EXT-X-KEY:METHOD=AES-128,URI="{raw.as_posix()}",IV=0x{iv.hex()}\n' +
                f'#EXTINF:{d:.6f},\n{s}\n#EXT-X-ENDLIST\n')
        try:
            with check.open('x', encoding='utf-8') as f:
                f.write(data)
            result = json.loads(run(['ffprobe', '-v', 'error', *local_args, '-select_streams', 'v:0',
                                    '-show_frames', '-show_entries', 'frame=key_frame,best_effort_timestamp_time',
                                    '-of', 'json', str(check)]))
            frames = result.get('frames', [])
            if not frames or frames[0].get('key_frame') != 1:
                raise ValueError('seek segment is not independently decodable')
            ts = float(frames[0]['best_effort_timestamp_time'])
            if not math.isfinite(ts):
                raise ValueError('invalid seek frame timestamp')
            # Independently decode the selected encrypted segment, not a clear substitute.
            run(['ffmpeg', '-nostdin', '-v', 'error', '-xerror', *local_args, '-i', str(check), '-f', 'null', '-'])
            return ts
        finally:
            check.unlink(missing_ok=True)

    origin = first_frame(0)
    got = first_frame(selected) - origin if selected else 0.0
    # Compare against both playlist position and bounded distance from target.
    if abs(got - start) > 0.10 or not -0.05 <= target - got <= segment_seconds + 0.10:
        raise ValueError('Seek landed outside the target segment')
    return {'seek_target_s': target, 'seek_first_frame_s': round(got, 3), 'seek_within_one_segment': True,
            'seek_verification': 'encrypted-playlist-segment-random-access', 'seek_segment_index': selected}
