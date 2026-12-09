"""Verify CFR using MPEG-TS packet presentation timestamps, not inferred r_frame_rate."""
import math


def verify_frame_timing(packets, advertised_fps):
    fps = float(advertised_fps)
    if not math.isfinite(fps) or not 1 <= fps <= 120 or not packets:
        raise ValueError('invalid advertised frame rate or empty video segment')
    period = 1.0 / fps
    # TS clock: 90 kHz. ffprobe decimal output and master FPS rounding (3 decimals).
    tolerance = 2 / 90000 + 0.000501 / (fps * (fps - 0.000501))
    def seconds(value):
        x = float(value)
        if not math.isfinite(x):
            raise ValueError('invalid video packet timing')
        return x
    pts = []
    durations = []
    for packet in packets:
        if packet.get('pts_time') in (None, '', 'N/A'):
            raise ValueError('video packet without presentation timestamp')
        pts.append(seconds(packet['pts_time']))
        raw = packet.get('duration_time')
        duration = None if raw in (None, '', 'N/A') else seconds(raw)
        if duration is not None and (duration <= 0 or abs(duration - period) > tolerance):
            raise ValueError('decoded frame duration differs from FRAME-RATE')
        durations.append(duration)
    order = sorted(range(len(pts)), key=pts.__getitem__)
    for a, b in zip(order, order[1:]):
        if abs(pts[b] - pts[a] - period) > tolerance:
            raise ValueError('decoded presentation cadence differs from FRAME-RATE')
    if len(pts) == 1 and durations[0] is None:
        raise ValueError('single-frame segment has no verifiable duration')
    first, last = order[0], order[-1]
    return {'start': pts[first], 'end': pts[last] + (durations[last] if durations[last] is not None else period), 'frame': period}
