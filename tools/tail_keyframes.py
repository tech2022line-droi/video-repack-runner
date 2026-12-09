"""Avoid an isolated tiny terminal GOP without changing decoded media duration."""
import math
from fractions import Fraction


def terminal_gop(rate, segment_seconds, source_duration, stream_duration=None):
    rate = Fraction(rate)
    duration = float(source_duration)
    if not 1 <= float(rate) <= 120 or not math.isfinite(duration) or duration <= 0:
        raise ValueError('Invalid source timing')
    if type(segment_seconds) is not int or not 2 <= segment_seconds <= 10:
        raise ValueError('Invalid segment duration')
    # Prefer the video stream's own end, when its declared duration is credible.
    try:
        video = float(stream_duration)
        if math.isfinite(video) and video > 0 and abs(video - duration) <= 0.35:
            duration = video
    except (ValueError, TypeError):
        pass
    # Keep the normal keyframe grid. Omit only the final grid keyframe if it
    # would create <=250ms of video. Allow the last GOP to extend that far.
    cutoff = max(0.0, duration - 0.25)
    expression = f'expr:gte(t,n_forced*{segment_seconds})*lt(t,{cutoff:.9f})'
    gop = math.ceil(float(rate) * (segment_seconds + 0.25)) + 2
    return expression, str(gop)
