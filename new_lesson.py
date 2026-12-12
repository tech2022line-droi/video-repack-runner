"""Package a new admin upload using the existing move_abr pipeline."""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid

import move_abr as move

INDEX = "abr-move/v1/video-index.json"
INDEX_LIMIT = 1 << 20
PREFIX = "admin-upload/v1/"
VIDEO_ID = re.compile(r"[0-9a-f]{32}\Z")


def read_index(s3):
    response = s3.get_object(Bucket=move.BUCKET, Key=INDEX)
    body = response["Body"]
    try:
        size = response["ContentLength"]
        move.check(0 < size <= INDEX_LIMIT, "index size")
        raw = body.read(INDEX_LIMIT + 1)
        move.check(len(raw) == size, "index length")
    finally:
        body.close()
    value = json.loads(raw)
    move.check(value.get("schema") == "tl-abr-move-index-v1" and isinstance(value.get("videos"), dict)
               and all(VIDEO_ID.fullmatch(key) and isinstance(asset, str) and move.ASSET.fullmatch(asset)
                       for key, asset in value["videos"].items()), "index format")
    return response["ETag"], raw, value


def store_json(s3, key, raw, **condition):
    return s3.put_object(Bucket=move.BUCKET, Key=key, Body=raw, ContentLength=len(raw),
                         ContentType="application/json", CacheControl="private, no-store", **condition)


def publish(s3, video_id, asset):
    for attempt in range(10):
        etag, raw, value = read_index(s3)
        existing = value["videos"].get(video_id)
        if existing == asset:
            return
        move.check(existing is None, "video id collision")
        value["videos"][video_id] = asset
        updated = move.canonical(value)
        move.check(len(updated) <= INDEX_LIMIT, "index capacity")
        backup = "abr-move/v1/index-backups/" + uuid.uuid4().hex + ".json"
        store_json(s3, backup, raw, IfNoneMatch="*")
        move.check(move.get_small(s3, backup, INDEX_LIMIT) == raw, "index backup readback")
        try:
            store_json(s3, INDEX, updated, IfMatch=etag)
        except Exception as error:
            response = getattr(error, "response", {})
            code = response.get("Error", {}).get("Code")
            if code not in ("PreconditionFailed", "ConditionalRequestConflict", "412", "409"):
                raise
            time.sleep(min(0.05 * 2 ** attempt, 1))
            continue
        _, _, observed = read_index(s3)
        move.check(observed["videos"].get(video_id) == asset, "index readback")
        return
    raise RuntimeError("index contention")


def packager_input(s3, row, temp):
    """Return the row to package. The packager needs one video, one audio and a constant frame rate;
    silent clips, phone or screen recordings and low resolutions are converted to that first."""
    with tempfile.TemporaryDirectory(prefix="tl-fix-", dir=temp) as folder:
        source, fixed = os.path.join(folder, "in.mp4"), os.path.join(folder, "out.mp4")
        move.download(s3, row, move.Path(source))
        probe = subprocess.run(["ffprobe", "-v", "error", "-show_entries",
                                "stream=codec_type,height,r_frame_rate,avg_frame_rate", "-of", "json", source],
                               check=True, capture_output=True)
        streams = json.loads(probe.stdout)["streams"]
        video = [item for item in streams if item["codec_type"] == "video"]
        audio = [item for item in streams if item["codec_type"] == "audio"]
        move.check(video, "no video stream")
        steady = video[0]["r_frame_rate"] == video[0]["avg_frame_rate"]
        tall = video[0]["height"] >= 720  # two quality levels need a 720p source
        if steady and tall and len(streams) == 2 and len(audio) == 1:
            return row
        top, bottom = (int(part) for part in video[0]["avg_frame_rate"].split("/"))
        rate = 60 if bottom and top / bottom > 45 else 30 if bottom and top / bottom > 27 else 25
        command = ["ffmpeg", "-nostdin", "-v", "error", "-i", source]
        if not audio:
            command += ["-f", "lavfi", "-i", "anullsrc=r=48000:cl=stereo"]
        command += ["-map", "0:v:0", "-map", "0:a:0" if audio else "1:a:0", "-shortest",
                    "-vf", "fps=%d" % rate + ("" if tall else ",scale=-2:720"), "-c:v", "libx264", "-preset", "veryfast", "-crf", "18",
                    "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k", fixed]
        subprocess.run(command, check=True, capture_output=True)
        key = PREFIX + row["asset_id"] + "/fixed.mp4"
        digest, size = move.sha_file(move.Path(fixed)), os.path.getsize(fixed)
        with open(fixed, "rb") as body:
            s3.put_object(Bucket=move.BUCKET, Key=key, Body=body, ContentLength=size, ContentType="video/mp4")
        return dict(row, object_key=key, source_bytes=size, sha256=digest)


def process_upload(s3, asset, kek, temp):
    move.check(move.ASSET.fullmatch(asset), "invalid asset")
    base = PREFIX + asset
    job = json.loads(move.get_small(s3, base + "/job.json", 4096))
    video_id = "ad601d00" + asset[2:26]
    size = job["size"]
    move.check(job["schema"] == "tl-admin-upload-v1" and job["videoId"] == video_id
               and type(size) is int and 0 < size <= 2 * 1024 ** 3, "invalid upload job")
    _, _, index = read_index(s3)
    move.check(index["videos"].get(video_id) in (None, asset), "video id collision")
    if index["videos"].get(video_id) == asset:
        return

    source = base + "/source.mp4"
    response = s3.get_object(Bucket=move.BUCKET, Key=source)
    body = response["Body"]
    digest = hashlib.sha256()
    observed = 0
    try:
        move.check(response["ContentLength"] == size, "source size")
        header = body.read(12)
        move.check(len(header) == 12 and header[4:8] == b"ftyp", "MP4 required")
        digest.update(header)
        observed = len(header)
        for block in body.iter_chunks(chunk_size=1 << 20):
            observed += len(block)
            move.check(observed <= size, "source overflow")
            digest.update(block)
    finally:
        body.close()
    move.check(observed == size, "source truncated")
    row = dict(asset_id=asset, video_id=video_id, object_key=source, source_bytes=size, sha256=digest.hexdigest())
    if move.get_small(s3, move.RECEIPT_PREFIX + asset + ".json", 4 << 20, missing_ok=True) is None:
        move.process(s3, packager_input(s3, row, temp), kek, temp)
    receipt = json.loads(move.get_small(s3, move.RECEIPT_PREFIX + asset + ".json", 4 << 20))
    move.check(receipt["video_id"] == video_id and receipt["source_asset_id"] == asset, "receipt identity")
    publish(s3, video_id, asset)


def pending(s3):
    _, _, index = read_index(s3)
    keys = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=move.BUCKET, Prefix=PREFIX):
        keys.update(item["Key"] for item in page.get("Contents", []))
    found = []
    for key in sorted(keys):
        asset = key[len(PREFIX):].split("/")[0]
        if (key == PREFIX + asset + "/source.mp4" and move.ASSET.fullmatch(asset)
                and PREFIX + asset + "/failed.json" not in keys
                and "ad601d00" + asset[2:26] not in index["videos"]):
            found.append(asset)
    return found


def main():
    os.umask(0o077)
    if sys.argv[1:] == ["--pending"]:
        count = len(pending(move.client()))
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            output.write("count=%d\n" % count)
        return
    secret = os.environ.pop("MEDIA_KEK_HEX", "")
    move.check(move.HEX64.fullmatch(secret), "KEK format")
    kek = bytes.fromhex(secret)
    del secret
    s3 = move.client()
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "CLOUDFLARE_ACCOUNT_ID"):
        os.environ.pop(name, None)
    temp = os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()
    failed = 0
    for asset in pending(s3):
        try:
            process_upload(s3, asset, kek, temp)
        except Exception:
            failed += 1
            store_json(s3, PREFIX + asset + "/failed.json", b"{}")
    move.check(failed == 0, "some lessons failed")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("Lesson publication failed.", file=sys.stderr)
        sys.exit(1)
    print("Lesson publication complete.")
