# Video re-packaging runner

Re-packages videos stored in a private Cloudflare R2 bucket as AES-128 encrypted HLS
(360p/720p, H.264 CRF 23 capped, 4-second segments), verifies every output object,
uploads it back to the same private bucket, and reads every object back to compare SHA-256.

- `move_abr.py` – batch driver (one shard of the catalog per job; re-runs skip finished videos).
- `tools/package_abr.py` – ABR packager (one random media key per video, random IV per segment).
- `stage2/publication_verifier.py`, `sec032/*` – independent verifier of each package.

No media, keys or credentials are stored in this repository. Credentials are GitHub
secrets; the per-video media keys are sealed with AES-GCM under a key-encryption key that
exists only as a secret and an offline owner copy. Only the repository owner can start the
workflow (`workflow_dispatch`). AES-128 HLS is not DRM.
