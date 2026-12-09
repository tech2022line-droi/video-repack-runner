# Targeted repair plan — run 48147417907
As of the 2026-12-09 inspection, 21 shards succeeded, 7 failed, 2 (28,29) still running. DO NOT start a retry while original run remains in progress. This branch is a draft, no deployment, dispatch, merge, or media writes.
Confirmed from seven completed failed job logs, nine failed videos (log prefixes only, no source metadata):
- shard 2: v-dd9938d14d (FPS), v-f2937d356e (ClientError, exact R2 operation not logged)
- shard 3: v-98727b2db8 (packager segment encryption heuristic)
- shard 9: v-0b8bd8c56d (FPS)
- shard 19: v-036ae63c86 (FPS)
- shard 21: v-bfb709bdff (generic media command failure)
- shard 23: v-d141297562 (FPS)
- shard 25: v-e7faa65e7f (seek gate), v-3138fb6c6c (FPS).
Parent 4f04ffaefa0283b547691f3a68623b4970142adc adds CFR normalization and exact CBC verification (candidate fixes, not proof on these files). This revision adds --only-prefix resolving each logged 12-character prefix uniquely against the existing SHA256-pinned 354-record catalog, rejecting missing/ambiguous/duplicate/invalid prefixes and conflict with --only/--limit. It uses existing immutable-receipt skip behavior, conditional object creation, full verify and remote SHA readback. No existing receipt is overwritten. No original deletions. The media-command diagnostic now reports only phase and exit code or timeout; it does not print arguments, paths, key material, stdout or stderr. No relaxed seek or FPS verification and no claim that seek/media errors are fixed; real retry and evidence required.
Actual local unit tests: 4/4 passed against exact retry_targets.py and test_retry_targets.py blobs. Integration into runner/packager is source-anchored, not tested with real R2/media. Original workflow unchanged (owner-only dispatch on main, shared concurrency lock). After original terminal, reconcile final logs and actual receipts; review and merge only authorized fixes, execute targeted retry on an authorized runner or existing all mode (skips verified receipts). Rerunning the old GitHub run would reuse old code, so it is not the fixed retry. No automatic dispatch or paid upgrade.
