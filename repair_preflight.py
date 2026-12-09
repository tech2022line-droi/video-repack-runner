"""Validate repair targets and current run state; no access to media or secrets."""
import re

ALLOWED = frozenset('v-dd9938d14d,v-f2937d356e,v-98727b2db8,v-0b8bd8c56d,v-036ae63c86,v-bfb709bdff,v-d141297562,v-e7faa65e7f,v-3138fb6c6c'.split(','))


def preflight(raw_targets, current_id, get_json):
    targets = raw_targets.split(',')
    if not 1 <= len(targets) <= 9 or len(set(targets)) != len(targets) or any(p not in ALLOWED for p in targets):
        raise ValueError('Invalid or duplicate retry target')
    if type(current_id) is not int or current_id <= 0:
        raise ValueError('Invalid current run identity')
    original = get_json('/actions/runs/48147417907')
    if original.get('id') != 48147417907 or original.get('status') != 'completed':
        raise ValueError('Original bulk run is not finished')
    # Completed repair history may be deleted. Check live runs instead of depending
    # on their historical IDs. Both workflows retain the shared move-videos lock.
    current = get_json('/actions/runs?status=in_progress&per_page=100')
    rows = current.get('workflow_runs')
    if not isinstance(rows, list) or type(current.get('total_count')) is not int or current['total_count'] != len(rows):
        raise ValueError('Incomplete active-run inventory')
    if len(rows) != 1 or rows[0].get('id') != current_id or rows[0].get('status') != 'in_progress':
        raise ValueError('Unexpected active run; no media access')
    return targets
