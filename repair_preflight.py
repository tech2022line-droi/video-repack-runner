"""Validate the single remaining repair target. Workflow concurrency is the lock."""

TARGET = 'v-bfb709bdff'


def preflight(raw_targets):
    if raw_targets != TARGET:
        raise ValueError('Only the remaining failed asset may be repaired')
    return [TARGET]
