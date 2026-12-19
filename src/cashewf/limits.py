"""Shared admission limits and cooperative Linux operation budgets."""
from contextvars import ContextVar
from functools import wraps
from time import monotonic
import os

MAX_BYTES = 32 * 1024 * 1024
MAX_EVIDENCE = 100_000
MAX_RSS = 768 * 1024 * 1024
MAX_SECONDS = 120
_deadline = ContextVar('cashewf_deadline', default=None)


class LimitError(ValueError):
    def __init__(self, resource: str):
        self.resource = resource
        super().__init__(f'{resource} limit exceeded')


def resident_bytes():
    with open('/proc/self/statm', encoding='ascii') as stream:
        pages = int(stream.read().split()[1])
    return pages * PAGE_SIZE


PAGE_SIZE = os.sysconf('SC_PAGE_SIZE')


def check():
    end = _deadline.get()
    if end is not None and monotonic() >= end:
        raise LimitError('operation duration')
    if resident_bytes() > MAX_RSS:
        raise LimitError('process memory')


def bounded(operation):
    """Nested operations share the earliest deadline. Check writes before commit."""
    @wraps(operation)
    def run(*args, **kwargs):
        token = _deadline.set(_deadline.get() or monotonic() + MAX_SECONDS)
        try:
            check()
            return operation(*args, **kwargs)
        finally:
            _deadline.reset(token)
    return run


def volume(data, specs):
    total = 0
    for key, spec in specs.items():
        rows = data.get(key)
        if type(rows) is list:
            if len(rows) > spec['max_records']:
                raise LimitError(key)
            total += len(rows)
    if total > MAX_EVIDENCE:
        raise LimitError('aggregate evidence')


def size(payload):
    # Canonical JSON uses ASCII escapes, so bytes and characters agree.
    if len(payload) > MAX_BYTES:
        raise LimitError('observation size')
