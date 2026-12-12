"""Bounded, order-preserving parallelism for independent qualification controls.

Qualification spends most of its time waiting on subprocesses: contained release runs, native
twins and the frozen legacy runtime. Independent controls may overlap, but nothing is skipped:
every control still runs, results come back in input order, and the first failure in input order
is raised after the controls already started have finished.

EMUMEE_QUALIFY_WORKERS bounds the threads in one pool (1 restores serial execution).
Work that cannot share the host, such as a frozen legacy run that touches about 8 GB, takes a
session-wide named mutex so that it stays serial across every thread and process.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes
import os


def workers(default=4):
    value = os.environ.get('EMUMEE_QUALIFY_WORKERS')
    count = int(value) if value else default
    if count < 1:
        raise ValueError('EMUMEE_QUALIFY_WORKERS must be at least 1')
    return count


def ordered_map(function, items, limit=None):
    """Return [function(item) for item in items], running up to `limit` items at once."""
    items = list(items)
    count = min(limit or workers(), len(items))
    if count <= 1:
        return [function(item) for item in items]
    with ThreadPoolExecutor(max_workers=count) as pool:
        futures = [pool.submit(function, item) for item in items]
        try:
            return [future.result() for future in futures]
        except BaseException:
            for future in futures:
                future.cancel()
            raise


@contextmanager
def exclusive(name):
    """Hold the session-wide mutex `name` (one holder across all threads and processes)."""
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CreateMutexW.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p)
    kernel32.WaitForSingleObject.argtypes = (ctypes.c_void_p, ctypes.c_ulong)
    kernel32.ReleaseMutex.argtypes = kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
    handle = kernel32.CreateMutexW(None, 0, 'Local\\' + name)
    if not handle:
        raise OSError(ctypes.get_last_error(), f'CreateMutexW {name}')
    try:
        # WAIT_ABANDONED (0x80) still grants ownership: a holder died, and the work it guarded is per-call.
        if kernel32.WaitForSingleObject(handle, 0xFFFFFFFF) not in (0, 0x80):
            raise OSError(ctypes.get_last_error(), f'WaitForSingleObject {name}')
        try:
            yield
        finally:
            kernel32.ReleaseMutex(handle)
    finally:
        kernel32.CloseHandle(handle)
