"""Locks that cannot get stuck.

The old locks were files created with O_EXCL and removed afterwards. If the process died while
holding one (power cut, crash, kill, reboot), the file stayed: the cron jobs then skipped every
run for 30 minutes, and the outgoing-email lock blocked sending until someone deleted the file.

These use flock(): the kernel releases the lock when the process ends, however it ends. The
lock file itself stays (that is normal and harmless). Lock files are named *.flock, so they never
collide with the old *.lock files (old code, e.g. after a rollback, treats any *.lock as held).
"""
import errno
import fcntl
import logging
import os
import signal
import time
from contextlib import contextmanager

_held = {}  # path -> fd of instance locks held for the life of this process


def _flock_path(lock_path):
    return lock_path[:-5] + ".flock" if lock_path.endswith(".lock") else lock_path + ".flock"


def _open(path):
    return os.open(path, os.O_RDWR | os.O_CREAT, 0o660)


@contextmanager
def file_lock(lock_path, timeout=1.0):
    """Exclusive lock for a short critical section; TimeoutError if not free within timeout."""
    path = _flock_path(lock_path)
    fd = _open(path)
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as e:
                if e.errno not in (errno.EAGAIN, errno.EACCES):
                    raise
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Could not acquire lock {path} within {timeout:g} s.")
                time.sleep(0.05)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def acquire_instance_lock(lock_path):
    """True if this process is now the only instance; False if another one is still running.
    Held until release_instance_lock() or the process ends."""
    path = _flock_path(lock_path)
    if path in _held:
        return True
    fd = _open(path)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as e:
        os.close(fd)
        if e.errno in (errno.EAGAIN, errno.EACCES):
            return False
        raise
    os.ftruncate(fd, 0)
    os.write(fd, str(os.getpid()).encode())
    _held[path] = fd
    return True


def release_instance_lock(lock_path):
    fd = _held.pop(_flock_path(lock_path), None)
    if fd is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


class RunTimeLimit(BaseException):
    """Raised inside a job that ran longer than its limit (see limit_run_time). A BaseException,
    so the jobs' broad "except Exception" handlers cannot swallow it and carry on."""


def limit_run_time(seconds, name):
    """A cron job that hangs must not hold its lock for ever: after `seconds` raise RunTimeLimit
    in the main thread, so the job's own cleanup (finally blocks) runs and it exits."""
    def _expired(signum, frame):
        logging.error(f"{name} ran longer than {seconds} s; stopping this run.")
        raise RunTimeLimit(f"{name} exceeded {seconds} s")
    signal.signal(signal.SIGALRM, _expired)
    signal.alarm(int(seconds))
