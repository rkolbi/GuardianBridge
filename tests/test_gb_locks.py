"""gb_locks: locks are released when the holder dies (power cut, crash, kill), never stuck."""
import signal
import subprocess
import sys
import shutil
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import gb_locks  # noqa: E402

HOLDER = textwrap.dedent("""
    import sys, time
    sys.path.insert(0, {root!r})
    import gb_locks
    kind, path = sys.argv[1], sys.argv[2]
    if kind == "instance":
        assert gb_locks.acquire_instance_lock(path)
        print("held", flush=True); time.sleep(60)
    else:
        with gb_locks.file_lock(path):
            print("held", flush=True); time.sleep(60)
""")


class LockTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="gb-locks-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.procs = []
        self.addCleanup(lambda: [p.kill() for p in self.procs if p.poll() is None])

    def hold(self, kind, path):
        p = subprocess.Popen([sys.executable, "-c", HOLDER.format(root=str(ROOT)), kind, str(path)], stdout=subprocess.PIPE, text=True)
        self.procs.append(p)
        self.assertEqual(p.stdout.readline().strip(), "held")
        return p

    def test_instance_lock_refuses_second_run_and_frees_on_kill(self):
        lock = self.dir / "job.lock"
        holder = self.hold("instance", lock)
        self.assertFalse(gb_locks.acquire_instance_lock(str(lock)))  # still running: skip
        holder.send_signal(signal.SIGKILL)  # like a power cut: no cleanup runs
        holder.wait()
        self.assertTrue(gb_locks.acquire_instance_lock(str(lock)))  # free at once, not after 30 min
        gb_locks.release_instance_lock(str(lock))

    def test_file_lock_times_out_while_held_and_frees_on_kill(self):
        lock = self.dir / "outgoing.lock"
        holder = self.hold("file", lock)
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            with gb_locks.file_lock(str(lock), timeout=0.3):
                pass
        self.assertLess(time.monotonic() - start, 2)
        holder.send_signal(signal.SIGKILL)
        holder.wait()
        with gb_locks.file_lock(str(lock)):  # the old O_EXCL lock would stay stuck for ever here
            pass

    def test_old_style_lock_files_do_not_block(self):
        (self.dir / "email_processor.lock").write_text("12345")  # left behind by the old code
        self.assertTrue(gb_locks.acquire_instance_lock(str(self.dir / "email_processor.lock")))
        gb_locks.release_instance_lock(str(self.dir / "email_processor.lock"))
        (self.dir / "status.json.lock").write_text("")
        with gb_locks.file_lock(str(self.dir / "status.json.lock")):
            pass
        self.assertTrue((self.dir / "email_processor.lock").exists())  # untouched, so old code after a rollback is unaffected

    def test_run_time_limit_cannot_be_swallowed(self):
        code = textwrap.dedent(f"""
            import sys, time
            sys.path.insert(0, {str(ROOT)!r})
            import gb_locks
            gb_locks.limit_run_time(1, "test job")
            try:
                try:
                    while True:
                        time.sleep(0.05)
                except Exception:
                    print("swallowed")  # a job's broad handler must not catch it
            except gb_locks.RunTimeLimit:
                print("stopped")
        """)
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=20).stdout
        self.assertEqual(out.strip(), "stopped")

    def test_jobs_use_the_new_locks(self):
        for name in ("email_processor.py", "weather_fetcher.py"):
            text = (ROOT / name).read_text()
            self.assertIn("from gb_locks import", text)
            self.assertNotIn("O_EXCL", text, name)
            self.assertIn("limit_run_time(", text)
        self.assertIn("return gb_locks.file_lock(lock_file_path)", (ROOT / "dispatcher" / "core.py").read_text())


if __name__ == "__main__":
    unittest.main()
