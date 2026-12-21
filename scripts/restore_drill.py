#!/usr/bin/env python3
"""Restore drill: prove the backups can actually be restored (daily cron job).

A backup that was never restored is only a hope. Every day this restores, into a private
scratch folder, the newest automatic database backup (AutoBackUp) and the newest copy on the
backup drive, and checks each one:
  - SQLite integrity_check is ok;
  - every table of the live database exists in the restored copy (if not, the backup predates an
    upgrade: a warning, since the next backup includes the new tables);
  - key tables are not emptier than they should be (subscribers present if the live DB has any);
  - the backup is recent (newer than 3 backup intervals, at least 24 h);
and that the drive copy of .env, the radio settings and the rebuild kit are present and readable.
The live database is only read. The result goes to data/restore_drill.json, shown on MAP's
Readiness card (red when a check fails or the last drill is over 2 days old).
Exit codes: 0 all ok, 1 a check failed.
"""
import argparse
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))
from scripts.backup_guardianbridge import is_database_backup

import settings  # noqa: E402

KEY_TABLES = ("subscribers",)
# must match KIT_REQUIRED in copy_backups_to_usb.py (a test checks)
KIT_REQUIRED = ("REBUILD.md", "manifest.txt", "code/opt/GuardianBridge/settings.py", "code/www/map.php",
                "system/systemd/guardianbridge.service", "system/crontab.meshweather", "system/pip-freeze.txt",
                "system/permissions.txt")


def _tables(conn):
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")}


def _count(conn, table):
    return conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]


def live_summary(db_path):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    try:
        tables = _tables(conn)
        return tables, {t: _count(conn, t) for t in KEY_TABLES if t in tables}
    finally:
        conn.close()


def check_backup(label, path, live_tables, live_counts, max_age_hours, scratch):
    """Restore one backup file into scratch and check it. Returns a result dict."""
    result = {"source": label, "file": path.name, "ok": False, "problems": [], "warnings": []}
    age_h = (time.time() - path.stat().st_mtime) / 3600
    result["age_hours"] = round(age_h, 1)
    if age_h > max_age_hours:
        result["problems"].append(f"newest backup is {age_h:.0f} h old (limit {max_age_hours:.0f} h)")
    restored = scratch / f"restored-{label}.db"
    shutil.copyfile(path, restored)  # the restore: a plain copy of the backup file, as the runbook does
    try:
        conn = sqlite3.connect(str(restored), timeout=10)
        try:
            try:
                row = conn.execute("PRAGMA integrity_check").fetchone()
                if not row or row[0] != "ok":
                    result["problems"].append(f"integrity_check: {row[0] if row else 'no answer'}")
            except sqlite3.DatabaseError as e:  # badly damaged files make the check itself fail
                result["problems"].append(f"integrity_check: {e}")
            tables = _tables(conn)
            missing = sorted(live_tables - tables)
            if missing:
                # made before an upgrade added tables: restorable (the gateway creates them), but
                # what those tables hold is not in this copy yet; the next backup includes it
                result["warnings"].append("made before the last upgrade, so it lacks: " + ", ".join(missing[:8])
                                          + " (the next backup includes them)")
            counts = {t: _count(conn, t) for t in KEY_TABLES if t in tables}
            result["rows"] = counts
            for t, live_n in live_counts.items():
                if live_n > 0 and counts.get(t, 0) == 0:
                    result["problems"].append(f"{t} is empty in the backup but has {live_n} rows live")
        finally:
            conn.close()
    except sqlite3.Error as e:
        result["problems"].append(f"cannot open restored copy: {e}")
    result["ok"] = not result["problems"]
    return result


def check_drive_extras(drive):
    """The rebuild files on the backup drive: .env and radio settings (and the rebuild kit)."""
    problems = []
    envs = sorted(drive.glob("env_*.txt"), key=lambda p: p.stat().st_mtime)
    if not envs or envs[-1].stat().st_size == 0:
        problems.append("no .env copy on the backup drive")
    radios = sorted(drive.glob("radio_config_*.json"), key=lambda p: p.stat().st_mtime)
    if not radios:
        problems.append("no radio settings copy on the backup drive")
    else:
        try:
            json.loads(radios[-1].read_text())
        except (OSError, ValueError) as e:
            problems.append(f"radio settings copy unreadable: {e}")
    kits = sorted(drive.glob("rebuild_kit_*.tar.gz"), key=lambda p: p.stat().st_mtime)
    if not kits:
        problems.append("no rebuild kit on the backup drive")
    else:
        try:
            with tarfile.open(kits[-1], "r:gz") as tar:
                names = set(tar.getnames())
            lacking = [n for n in KIT_REQUIRED if n not in names]
            if lacking:
                problems.append(f"rebuild kit {kits[-1].name} lacks: " + ", ".join(lacking))
        except (OSError, tarfile.TarError) as e:
            problems.append(f"rebuild kit {kits[-1].name} unreadable: {e}")
    return problems


def write_result(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


def run(db_path, backup_dir, drive_dir, result_path, interval_hours):
    max_age = max(24.0, 3.0 * max(1, interval_hours))
    started = datetime.now(timezone.utc).isoformat()
    checks, problems, warnings = [], [], []
    try:
        live_tables, live_counts = live_summary(db_path)
    except sqlite3.Error as e:
        live_tables, live_counts = set(), {}
        problems.append(f"could not read the live database: {e}")
    with tempfile.TemporaryDirectory(prefix="gb-restore-drill-") as tmp:
        scratch = Path(tmp)
        os.chmod(scratch, 0o700)  # restored copies hold personal and medical details
        sources = [("AutoBackUp", Path(backup_dir))]
        if drive_dir:
            sources.append(("backup drive", Path(drive_dir)))
        for label, folder in sources:
            files = sorted((p for p in folder.glob("guardianbridge_db_*.db") if p.is_file() and is_database_backup(p)), key=lambda p: p.stat().st_mtime) if folder.is_dir() else []
            if not files:
                problems.append(f"{label}: no database backup found in {folder}")
                continue
            res = check_backup(label, files[-1], live_tables, live_counts, max_age, scratch)
            checks.append(res)
            problems.extend(f"{label}: {p}" for p in res["problems"])
            warnings.extend(f"{label}: {w}" for w in res["warnings"])
        if drive_dir and Path(drive_dir).is_dir():
            problems.extend(f"backup drive: {p}" for p in check_drive_extras(Path(drive_dir)))
    data = {"at": started, "ok": not problems, "problems": problems, "warnings": warnings, "checks": checks}
    try:
        previous = json.loads(Path(result_path).read_text())
        last = previous.get("last_success") or (previous.get("at") if previous.get("ok") else None)
    except (OSError, ValueError, AttributeError):
        last = None
    data["last_success"] = started if data["ok"] else last
    write_result(result_path, data)
    return data


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--db", default=settings.DB_PATH)
    ap.add_argument("--backup-dir", default=settings.AUTO_BACKUP_DIR)
    ap.add_argument("--drive-dir", default=settings.EXTERNAL_BACKUP_DIR)
    ap.add_argument("--result", default=os.path.join(settings.DATA_DIR, "restore_drill.json"))
    args = ap.parse_args()
    data = run(args.db, args.backup_dir, args.drive_dir, args.result, settings.AUTO_BACKUP_INTERVAL_HOURS)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if data["ok"]:
        print(f"{stamp} Restore drill OK: " + "; ".join(f"{c['source']} {c['file']} ({c['age_hours']} h old)" for c in data["checks"])
              + ("; note: " + "; ".join(data["warnings"]) if data["warnings"] else ""))
        return 0
    print(f"{stamp} Restore drill FAILED: " + "; ".join(data["problems"]), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
