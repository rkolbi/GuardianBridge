#!/usr/bin/env python3
"""
Copy GuardianBridge backups to a second drive (default /mnt/USB/GuardianBridge-backups).

Copies, once per run (meant for a daily cron job):
  - the newest automatic database backup (verified with PRAGMA integrity_check)
  - the radio configuration backup (radio_config_backup.json, contains channel keys)
  - .env (settings and email credentials needed to rebuild the gateway)
  - a rebuild kit (rebuild_kit_<date>.tar.gz): the code, GuardianBridge's web files, its systemd
    units, crontab, logrotate and Apache config, permissions and ACLs, the exact Python package
    list, and Docs/REBUILD.md, the step-by-step rebuild on new hardware. A problem building the
    kit is reported but never stops the database copy.

The destination folder is private (0700) and every file is 0600, because the backups
contain subscribers' personal and medical details. Copies older than --keep-days are removed.
Exit codes: 0 ok, 1 nothing copied / error, 2 destination drive not mounted.
"""
import argparse
import io
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import time
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

try:
    import settings  # noqa: E402
except Exception:  # settings import should never stop a backup
    settings = None


from scripts.backup_guardianbridge import is_database_backup


def _setting(name, default):
    return getattr(settings, name, default) if settings is not None else default


def newest_db_backup(backup_dir: Path):
    candidates = sorted((p for p in backup_dir.glob("guardianbridge_db_*.db") if p.is_file() and is_database_backup(p)), key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0] if candidates else None


def verify_sqlite(path: Path) -> bool:
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            row = conn.execute("PRAGMA integrity_check").fetchone()
            return bool(row) and row[0] == "ok"
        finally:
            conn.close()
    except sqlite3.Error:
        return False


def mounted_drive_ok(dest: Path) -> bool:
    """Refuse to write into an empty mount point (drive not mounted) on the system disk."""
    probe = dest
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    mount = probe
    while not os.path.ismount(mount) and mount != mount.parent:
        mount = mount.parent
    return str(mount) != "/"


def copy_private(src: Path, dest: Path):
    tmp = dest.with_name(dest.name + ".tmp")
    shutil.copyfile(src, tmp)
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest)


def prune(dest_dir: Path, keep_days: int) -> int:
    """Remove copies older than keep_days, but never the newest database copy: if backups
    stopped for a month, the drive must still hold the last good one."""
    cutoff = time.time() - keep_days * 86400
    try:
        paths = list(dest_dir.iterdir())
        databases = [p for p in paths if p.is_file() and is_database_backup(p)]
        newest_db = max(databases, key=lambda p: p.stat().st_mtime, default=None)
        candidates = [p for p in paths if p.is_file() and not p.is_symlink()
                      and (is_database_backup(p) or re.fullmatch(
                          r"(?:radio_config_\d{8}\.json|env_\d{8}\.txt|rebuild_kit_\d{8}\.tar\.gz)", p.name))]
        expired = [p for p in candidates if p != newest_db and p.stat().st_mtime < cutoff]
    except OSError:
        return 0
    removed = 0
    for path in expired:
        path.unlink()
        removed += 1
    return removed


# What the rebuild kit collects. Paths are those of this gateway (see Docs/REBUILD.md).
WWW_DIR = Path("/var/www")
WWW_FILES = ("map.php", "mop.php", "db.php", "gb_session.php", "gb_login_guard.php")
SYSTEMD_DIR = Path("/etc/systemd/system")
APACHE_SITES_DIR = Path("/etc/apache2/sites-enabled")
SYSTEM_FILES = {
    "system/logrotate.guardianbridge": Path("/etc/logrotate.d/guardianbridge"),
}
CODE_SKIP = {".venv", "data", "AutoBackUp", "__pycache__", ".git", ".pytest_cache", "releases", "mock", "firmware"}
KIT_REQUIRED = ("REBUILD.md", "manifest.txt", "code/opt/GuardianBridge/settings.py", "code/www/map.php",
                "system/systemd/guardianbridge.service", "system/crontab.meshweather", "system/pip-freeze.txt",
                "system/permissions.txt")


def _run(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        return out.stdout if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def build_rebuild_kit(target: Path, base_dir: Path = BASE_DIR, www_dir: Path = WWW_DIR,
                      systemd_dir: Path = SYSTEMD_DIR, system_files=None, commands=None,
                      apache_sites_dir: Path = APACHE_SITES_DIR):
    """Write the rebuild kit to target (0600). Returns (included, missing)."""
    system_files = SYSTEM_FILES if system_files is None else system_files
    commands = commands or {
        # the service user's jobs, also when run by hand as root
        "system/crontab.meshweather": ["crontab", "-u", "meshweather", "-l"] if os.geteuid() == 0 else ["crontab", "-l"],
        "system/pip-freeze.txt": [sys.executable, "-m", "pip", "freeze"],
        "system/permissions.txt": None,  # built below
    }
    included, missing = [], []
    tmp = target.with_name(target.name + ".tmp")
    with tarfile.open(tmp, "w:gz") as tar:
        def add_text(name, text):
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = int(time.time())
            info.mode = 0o600
            tar.addfile(info, io.BytesIO(data))
            included.append(name)

        def add_path(name, path: Path):
            try:
                tar.add(str(path), arcname=name, recursive=False)
                included.append(name)
            except OSError as e:
                missing.append(f"{name} ({e.strerror or e})")

        rebuild = base_dir / "Docs" / "REBUILD.md"
        add_path("REBUILD.md", rebuild) if rebuild.exists() else missing.append("REBUILD.md")
        # the code, without data, secrets, the virtualenv or caches
        for root, dirs, files in os.walk(base_dir):
            dirs[:] = sorted(d for d in dirs if d not in CODE_SKIP)
            rel = Path(root).relative_to(base_dir)
            for f in sorted(files):
                if f == ".env" or f.endswith((".pyc", ".lock", ".flock")):
                    continue
                add_path(str(Path("code/opt/GuardianBridge") / rel / f), Path(root) / f)
        # GuardianBridge's web files only (the web root holds other sites too); map tiles re-download
        for f in WWW_FILES:
            p = www_dir / f
            add_path(f"code/www/{f}", p) if p.exists() else missing.append(f"code/www/{f}")
        items = www_dir / "map-items"
        if items.is_dir():
            for root, dirs, files in os.walk(items):
                dirs[:] = sorted(d for d in dirs if d != "map-tiles")
                rel = Path(root).relative_to(www_dir)
                for f in sorted(files):
                    add_path(str(Path("code/www") / rel / f), Path(root) / f)
        # systemd units and drop-ins
        for p in sorted(systemd_dir.glob("guardianbridge*")):
            if p.is_dir():
                for q in sorted(p.iterdir()):
                    add_path(f"system/systemd/{p.name}/{q.name}", q)
            else:
                add_path(f"system/systemd/{p.name}", p)
        for name, p in system_files.items():
            add_path(name, p) if p.exists() else missing.append(name)
        # Capture the active GuardianBridge site. Fresh installs enable guardianbridge.conf;
        # older gateways may still use Debian's 000-default.conf. Save the resolved file under
        # one stable archive name so the rebuild procedure works for either installation.
        apache_site = next((p for name in ("guardianbridge.conf", "000-default.conf")
                            if (p := apache_sites_dir / name).exists()), None)
        if apache_site is not None:
            add_path("system/apache-site.conf", apache_site.resolve())  # enabled sites are normally symlinks
        else:
            missing.append("system/apache-site.conf")
        for name, cmd in commands.items():
            if cmd is None:
                continue
            out = _run(cmd)
            add_text(name, out) if out is not None else missing.append(name)
        perms = []
        for p in (base_dir, base_dir / ".env", base_dir / "data", base_dir / "AutoBackUp", Path("/var/lib/guardianbridge"),
                  Path("/var/lib/guardianbridge/sessions")):
            out = _run(["stat", "-c", "%U:%G %a %n", str(p)])
            perms.append(out.strip() if out else f"? {p}")
        acl = _run(["getfacl", "-p", str(base_dir / "data")])
        ids = _run(["id", "meshweather"])
        add_text("system/permissions.txt", "# owner:group mode path\n" + "\n".join(perms)
                 + "\n\n# ACL of data/ (restore with: setfacl --restore=<this section saved to a file>)\n" + (acl or "? getfacl failed\n")
                 + "\n# service user\n" + (ids or "? id meshweather failed\n"))
        add_text("manifest.txt", f"GuardianBridge rebuild kit, {datetime.now().isoformat()}\n\nIncluded: {len(included)} files\n"
                 + ("Missing (collect by hand):\n" + "\n".join(f"  {m}" for m in missing) + "\n" if missing else "Nothing missing.\n"))
    os.chmod(tmp, 0o600)
    os.replace(tmp, target)
    return included, missing


def main() -> int:
    parser = argparse.ArgumentParser(description="Copy GuardianBridge backups to a second drive.")
    parser.add_argument("--dest", default=_setting("EXTERNAL_BACKUP_DIR", "/mnt/USB/GuardianBridge-backups"))
    parser.add_argument("--backup-dir", default=_setting("AUTO_BACKUP_DIR", str(BASE_DIR / "AutoBackUp")))
    parser.add_argument("--env-file", default=str(BASE_DIR / ".env"))
    parser.add_argument("--keep-days", type=int, default=30)
    args = parser.parse_args()

    if not args.dest:
        print("EXTERNAL_BACKUP_DIR is blank; nothing to do.")
        return 0
    dest = Path(args.dest)
    if not mounted_drive_ok(dest):
        print(f"ERROR: {dest} is not on a mounted drive (is the USB drive connected?).", file=sys.stderr)
        return 2
    dest.mkdir(parents=True, exist_ok=True)
    os.chmod(dest, 0o700)

    stamp = datetime.now().strftime("%Y%m%d")
    copied = []
    backup_dir = Path(args.backup_dir)

    db_backup = newest_db_backup(backup_dir)
    if db_backup is None:
        print(f"ERROR: no database backups found in {backup_dir}.", file=sys.stderr)
    elif not verify_sqlite(db_backup):
        print(f"ERROR: newest backup {db_backup.name} failed integrity check; not copied.", file=sys.stderr)
    else:
        target = dest / db_backup.name
        if not target.exists():
            copy_private(db_backup, target)
            if not verify_sqlite(target):
                target.unlink(missing_ok=True)
                print(f"ERROR: copy of {db_backup.name} failed verification on the drive.", file=sys.stderr)
                return 1
        elif not verify_sqlite(target):
            print("ERROR: existing drive copy failed verification.", file=sys.stderr)
            return 1
        copied.append(target.name)

    db_verified = bool(copied)
    radio = backup_dir / "radio_config_backup.json"
    if radio.exists():
        target = dest / f"radio_config_{stamp}.json"
        copy_private(radio, target)
        copied.append(target.name)

    env_file = Path(args.env_file)
    if env_file.exists():
        target = dest / f"env_{stamp}.txt"
        copy_private(env_file, target)
        copied.append(target.name)

    try:
        kit = dest / f"rebuild_kit_{stamp}.tar.gz"
        included, missing = build_rebuild_kit(kit)
        copied.append(kit.name)
        if missing:
            print(f"WARNING: rebuild kit is missing: {', '.join(missing)}", file=sys.stderr)
    except Exception as e:  # never let the kit stop the database copy
        print(f"ERROR: could not build the rebuild kit: {e}", file=sys.stderr)

    if not db_verified:
        return 1  # nothing new and verified on the drive: keep every older copy
    removed = prune(dest, max(1, args.keep_days))
    (dest / "LATEST.txt").write_text(f"{datetime.now().isoformat()}\n" + "\n".join(copied) + "\n")
    os.chmod(dest / "LATEST.txt", 0o600)
    if dest == Path(_setting("EXTERNAL_BACKUP_DIR", "/mnt/USB/GuardianBridge-backups")):
        (Path(_setting("DATA_DIR", BASE_DIR / "data")) / "external_backup.ok").touch()
    print(f"Copied {len(copied)} file(s) to {dest}: {', '.join(copied)}; removed {removed} old file(s).")
    return 0 if db_backup is not None and copied else 1


if __name__ == "__main__":
    sys.exit(main())
