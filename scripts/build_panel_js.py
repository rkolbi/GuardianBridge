#!/usr/bin/env python3
"""Build the MAP and MOP page scripts from their parts.

www/map-items/map_app.js and mop_app.js are each one large function whose parts share its
variables, so they cannot be loaded as separate files. Instead they are kept as smaller files
by topic in panel_src/map_app/ and panel_src/mop_app/, and this script joins them, in name
order, into the single file the browser loads. Edit the parts, never the built files, then run:

    python3 scripts/build_panel_js.py           write the built files
    python3 scripts/build_panel_js.py --check   exit 1 if a built file is out of date (the tests run this)
"""
import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = ("map_app", "mop_app")


def parts(name, repo=REPO):
    return sorted((repo / "panel_src" / name).glob("*.js"))


def built_text(name, repo=REPO):
    found = parts(name, repo)
    if not found:
        raise SystemExit(f"no parts found in panel_src/{name}/")
    return "".join(p.read_text(encoding="utf-8") for p in found)


def target(name, repo=REPO):
    return repo / "www" / "map-items" / f"{name}.js"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="only report whether the built files are current")
    args = ap.parse_args(argv)
    stale = []
    for name in SCRIPTS:
        text = built_text(name)
        out = target(name)
        current = out.read_text(encoding="utf-8") if out.exists() else None
        if current == text:
            continue
        if args.check:
            stale.append(out.name)
            continue
        tmp = out.with_name(out.name + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(out)
        print(f"built {out.relative_to(REPO)} from {len(parts(name))} parts")
    if stale:
        print(f"out of date: {', '.join(stale)}; run python3 scripts/build_panel_js.py", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
