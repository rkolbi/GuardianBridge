#!/usr/bin/env python3
# GuardianBridge - A Meshtastic Gateway for Community Resilience
# License: GNU General Public License v3.0 or later (see LICENSE file for details)
"""Refresh the NOAA Weather Radio station list from the NWS (weekly, meshweather crontab).

Downloads the data file behind https://www.weather.gov/nwr/station_listing (every transmitter in
the U.S. States and the U.S. Districts and Territories sections), checks it, and writes
data/nwr_stations.json. A failed or implausible download keeps the current list.

  --from-file ccl-data.js   use a saved copy instead of downloading
  --output PATH             where to write (default data/nwr_stations.json)
"""
import argparse
import json
import os
import sys
import tempfile
import urllib.request
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

import nwr_stations  # noqa: E402

USER_AGENT = "GuardianBridge NOAA Weather Radio station list (weekly)"


def download(url=nwr_stations.SOURCE_URL, timeout=60):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read(8 * 1024 * 1024).decode("utf-8", "replace"), response.headers.get("Last-Modified", "")


def write_atomic(path, doc):
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".nwr_stations.", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(doc, f, separators=(",", ":"))
        os.chmod(tmp, 0o664)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--from-file")
    parser.add_argument("--output", default=nwr_stations.live_file())
    args = parser.parse_args(argv)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        if args.from_file:
            with open(args.from_file, encoding="utf-8") as f:
                text, last_modified = f.read(), ""
        else:
            text, last_modified = download()
        doc = nwr_stations.build_document(nwr_stations.parse_ccl(text), last_modified=last_modified)
    except Exception as e:
        print(f"{stamp} NWR station list not updated (kept the current one): {e}", file=sys.stderr)
        return 1
    problems = nwr_stations.check_document(doc)
    if problems:
        print(f"{stamp} NWR station list not updated (kept the current one): " + "; ".join(problems), file=sys.stderr)
        return 1
    write_atomic(args.output, doc)
    states = len({s["state"] for s in doc["stations"]})
    print(f"{stamp} NWR station list updated: {doc['count']} transmitters in {states} states, districts and territories.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
