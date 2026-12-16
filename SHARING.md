# Sharing copy

This directory contains GuardianBridge application source, web assets, tests, and documentation updated from the running installation on December 16, 2026. It is intended for sharing as source code.

The copy omits the live `.env`, database and SQLite journals, runtime `data/`, automatic backups, releases, mock data, virtual environment, caches, and private key files. The documentation screenshots in `Docs/Images/v1.6/` come from a demo gateway with made-up members, node IDs and phone numbers, positions masked on screen and no map of a real area. The operator runbook uses placeholders for local host and hardware details. Test fixtures use example node IDs and locations.

To deploy on a fresh Debian-style host, follow `Docs/Guide to Deploying GuardianBridge.md` and run `scripts/install_guardianbridge.sh`. It installs Apache, PHP, the required Python packages, and NOAA RTL-SDR tools. If installation stops, rerun the same checkout with `--resume`. This directory does not contain a working installation's credentials or member records.

Bundled web asset licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), with the full license texts in `third_party/licenses/`.
