# Sharing copy

This directory contains GuardianBridge application source, web assets, tests, and documentation copied from the running installation on December 15, 2026. It is intended for sharing as source code.

The copy omits the live `.env`, database and SQLite journals, runtime `data/`, automatic backups, releases, mock data, virtual environment, caches, private key files, and documentation screenshots. The operator runbook uses placeholders for local host and hardware details. Test fixtures use example node IDs and locations.

To deploy, follow `Docs/Guide to Deploying GuardianBridge.md` and create your own `.env` from `.env.example`. This directory does not contain a working installation's credentials or member records.

Bundled web asset licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), with the full license texts in `third_party/licenses/`.
