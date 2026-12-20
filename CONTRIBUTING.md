# Contributing to GuardianBridge

Thank you for helping improve GuardianBridge. Bug reports, documentation corrections, tests and focused code changes are welcome.

### Maintainer availability

GuardianBridge is maintained by one developer in spare time, so reviews may take a while. For a substantial change, open an issue first to agree on the scope before investing in an implementation.

## How Can I Contribute?

### Reporting Bugs

Check the existing [issues](https://github.com/rkolbi/GuardianBridge/issues) before opening a report.

Include enough detail to reproduce and assess the problem:

- A clear and descriptive title.
- Steps to reproduce the bug.
- What you expected to happen vs. what actually happened.
- Relevant excerpts from `journalctl -u guardianbridge.service`. Remove names, email addresses, locations, node IDs, keys and message content. Never attach a live database, backup, QR code or `.env`.
- Your operating system (e.g., DietPi, Raspberry Pi OS) and hardware setup.

### Suggesting Enhancements

Open an issue with the use case, expected behavior and any operational tradeoffs. This helps keep changes aligned with the needs of the gateway and its operators.

### Submitting Code Changes

For a code change:

1. **Fork the repository** to your own GitHub account.
2. **Create a new branch** for your changes (e.g., `feature/add-new-widget` or `fix/broadcast-bug`).
3. **Make your changes**. Please try to follow the existing code style and add comments where necessary.
4. **Test your changes** thoroughly to ensure they work as expected and don't introduce new problems.
5. **Submit a Pull Request** (PR) against the intended upstream branch. Please provide a clear description of the problem you are solving and the changes you have made.

Describe the problem, your approach and the checks you ran in the pull request.

## Verify changes before review

Use an isolated checkout with simulated radio and mail interfaces. Keep real credentials and runtime data out of fixtures. Install the project dependencies and pytest in a test environment. The panel tests use PHP with SQLite and Node.js. Socket tests require local socket access.

MAP's and MOP's page scripts are built from `panel_src/`: change the parts there, then run `python3 scripts/build_panel_js.py`. Never edit `www/map-items/map_app.js` or `mop_app.js` directly.

```bash
.venv/bin/python -m pytest -q
find www -name '*.php' -exec php -l {} \;
git diff --check
```

Report the commands you ran and any skipped checks. Include regression coverage for the areas you change.

| Area | Important cases |
|---|---|
| SOS | Drill replaced by a real incident, reordered IDs, expired replies and stale panel clearance |
| Delivery | Restart before destination receipt, implicit receipt, timeout, late confirmation, negative report and failed database writes |
| Welfare | Resolution actor and time, unanswered and resolved counts, closed report immutability |
| Panels | MAP and MOP forms, both JSON feeds, stale heartbeat and inactive features |
| Backup and release | Restore into scratch storage, last successful test retained after failure, archive and file hashes |

## Keeping documentation aligned

- Keep the root README and the `Docs/README.md` index aligned. `Docs/CONTRIBUTING.md` links to this guide; it is not a second copy.
- Check `Docs/QUICK_REFERENCE.md`, `Docs/OPERATOR_RUNBOOK.md` and `Docs/help_about.html` whenever a radio command changes. MAP loads the help file as an HTML fragment. Preserve the stock feature attribute.
- Document schema migrations and changes to stored messages in `Docs/ARCHITECTURE.md`, the deployment guide and `UPDATES.md`. Distinguish the configured software version from the deployment date.
- Verify local links and screenshot paths on a case-sensitive filesystem. Use demo data in screenshots and keep historical release notes labeled by version.

## Code of Conduct

To ensure a welcoming and inclusive environment, we expect all contributors to adhere to a code of conduct. Please be respectful and considerate in all your interactions on this project. Harassment or exclusionary behavior of any kind will not be tolerated.
