# Contributing to GuardianBridge

First off, thank you for considering contributing to GuardianBridge! We welcome any and all contributions, from simple bug reports to new feature ideas.

### A Note on Current Maintainer Availability

GuardianBridge is currently a passion project maintained by a single developer in their spare time. While all contributions are highly encouraged and deeply appreciated, please be aware that there may be a delay in reviewing and merging pull requests.

This is simply due to time constraints, and any delays are not a reflection of the value of your contribution. Your effort is valued, and your patience is greatly appreciated.

The best way to get started is by **opening** an issue to discuss your proposed **changes or feature ideas first.** This helps ensure we're aligned before you invest significant time in development.

## How Can I Contribute?

### Reporting Bugs

If you think you've found a bug, please check the existing [Issues](https://github.com/rkolbi/GuardianBridge/issues) to see if it has already been reported. If not, please open a new issue.

When reporting a bug, please include as much detail as possible:

- A clear and descriptive title.
- Steps to reproduce the bug.
- What you expected to happen vs. what actually happened.
- Relevant excerpts from `journalctl -u guardianbridge.service`. Remove names, email addresses, locations, node IDs, keys and message content. Never attach a live database, backup, QR code or `.env`.
- Your operating system (e.g., DietPi, Raspberry Pi OS) and hardware setup.

### Suggesting Enhancements

If you have an idea for a new feature or an improvement to an existing one, please open an issue to start a discussion. This allows us to coordinate efforts and ensure your idea aligns with the project's goals before you spend time on implementation.

### Submitting Code Changes

If you'd like to contribute code to fix a bug or add a new feature, the general workflow is:

1. **Fork the repository** to your own GitHub account.
2. **Create a new branch** for your changes (e.g., `feature/add-new-widget` or `fix/broadcast-bug`).
3. **Make your changes**. Please try to follow the existing code style and add comments where necessary.
4. **Test your changes** thoroughly to ensure they work as expected and don't introduce new problems.
5. **Submit a Pull Request** (PR) against the intended upstream branch. Please provide a clear description of the problem you are solving and the changes you have made.

We will review your pull request as soon as possible.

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

- Update the root README and its copy in `Docs/` together. Adjust relative links for each directory. Keep both contributing guides in sync.
- Check `Docs/QUICK_REFERENCE.md`, `Docs/OPERATOR_RUNBOOK.md` and `Docs/help_about.html` whenever a radio command changes. MAP loads the help file as an HTML fragment. Preserve the stock feature attribute.
- Document schema migrations and changes to stored messages in `Docs/ARCHITECTURE.md`, the deployment guide and `UPDATES.md`. Distinguish the configured software version from the deployment date.
- Verify local links and screenshot paths on a case-sensitive filesystem. Use demo data in screenshots and keep historical release notes labeled by version.

## Code of Conduct

To ensure a welcoming and inclusive environment, we expect all contributors to adhere to a code of conduct. Please be respectful and considerate in all your interactions on this project. Harassment or exclusionary behavior of any kind will not be tolerated.
