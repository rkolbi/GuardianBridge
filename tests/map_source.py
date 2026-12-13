"""A panel's full source as one text: map.php or mop.php with its parts (map-items/map_tabs,
map_actions, map_script.php; mop_panels, mop_actions, mop_style.php, mop_script.php) put back
where the page requires them. For tests that check what a panel contains."""
import re
from pathlib import Path

_GUARD = re.compile(r"\A(?:<\?php if \(!defined\('GB_M[AO]P'\)\) \{ http_response_code\(404\); exit; \}[^\n]*\n"
                    r"|<\?php\nif \(!defined\('GB_M[AO]P'\)\) \{ http_response_code\(404\); exit; \}[^\n]*\n\n)")
_REQUIRE = re.compile(r"^.*require __DIR__ \. '/(map-items/(?:map_tabs/|map_actions/|map_script|mop_panels/|mop_actions/|mop_style|mop_script)[\w/]*\.php)';.*$", re.M)


def panel_source(repo_root, page):
    www = Path(repo_root) / "www"
    text = (www / page).read_text(encoding="utf-8")

    def inline(m):
        part = _GUARD.sub("", (www / m.group(1)).read_text(encoding="utf-8"), count=1)
        return part[:-1] if part.endswith("\n") else part

    return _REQUIRE.sub(inline, text)


def map_source(repo_root):
    return panel_source(repo_root, "map.php")


def mop_source(repo_root):
    return panel_source(repo_root, "mop.php")
