def map_source(repo):
    """Return the MAP entry point and the source of its split PHP components."""
    root = repo / "www"
    items = root / "map-items"
    paths = [root / "map.php", items / "map_script.php", items / "map_app.js"]
    for directory in ("map_actions", "map_tabs"):
        paths.extend(sorted((items / directory).glob("*.php")))
    return "\n".join(path.read_text(encoding="utf-8") for path in paths)


def mop_source(repo):
    """Return the MOP entry point and its split PHP components."""
    root = repo / "www"
    items = root / "map-items"
    paths = [root / "mop.php", items / "mop_script.php", items / "mop_app.js", items / "mop_style.php"]
    for directory in ("mop_actions", "mop_panels"):
        paths.extend(sorted((items / directory).glob("*.php")))
    return "\n".join(path.read_text(encoding="utf-8") for path in paths)
