import ast
import json
import logging
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def function(path, name, namespace):
    tree = ast.parse((ROOT / path).read_text())
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), namespace)
    return namespace[name]


class BatchCTests(unittest.TestCase):
    def test_durable_write_and_failure(self):
        save = function("dispatcher/core.py", "save_json", dict(os=os, json=json, logging=logging))
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "state.json")
            self.assertTrue(save(path, {"n": 1}, durable=True))
            with patch("os.replace", side_effect=OSError("full")):
                self.assertFalse(save(path, {"n": 2}, durable=True))
            self.assertEqual(json.loads(Path(path).read_text()), {"n": 1})

    def test_email_footer_uses_setting(self):
        source = (ROOT / "email_processor.py").read_text()
        self.assertNotIn("must be no more than 190 characters", source)
        self.assertIn("settings.MAX_EMAIL_BODY_LEN", source[source.index("How to Reply:"):])


import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr


class ActiveListTests(tr.DispatcherReviewTests):
    """The real `active` command, with a temporary database."""

    def _sos(self, node, **extra):
        entry = {"node_id": node, "sos_type": "SOS", "active": True, "timestamp": "2026-12-21T10:00:00"}
        entry.update(extra)
        return self.gb_db.insert_sos_log(entry)

    def test_active_shows_the_incident_number(self):
        self._set_subscribers({"!a": {"name": "Ann"}})
        incident = self._sos("!a")
        reply = self.commands._cmd_sos_status("!x", "")
        self.assertIn(f"#{incident} SOS from Ann", reply)

    def test_active_shows_an_sos_held_only_in_memory(self):
        """During a database outage the SOS lives in memory with a temporary negative id: listed by row number."""
        self._set_subscribers({"!a": {"name": "Ann"}})
        self._patch(self.sos, "_memory_sos", {-1: {"id": -1, "node_id": "!a", "sos_type": "SOSF", "active": True}})
        reply = self.commands._cmd_sos_status("!x", "")
        self.assertIn("1. SOSF from Ann", reply)
        self.assertNotIn("#-1", reply)


# Only the tests above: the shared base's own tests already run in test_dispatcher_review.
for _name in [n for n in dir(tr.DispatcherReviewTests) if n.startswith("test_")]:
    setattr(ActiveListTests, _name, None)

