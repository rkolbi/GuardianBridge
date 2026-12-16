"""Exercise PHP panel saves against a concurrent subscriber writer."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PHP = shutil.which("php")


@unittest.skipUnless(PHP, "php is not installed")
class SubscriberMergeTests(unittest.TestCase):
    def test_panel_save_preserves_other_fields_and_rejects_same_field_conflict(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "data").mkdir()
            source = (ROOT / "www" / "db.php").read_text()
            self.assertIn("/opt/GuardianBridge/data/guardianbridge.db", source)
            lib = base / "db.php"
            lib.write_text(source.replace("/opt/GuardianBridge/data/guardianbridge.db", str(base / "data" / "guardianbridge.db")))
            script = r'''
                require $argv[1];
                $db = gb_db();
                $db->prepare('INSERT INTO subscribers (node_id, data_json, updated_at) VALUES (?, ?, ?)')
                   ->execute(['!a', json_encode(['name' => 'Ann', 'notes' => 'old',
                       'address' => ['street' => '1 Main', 'city' => 'Old']]), time()]);
                $loaded = gb_load_subscribers();
                $other = new PDO('sqlite:' . gb_db_path());
                $other->prepare('UPDATE subscribers SET data_json = ? WHERE node_id = ?')
                      ->execute([json_encode(['name' => 'Ann', 'notes' => 'new',
                          'address' => ['street' => '2 Main', 'city' => 'Old']]), '!a']);
                $loaded['!a']['name'] = 'Annie';
                $loaded['!a']['address']['city'] = 'New';
                $saved = gb_replace_subscribers($loaded);
                $merged = json_decode($db->query("SELECT data_json FROM subscribers WHERE node_id = '!a'")->fetchColumn(), true);

                $loaded = gb_load_subscribers();
                $other->prepare('UPDATE subscribers SET data_json = ? WHERE node_id = ?')
                      ->execute([json_encode(array_merge($merged, ['name' => 'Other'])), '!a']);
                $loaded['!a']['name'] = 'Panel';
                $conflict_saved = gb_replace_subscribers($loaded);
                $after_conflict = json_decode($db->query("SELECT data_json FROM subscribers WHERE node_id = '!a'")->fetchColumn(), true);
                echo json_encode([$saved, $merged, $conflict_saved, $after_conflict]);
            '''
            result = subprocess.run([PHP, "-r", script, str(lib)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            saved, merged, conflict_saved, after_conflict = json.loads(result.stdout)
            self.assertTrue(saved)
            self.assertEqual(merged, {"name": "Annie", "notes": "new", "address": {"street": "2 Main", "city": "New"}})
            self.assertFalse(conflict_saved)
            self.assertEqual(after_conflict["name"], "Other")


if __name__ == "__main__":
    unittest.main()
