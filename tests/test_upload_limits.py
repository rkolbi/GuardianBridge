"""Upload size limits (www/map-items/upload_limits.php): a too-large backup upload must say why
it failed and what to do, not show a bare PHP error code or a misleading security-token error."""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

LIB = Path(__file__).resolve().parents[1] / "www" / "map-items" / "upload_limits.php"


def php(expr):
    code = f"require {json.dumps(str(LIB))}; echo json_encode({expr});"
    out = subprocess.run(["php", "-r", code], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@unittest.skipUnless(shutil.which("php"), "php not installed")
class UploadLimitTests(unittest.TestCase):
    def test_ini_sizes(self):
        self.assertEqual(php('[gb_ini_bytes("2M"), gb_ini_bytes("512K"), gb_ini_bytes("1G"), gb_ini_bytes("8388608"), gb_ini_bytes("")]'),
                         [2097152, 524288, 1073741824, 8388608, 0])

    def test_limit_is_the_smaller_setting(self):
        self.assertEqual(php('gb_upload_limit_bytes("2M", "8M")'), 2097152)
        self.assertEqual(php('gb_upload_limit_bytes("64M", "8M")'), 8388608)
        self.assertEqual(php('gb_upload_limit_bytes("0", "8M")'), 8388608)  # 0 = no limit

    def test_too_large_says_the_limit_and_what_to_do(self):
        text = php("gb_upload_error_text(UPLOAD_ERR_INI_SIZE, 2097152)")
        self.assertIn("larger than the 2 MB upload limit", text)
        self.assertIn("/opt/GuardianBridge/AutoBackUp", text)
        self.assertNotIn("error code", text)
        self.assertIn("try the upload again", php("gb_upload_error_text(UPLOAD_ERR_PARTIAL, 1)"))

    def test_post_thrown_away_by_php_is_recognised(self):
        big = '["REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "9000000"]'
        self.assertTrue(php(f'gb_post_too_large({big}, [], [], "8M")'))
        self.assertFalse(php(f'gb_post_too_large({big}, ["csrf_token" => "x"], [], "8M")'))  # form arrived
        self.assertFalse(php('gb_post_too_large(["REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "100"], [], [], "8M")'))
        self.assertFalse(php('gb_post_too_large(["REQUEST_METHOD" => "GET"], [], [], "8M")'))


if __name__ == "__main__":
    unittest.main()
