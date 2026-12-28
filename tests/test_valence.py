import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import safe_http


def _strip_stray_cjk_under_test(md: str) -> str:
    parts = re.split(r"(```[\s\S]*?```)", md)
    for idx in range(0, len(parts), 2):
        parts[idx] = re.sub(r" [\u4e00-\u9fff] ", " ", parts[idx])
    return "".join(parts)


class TestValenceSafety(unittest.TestCase):
    def test_blocks_localhost_and_non_http(self):
        for bad in [
            "http://localhost/admin",
            "http://127.0.0.1/secret",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "ftp://example.com/a",
        ]:
            with self.assertRaises(safe_http.UnsafeUrlError, msg=bad):
                safe_http.validate_public_url(bad)

    def test_strip_stray_cjk_preserves_code_indentation(self):
        sample = "* 柏 **Why**\n\n```python\ndef f():\n    return 1\n```\n  - nested"
        cleaned = _strip_stray_cjk_under_test(sample)
        self.assertIn("def f():\n    return 1", cleaned)
        self.assertIn("\n  - nested", cleaned)
        self.assertNotIn("柏", cleaned)


if __name__ == "__main__":
    unittest.main()
