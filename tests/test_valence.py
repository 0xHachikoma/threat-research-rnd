import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import safe_http

# Stub optional heavy deps only when absent (e.g. lightweight curate.yml CI job)
for mod_name in ("google", "google.genai", "google.genai.types", "tavily", "readability"):
    if mod_name not in sys.modules:
        try:
            __import__(mod_name)
        except Exception:
            stub = types.ModuleType(mod_name)
            if mod_name == "google.genai":
                stub.Client = object
            if mod_name == "google.genai.types":
                stub.HttpOptions = object
                stub.GenerateContentConfig = object
            if mod_name == "tavily":
                stub.TavilyClient = object
            if mod_name == "readability":
                stub.Document = object
            sys.modules[mod_name] = stub

if "requests" not in sys.modules:
    try:
        __import__("requests")
    except Exception:
        pass

try:
    import run_teardown as rt
    HAS_RT = True
except Exception:
    rt = None
    HAS_RT = False


class TestSafeHttp(unittest.TestCase):
    def test_blocks_localhost_private_and_non_http(self):
        for bad in [
            "http://localhost/admin",
            "http://127.0.0.1/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "file:///etc/passwd",
            "ftp://example.com/a",
        ]:
            with self.assertRaises(safe_http.UnsafeUrlError, msg=bad):
                safe_http.resolve_public_ip(bad)

    def test_pinned_adapter_wraps_create_connection(self):
        adapter = safe_http._PinnedIPAdapter("example.com", "93.184.216.34")
        self.assertIn("_create_connection", adapter.poolmanager.connection_pool_kw)


@unittest.skipUnless(HAS_RT, "run_teardown optional scraper deps not installed in this job")
class TestRunTeardownReal(unittest.TestCase):
    def test_strip_stray_cjk_preserves_code_indentation(self):
        sample = "* 柏 **Why**\n\n```python\ndef f():\n    return 1\n```\n  - nested"
        cleaned = rt._strip_stray_cjk(sample)
        self.assertIn("def f():\n    return 1", cleaned)
        self.assertIn("\n  - nested", cleaned)
        self.assertNotIn("柏", cleaned)

    def test_check_url_live_returns_false_on_ssrf_target(self):
        self.assertFalse(rt._check_url_live("http://169.254.169.254/latest/meta-data/"))
        self.assertFalse(rt._check_url_live("http://127.0.0.1:8080/"))


if __name__ == "__main__":
    unittest.main()
