import http.server
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import safe_http

for mod_name in ("google", "google.genai", "google.genai.types", "tavily", "readability"):
    if mod_name not in sys.modules:
        try:
            __import__(mod_name)
        except ModuleNotFoundError:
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

try:
    import run_teardown as rt
    HAS_RT = True
except ModuleNotFoundError:
    rt = None
    HAS_RT = False


class _EchoHostHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host_hdr = self.headers.get("Host", "")
        body = f"pinned-ok:{host_hdr}".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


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
                safe_http.resolve_public_ips(bad)

    def test_pinned_adapter_real_socket_round_trip(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), _EchoHostHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            session = requests.Session()
            fake_host = "no-such-domain.invalid"
            session.mount("http://", safe_http._PinnedIPAdapter(fake_host, ["127.0.0.1"]))
            resp = session.get(f"http://{fake_host}:{port}/check", timeout=5)
            session.close()
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.text, f"pinned-ok:{fake_host}:{port}")
        finally:
            server.shutdown()
            server.server_close()

    def test_pinned_adapter_multi_ip_failover(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), _EchoHostHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            session = requests.Session()
            fake_host = "failover.invalid"
            session.mount("http://", safe_http._PinnedIPAdapter(fake_host, ["127.0.0.2", "127.0.0.1"]))
            resp = session.get(f"http://{fake_host}:{port}/ok", timeout=5)
            session.close()
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.text, f"pinned-ok:{fake_host}:{port}")
        finally:
            server.shutdown()
            server.server_close()

    @unittest.skipUnless(shutil.which("openssl"), "openssl binary not available")
    def test_pinned_adapter_https_sni_and_cert_verification(self):
        fake_host = "pinned-tls.invalid"
        captured_sni = []
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path = Path(tmpdir) / "cert.pem"
            key_path = Path(tmpdir) / "key.pem"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                    "-days",
                    "1",
                    "-subj",
                    f"/CN={fake_host}",
                    "-addext",
                    f"subjectAltName=DNS:{fake_host}",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

            def _record_sni(_ssl_sock, server_name, _ctx):
                captured_sni.append(server_name)

            ctx.sni_callback = _record_sni

            server = http.server.HTTPServer(("127.0.0.1", 0), _EchoHostHandler)
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                session = requests.Session()
                session.mount("https://", safe_http._PinnedIPAdapter(fake_host, ["127.0.0.1"]))
                resp = session.get(f"https://{fake_host}:{port}/tls-ok", verify=str(cert_path), timeout=5)
                session.close()
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.text, f"pinned-ok:{fake_host}:{port}")
                self.assertEqual(captured_sni, [fake_host])
            finally:
                server.shutdown()
                server.server_close()


@unittest.skipUnless(HAS_RT, "run_teardown optional scraper deps not installed")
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

    def test_dead_functions_removed(self):
        for name in ("normalize_broken_fences", "has_broken_fence", "fetch_latest_rss_candidate"):
            self.assertFalse(hasattr(rt, name), f"{name} should be removed")

    def test_automated_discovery_removed(self):
        self.assertFalse(hasattr(rt, "RSS_FEEDS"))
        self.assertFalse(hasattr(rt, "fetch_rss_candidates"))
        self.assertFalse(hasattr(rt, "is_article_too_old"))
        self.assertFalse(hasattr(rt, "MAX_ARTICLE_AGE_DAYS"))


    def test_glossary_prompt_removed(self):
        import inspect
        src = inspect.getsource(rt.build_intro)
        self.assertIn("Do NOT include any Key Terms Glossary", src)

    def test_stage_7_editorial_polish_safety_guards(self):
        orig = "## Title\n\nParagraph one with enough words to test safety.\n\n> **Analyst Notes (Under the Hood):** Keep me safe.\n\n![fig](https://example.com/a.png)\n\n## Case Card\n- item"
        # Truncated reply should fall back to orig
        orig_call = rt.call_gemini
        try:
            rt.call_gemini = lambda *a, **kw: "too short"
            self.assertEqual(rt.stage_7_editorial_polish(None, orig, set()), orig)
            # Dropped image should fall back to orig
            rt.call_gemini = lambda *a, **kw: "## Title\n\nParagraph one with enough words to test safety and extra padding words.\n\n> **Analyst Notes (Under the Hood):** Keep me safe.\n\n## Case Card\n- item"
            self.assertEqual(rt.stage_7_editorial_polish(None, orig, set()), orig)
            # Dropped Analyst Notes should fall back to orig
            rt.call_gemini = lambda *a, **kw: "## Title\n\nParagraph one with enough words to test safety and extra padding words and more padding text.\n\n![fig](https://example.com/a.png)\n\n## Case Card\n- item"
            self.assertEqual(rt.stage_7_editorial_polish(None, orig, set()), orig)
        finally:
            rt.call_gemini = orig_call

if __name__ == "__main__":
    unittest.main()