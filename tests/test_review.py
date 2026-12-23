import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock
from scope import local_url
from review import analyze
from report import write_reports
from main import main

class ScopeTests(unittest.TestCase):
    def test_local(self):
        self.assertEqual(local_url("http://localhost:3000/"), ("http","127.0.0.1",3000,"/"))
    def test_reject_external(self):
        for value in ["https://example.com/", "http://192.168.1.1/", "http://localhost.example.org/", "http://127.0.0.1@evil.example/", "http://localhost/?secret=a"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                local_url(value)
    def test_ipv6(self):
        self.assertEqual(local_url("http://[::1]:8080/")[1], "::1")

class ReviewTests(unittest.TestCase):
    def test_headers(self):
        rows, skipped = analyze("http://localhost/",200,[("Content-Type","text/html"),("Set-Cookie","secret=TOP_SECRET; HttpOnly")],False)
        self.assertTrue(any("Content-Security-Policy" in r["name"] for r in rows))
        self.assertNotIn("TOP_SECRET",str(rows))
        self.assertTrue(all(r["severity"] == "Informational" for r in rows))
    def test_redirect_not_assessed(self):
        self.assertFalse(analyze("http://localhost/",302,[],False)[0])
    def test_html_escaped(self):
        with tempfile.TemporaryDirectory() as out:
            write_reports({"evidence":"<script>alert(1)</script>"},out)
            h = (Path(out)/"report.html").read_text()
            self.assertNotIn("<script>",h)
            self.assertIn("&lt;script&gt;",h)
    @patch("main.http.client.HTTPConnection")
    def test_cli_mock_response(self, factory):
        conn = factory.return_value
        conn.getresponse.return_value = MagicMock(status=200)
        conn.getresponse.return_value.getheaders.return_value = [("Content-Type","text/html")]
        with tempfile.TemporaryDirectory() as out:
            self.assertEqual(main(["http://localhost:3000/", "--approved-local-lab","--output",out]),0)
            conn.request.assert_called_once_with("HEAD","/")
            self.assertTrue((Path(out)/"report.json").exists())
            self.assertTrue((Path(out)/"report.html").exists())

if __name__ == "__main__":
    unittest.main()
