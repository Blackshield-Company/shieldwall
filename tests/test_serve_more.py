import io
import json
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import Mock, patch

from shieldwall.model import DISCLAIMER
from shieldwall.serve import (
    LoopbackRefusal,
    bind_host,
    ensure_loopback,
    format_url,
    host_header_ok,
    is_loopback_host,
    make_handler,
    render_html,
    serve_blocking,
)


class LoopbackMoreTests(unittest.TestCase):
    def test_loopback_edge_values_and_normalization(self):
        for good in (" [::1] ", "LOCALHOST", "127.255.255.254", "127.0.1.1"):
            self.assertTrue(is_loopback_host(good), good)
        for bad in (None, "", "[]", "::2", "[::2]", "localhost.localdomain", "128.0.0.1"):
            self.assertFalse(is_loopback_host(bad), bad)
        self.assertEqual(ensure_loopback(" [::1] "), "::1")
        self.assertEqual(ensure_loopback(" LOCALHOST "), "LOCALHOST")
        with self.assertRaises(LoopbackRefusal) as ctx:
            ensure_loopback(None)
        self.assertEqual(str(ctx.exception), "refusing non-loopback host: ")
        self.assertEqual(bind_host("LOCALHOST"), "127.0.0.1")
        self.assertEqual(bind_host("::1"), "::1")

    def test_host_header_port_and_bracket_edges(self):
        for good in ("127.0.0.1:65536", "[::1]:0", "  localhost:80  ", "127.0.0.2"):
            self.assertTrue(host_header_ok(good), good)
        for bad in ("127.0.0.1:", "[::1]:", "[::1]extra:80", ":80", "[::1", "[::1]]", "localhost:80:90", "[::1]:-1"):
            self.assertFalse(host_header_ok(bad), bad)

    def test_format_url(self):
        self.assertEqual(format_url("127.0.0.1", 8787), "http://127.0.0.1:8787/")
        self.assertEqual(format_url("::1", 0), "http://[::1]:0/")
        self.assertEqual(format_url("localhost", 80), "http://localhost:80/")


class RenderHtmlTests(unittest.TestCase):
    def test_escapes_markup_and_prioritizes_broken_evidence(self):
        report = {
            "host": '<b>"h"</b>',
            "meter": {"score": 70, "label": "steel"},
            "plates": [
                {
                    "name": "ports",
                    "status": "broken",
                    "headline": "<script>x</script>",
                    "detail": "a & b",
                    "evidence": ["<img src=x>", 'second "ev"'],
                },
                {"name": "ssh", "status": "unknown", "headline": "u", "detail": "d", "error": "err <tag>"},
            ],
        }
        html = render_html(report)
        for raw in ("<script>", "<img src=x>", "err <tag>"):
            self.assertNotIn(raw, html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("&lt;img src=x&gt;", html)
        self.assertIn("&lt;b&gt;&quot;h&quot;&lt;/b&gt;", html)
        self.assertIn("a &amp; b", html)
        self.assertIn("<li>&lt;img src=x&gt;</li><li>second &quot;ev&quot;</li>", html)
        self.assertNotIn("<li>err", html)
        self.assertIn("width: 70%; background: #8c9ca8;", html)
        self.assertIn("<p>ARMOR 70 steel</p>", html)

    def test_defaults_sanitize_label_and_error_fallback(self):
        empty = render_html({})
        self.assertIn("<p>ARMOR 0 bone</p>", empty)
        self.assertIn("host: local", empty)
        self.assertIn("width: 0%; background: #e8dcc4;", empty)
        self.assertIn(DISCLAIMER, empty)

        html = render_html(
            {
                "meter": {"score": None, "label": "evil-label"},
                "host": "",
                "plates": [
                    {"name": "x", "error": "e1"},
                    {"name": "y", "status": "weird", "error": "e2", "evidence": ["ignored-ev"]},
                ],
            }
        )
        self.assertNotIn("evil-label", html)
        self.assertIn("host: local", html)
        self.assertIn("<li>x: e1</li><li>y: e2</li>", html)
        self.assertNotIn("ignored-ev", html)
        self.assertIn("class='tag unknown'", html)
        self.assertIn("class='tag weird'", html)

    def test_html_evidence_capped_at_four_items(self):
        plates = [
            {"name": f"p{i}", "status": "broken", "evidence": [f"e{i}a", f"e{i}b"]}
            for i in range(3)
        ]
        html = render_html({"plates": plates})
        self.assertEqual(html.count("<li>"), 4)
        self.assertIn("<li>e1b</li>", html)
        self.assertNotIn("e2a", html)
        self.assertNotIn("e2b", html)


def _run_handler(handler_cls, path, headers=None, provider_error=False, write_error=None):
    handler = handler_cls.__new__(handler_cls)
    handler.path = path
    handler.headers = headers if headers is not None else {}
    responses = []
    sent_headers = []
    errors = []

    class Sink(io.BytesIO):
        def write(self, data):
            if write_error is not None:
                raise write_error
            return super().write(data)

    handler.wfile = Sink()
    handler.send_response = lambda code, message=None: responses.append((code, message))
    handler.send_header = lambda key, value: sent_headers.append((key, value))
    handler.end_headers = lambda: None
    handler.send_error = lambda code, message=None, explain=None: errors.append((code, message))
    handler.do_GET()
    return responses, dict(sent_headers), errors, handler.wfile.getvalue()


class HandlerUnitTests(unittest.TestCase):
    def setUp(self):
        self.report = {
            "host": "böx",
            "meter": {"score": 20, "label": "bone"},
            "plates": [],
            "disclaimer": DISCLAIMER,
        }
        self.provider_calls = []

        def provider():
            self.provider_calls.append(1)
            return self.report

        self.handler_cls = make_handler(provider)

    def test_index_html_query_and_utf8_content_length(self):
        responses, headers, errors, body = _run_handler(
            self.handler_cls, "/index.html?refresh=1", headers={"Host": "localhost:8787"}
        )
        self.assertEqual(responses, [(200, None)])
        self.assertEqual(errors, [])
        self.assertEqual(headers["Content-Type"], "text/html; charset=utf-8")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(int(headers["Content-Length"]), len(body))
        self.assertNotEqual(int(headers["Content-Length"]), len(body.decode("utf-8")))
        self.assertIn("böx", body.decode("utf-8"))

    def test_api_json_without_host_header(self):
        responses, headers, errors, body = _run_handler(self.handler_cls, "/api/plates?full=1")
        self.assertEqual(responses, [(200, None)])
        self.assertEqual(errors, [])
        self.assertEqual(headers["Content-Type"], "application/json; charset=utf-8")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(int(headers["Content-Length"]), len(body))
        self.assertEqual(json.loads(body.decode("utf-8"))["host"], "böx")

    def test_host_check_precedes_path_routing_and_skips_provider(self):
        responses, _, errors, body = _run_handler(
            self.handler_cls, "/not-found", headers={"Host": "evil.example"}
        )
        self.assertEqual(responses, [])
        self.assertEqual(errors, [(421, "host not allowed")])
        self.assertEqual(body, b"")

        responses, _, errors, _ = _run_handler(
            self.handler_cls, "/not-found", headers={"Host": "localhost"}
        )
        self.assertEqual(responses, [])
        self.assertEqual(errors, [(404, None)])
        self.assertEqual(self.provider_calls, [])

    def test_provider_exception_reports_generic_500(self):
        def failing():
            raise RuntimeError("sensitive-collector-detail")

        handler_cls = make_handler(failing)
        responses, _, errors, body = _run_handler(handler_cls, "/")
        self.assertEqual(responses, [])
        self.assertEqual(errors, [(500, "collect failed")])
        self.assertEqual(body, b"")
        self.assertNotIn("sensitive-collector-detail", repr(errors))

    def test_client_disconnect_during_write_is_ignored(self):
        for exc in (BrokenPipeError(), ConnectionResetError()):
            with self.subTest(exc=type(exc).__name__):
                responses, headers, errors, _ = _run_handler(
                    self.handler_cls,
                    "/api/plates",
                    write_error=exc,
                )
                self.assertEqual(responses, [(200, None)])
                self.assertEqual(errors, [])
                self.assertIn("Content-Length", headers)


class ServeBlockingTests(unittest.TestCase):
    def test_serve_blocking_prints_actual_port_and_closes(self):
        for bound, fail in (("127.0.0.1", False), ("::1", True)):
            httpd = SimpleNamespace(
                server_address=(bound, 45678),
                serve_forever=Mock(side_effect=KeyboardInterrupt() if fail else None),
                server_close=Mock(),
            )
            out = io.StringIO()
            with self.subTest(bound=bound), patch("shieldwall.serve.make_server", return_value=(httpd, bound)) as ms, redirect_stdout(out):
                provider = lambda: {}
                result = serve_blocking(bound, 0, provider)
                self.assertIsNone(result)
                ms.assert_called_once_with(bound, 0, provider)
            self.assertIn(f"shieldwall {format_url(bound, 45678)}\n", out.getvalue())
            httpd.serve_forever.assert_called_once_with()
            httpd.server_close.assert_called_once_with()
