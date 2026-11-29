"""Serve a lab profile over real HTTP on localhost, for end-to-end tests of RealFetcher
and for demonstrations. HTTP only: TLS behaviour is covered by the simulated fetcher
and by the public badssl.com test hosts."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .profile import site_response


def serve(profile: dict, port: int = 0) -> tuple[ThreadingHTTPServer, int]:
    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            status, hdrs, cookies, body = site_response(profile, "http", self.path.split("?")[0])
            self.send_response(status)
            for k, v in hdrs.items():
                self.send_header(k, v)
            for c in cookies:
                self.send_header("Set-Cookie", c)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):  # silence
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]
