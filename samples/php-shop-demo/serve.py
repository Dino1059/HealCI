#!/usr/bin/env python3
"""Serve the php-shop-demo over real HTTP so HealCI can scan it on a machine that
has no PHP runtime.

This is a *faithful stand-in* for what Apache + PHP would return for this repo on
typical shared hosting: the same response headers (outdated Server / X-Powered-By
banners, a session cookie with no flags, and no security headers), the rendered
home page (public/index.html), and the handful of files a neglected deployment
leaves reachable (.git/HEAD, .env, phpinfo.php, a SQL backup, server-status).

Nothing here leaves the machine: it binds to 127.0.0.1 only. The HealCI scope guard
is what authorises scanning it, via targets/sample_php.yaml (basis: lab_local).

Run:
    python3 serve.py --port 8099        # (uses the repo next to this file)

If you *do* have PHP installed you can serve the real application instead:
    php -S 127.0.0.1:8099 -t public
and scan the same URL. The findings are the same; this script just removes the
PHP dependency for the demo.
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parent

# What a stock, out-of-date LAMP install of this shop would send on every page.
# Deliberately insecure: old version banners, a flagless session cookie, and not a
# single security header. These are the inputs HealCI's rules key off.
PAGE_HEADERS = [
    ("Server", "Apache/2.4.29"),
    ("X-Powered-By", "PHP/7.2.24"),
    ("Content-Type", "text/html; charset=UTF-8"),
    ("Set-Cookie", "PHPSESSID=3b1f9c2a7e4d6f80a1b2c3d4e5f60718; path=/"),
    ("Connection", "close"),
]

# Files a tidy deployment would never expose, but this one does. The scanner only
# reads the first bytes of each (to confirm the signature) and then discards the body.
EXPOSED: dict[str, tuple[str, str]] = {
    "/.git/HEAD": ("text/plain", "ref: refs/heads/main\n"),
    "/phpinfo.php": ("text/html", "<!DOCTYPE html><title>phpinfo()</title>"
                     "<h1>PHP Version 7.2.24</h1><table><tr><td>System</td>"
                     "<td>Linux shop 5.4.0 x86_64</td></tr></table>"),
    "/backup.sql": ("application/sql",
                    "-- MySQL dump 10.13  Distrib 5.7.33\n--\n"
                    "CREATE TABLE `customers` (`id` int, `email` varchar(255), `pass_hash` varchar(255));\n"
                    "INSERT INTO `customers` VALUES (1,'owner@example.vn','$2y$10$abc...');\n"),
    "/server-status": ("text/html",
                       "<!DOCTYPE html><title>Apache Status</title>"
                       "<h1>Apache Server Status for localhost</h1>"
                       "<pre>Total accesses: 48213 - Total Traffic: 1.2 GB</pre>"),
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
        self.send_response_only(status)
        sent_len = False
        for k, v in headers:
            self.send_header(k, v)
            if k.lower() == "content-length":
                sent_len = True
        if not sent_len:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]

        # The one file a neglected repo should never ship: committed secrets.
        if path == "/.env":
            body = (REPO / ".env").read_bytes()
            self._send(200, [("Content-Type", "text/plain"), ("Connection", "close")], body)
            return

        if path in EXPOSED:
            ctype, text = EXPOSED[path]
            self._send(200, [("Content-Type", ctype), ("Connection", "close")], text.encode())
            return

        # Home page (and any other normal page) — served with the insecure headers.
        if path in ("/", "/index.php", "/index.html") or not path.startswith("/."):
            body = (REPO / "public" / "index.html").read_bytes()
            self._send(200, PAGE_HEADERS, body)
            return

        self._send(404, [("Content-Type", "text/plain"), ("Connection", "close")], b"Not Found")

    do_HEAD = do_GET

    def log_message(self, fmt, *args):  # keep the console quiet
        return


def main() -> None:
    ap = argparse.ArgumentParser(description="Serve the php-shop-demo for HealCI scanning.")
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"php-shop-demo serving at http://{args.host}:{args.port}/  (Ctrl-C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
