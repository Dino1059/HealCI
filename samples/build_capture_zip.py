#!/usr/bin/env python3
"""Build a HealCI capture bundle (.zip) from the php-shop-demo repo.

A capture bundle is the input to the manual, offline scanner:

    .venv/bin/healci scan-zip samples/php-shop-demo.capture.zip

It packages what the site returns (home page body, response headers, cookies, and
the files a neglected deployment leaves reachable) so a fresh scan can run with the
trained models and no live server. See docs/MANUAL_SCAN.md for the format.

Re-run this after editing samples/php-shop-demo/ to refresh the bundle:
    python3 samples/build_capture_zip.py
"""
from __future__ import annotations

import json
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE / "php-shop-demo"
OUT = HERE / "php-shop-demo.capture.zip"

# Exposed-file bodies — mirror samples/php-shop-demo/serve.py so the offline bundle
# and the live demo server produce identical findings.
PHPINFO = ("<!DOCTYPE html><title>phpinfo()</title><h1>PHP Version 7.2.24</h1>"
           "<table><tr><td>System</td><td>Linux shop 5.4.0 x86_64</td></tr></table>")
BACKUP_SQL = ("-- MySQL dump 10.13  Distrib 5.7.33\n--\n"
              "CREATE TABLE `customers` (`id` int, `email` varchar(255), `pass_hash` varchar(255));\n"
              "INSERT INTO `customers` VALUES (1,'owner@example.vn','$2y$10$abc...');\n")
SERVER_STATUS = ("<!DOCTYPE html><title>Apache Status</title>"
                 "<h1>Apache Server Status for localhost</h1>"
                 "<pre>Total accesses: 48213 - Total Traffic: 1.2 GB</pre>")

MANIFEST = {
    "url": "http://shop.demo.lab.test/",
    "authorization": {"basis": "lab_local", "ref": "php-shop-demo capture (synthetic)", "max_profile": "active_light"},
    "org": {"sector": "retail-ecommerce", "size": "micro", "province": "Hà Nội"},
    "tags": ["demo", "php", "capture"],
    "default_headers": {
        "server": "Apache/2.4.29",
        "x-powered-by": "PHP/7.2.24",
        "content-type": "text/html; charset=UTF-8",
    },
    "set_cookie": ["PHPSESSID=3b1f9c2a7e4d6f80a1b2c3d4e5f60718; path=/"],
    "tls": {"supported": False},
    "responses": {
        "/": {"status": 200, "body_file": "index.html"},
        "/.env": {"status": 200, "body_file": "files/env", "content_type": "text/plain"},
        "/.git/HEAD": {"status": 200, "body_file": "files/git-HEAD", "content_type": "text/plain"},
        "/phpinfo.php": {"status": 200, "body_file": "files/phpinfo.html", "content_type": "text/html"},
        "/backup.sql": {"status": 200, "body_file": "files/backup.sql", "content_type": "application/sql"},
        "/server-status": {"status": 200, "body_file": "files/server-status.html", "content_type": "text/html"},
    },
}

README = """# php-shop-demo capture bundle

A HealCI capture bundle: a saved snapshot of what the php-shop-demo storefront
returns, so you can run a manual, offline scan with the trained models:

    healci scan-zip php-shop-demo.capture.zip --profile active_light

`manifest.json` lists the response headers, cookie and per-path bodies. Edit it (or
the files it points at), re-zip, and scan again to test a different site. Format:
docs/MANUAL_SCAN.md. Everything here is synthetic; the secrets in files/env are fake.
"""


def main() -> None:
    index_html = (REPO / "public" / "index.html").read_bytes()
    env_body = (REPO / ".env").read_bytes()
    git_head = b"ref: refs/heads/main\n"

    OUT.unlink(missing_ok=True)
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(MANIFEST, ensure_ascii=False, indent=2))
        z.writestr("README.md", README)
        z.writestr("index.html", index_html)
        z.writestr("files/env", env_body)
        z.writestr("files/git-HEAD", git_head)
        z.writestr("files/phpinfo.html", PHPINFO)
        z.writestr("files/backup.sql", BACKUP_SQL)
        z.writestr("files/server-status.html", SERVER_STATUS)
    print(f"wrote {OUT}  ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
