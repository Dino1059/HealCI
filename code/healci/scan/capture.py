"""Offline "manual scan" from a capture bundle (.zip).

A capture bundle is a self-contained snapshot of what a site returns, so the exact
same scanner, rules, fingerprinter and agents that run against a live site can run
against a saved `.zip` with no network and no server. It is the `Fetcher` that
changes (ZipFetcher reads the bundle); everything downstream is unchanged.

Bundle layout
-------------
    manifest.json        required; see fields below
    <body files>         any paths the manifest points at (e.g. index.html, files/.env)

manifest.json
    url              the origin to present, e.g. "http://shop.demo.lab.test/"
    authorization    {basis, ref, granted_at?, max_profile}  (as in targets/*.yaml)
    org              {sector, size, province}
    tags             list[str]            (optional)
    default_headers  {lower-case header: value} sent on every response
    set_cookie       list of raw Set-Cookie lines, attached to HTML responses
    tls              {supported: bool, ...} (optional; default: no TLS, i.e. HTTP only)
    responses        {path: {status, body_file?|body?, content_type?}}
                     "/" is the home page; other paths answer the active_light probes
                     (e.g. "/.env", "/.git/HEAD"). Unlisted paths return 404.

The scope guard still runs: the manifest's `authorization.basis` must pass
ScopeGuard.check for the chosen profile, exactly as a registry target would.
"""
from __future__ import annotations

import json
import zipfile
from pathlib import Path
from urllib.parse import urlparse

from ..schemas import errors
from .fetch import HttpResult
from .scope import _target


class ZipFetcher:
    """A Fetcher that answers from an in-memory capture bundle instead of the network."""

    def __init__(self, default_headers: dict[str, str], set_cookie: list[str],
                 responses: dict[str, dict], tls_info: dict | None):
        self.default_headers = {k.lower(): v for k, v in (default_headers or {}).items()}
        self.set_cookie = list(set_cookie or [])
        self.responses = responses
        self.tls_info = tls_info or {"supported": False, "error": None, "verify_ok": None, "verify_error_class": None}

    def dns(self, host: str) -> dict:
        # A capture is local data: present it as a loopback resolution so the guard's
        # check_resolved treats it like a lab_local target (no real lookup happens).
        return {"host": host, "addresses": ["127.0.0.1"], "private": True, "error": None}

    def tls(self, host: str, port: int = 443) -> dict:
        return dict(self.tls_info)

    def http(self, url: str, *, method: str = "GET", max_bytes: int = 1 << 20, range_bytes: int | None = None) -> HttpResult:
        path = urlparse(url).path or "/"
        spec = self.responses.get(path)
        if spec is None:
            return HttpResult(url, url, 404, headers={}, set_cookies=[], body=b"",
                              chain=[{"url": url, "status": 404, "location": None}])
        status = int(spec.get("status", 200))
        headers = dict(self.default_headers)
        if spec.get("content_type"):
            headers["content-type"] = spec["content_type"]
        body = spec["_body"][:max_bytes]
        is_html = "html" in headers.get("content-type", "")
        cookies = list(self.set_cookie) if is_html else []
        return HttpResult(url, url, status, headers=headers, set_cookies=cookies, body=body,
                          chain=[{"url": url, "status": status, "location": None}])


def load_capture(zip_path: Path) -> tuple[dict, ZipFetcher]:
    """Read a capture bundle and return (registry target, ZipFetcher)."""
    zip_path = Path(zip_path)
    if not zip_path.exists():
        raise SystemExit(f"capture bundle not found: {zip_path}")
    with zipfile.ZipFile(zip_path) as z:
        names = set(z.namelist())
        if "manifest.json" not in names:
            raise SystemExit(f"{zip_path}: no manifest.json in the bundle")
        man = json.loads(z.read("manifest.json").decode("utf-8"))

        responses: dict[str, dict] = {}
        for path, spec in (man.get("responses") or {}).items():
            spec = dict(spec)
            if "body_file" in spec:
                bf = spec["body_file"]
                if bf not in names:
                    raise SystemExit(f"{zip_path}: response {path!r} points at missing file {bf!r}")
                spec["_body"] = z.read(bf)
            else:
                spec["_body"] = str(spec.get("body", "")).encode("utf-8")
            responses[path] = spec
    if "/" not in responses:
        raise SystemExit(f"{zip_path}: manifest.responses must define the home page \"/\"")

    url = man["url"]
    host = urlparse(url).hostname or ""
    auth = man.get("authorization") or {"basis": "lab_local", "max_profile": "active_light"}
    target = _target(host, url, auth, man.get("org", {}), man.get("tags", []))
    errs = errors("target", target)
    if errs:
        raise SystemExit(f"{zip_path}: manifest describes an invalid target: {errs}")

    fetcher = ZipFetcher(man.get("default_headers", {}), man.get("set_cookie", []), responses, man.get("tls"))
    return target, fetcher
