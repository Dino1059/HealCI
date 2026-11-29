"""Transport layer behind one interface, so the same rule engine runs on real sites
(RealFetcher) and on simulated lab sites (lab.profile.LabFetcher).

RealFetcher is deliberately conservative: browser-equivalent GET requests only,
bounded body size, bounded redirects that never leave the target's registrable
domain, a per-host minimum interval, and a User-Agent that identifies the project
and gives a contact address and an opt-out page.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urljoin, urlparse

import httpx
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from .parse import host_of, registrable


@dataclass
class HttpResult:
    url: str
    final_url: str
    status: int | None
    headers: dict[str, str] = field(default_factory=dict)
    set_cookies: list[str] = field(default_factory=list)
    body: bytes = b""
    chain: list[dict] = field(default_factory=list)
    elapsed_ms: int = 0
    error: str | None = None


class Fetcher(Protocol):
    def dns(self, host: str) -> dict: ...
    def http(self, url: str, *, method: str = "GET", max_bytes: int = 1 << 20, range_bytes: int | None = None) -> HttpResult: ...
    def tls(self, host: str, port: int = 443) -> dict: ...


def is_private_ip(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast or a.is_unspecified


class RateLimiter:
    def __init__(self, min_interval_s: float):
        self.min = min_interval_s
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def wait(self, host: str) -> None:
        with self._lock:
            now = time.monotonic()
            ready = max(now, self._last.get(host, 0.0) + self.min)
            self._last[host] = ready
        if ready > now:
            time.sleep(ready - now)


def user_agent(cfg) -> str:
    contact = cfg.get("scan.contact_email") or "unset"
    opt = cfg.get("scan.opt_out_url") or "unset"
    return f"HealCI-Research/0.1 (security-posture study; contact: {contact}; opt-out: {opt})"


class RealFetcher:
    def __init__(self, cfg, limiter: RateLimiter | None = None):
        self.cfg = cfg
        self.timeout = float(cfg.get("scan.timeout_s", 10))
        self.max_redirects = int(cfg.get("scan.max_redirects", 3))
        self.limiter = limiter or RateLimiter(float(cfg.get("scan.rate_limit_per_host_s", 1.0)))
        self.client = httpx.Client(headers={"User-Agent": user_agent(cfg), "Accept": "text/html,*/*;q=0.8"},
                                   timeout=self.timeout, follow_redirects=False, verify=True)

    # -- DNS ------------------------------------------------------------------
    def dns(self, host: str) -> dict:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            ips = sorted({i[4][0] for i in infos})
            return {"host": host, "addresses": ips, "private": any(is_private_ip(i) for i in ips), "error": None}
        except OSError as e:
            return {"host": host, "addresses": [], "private": False, "error": type(e).__name__}

    # -- HTTP -----------------------------------------------------------------
    def http(self, url: str, *, method: str = "GET", max_bytes: int = 1 << 20, range_bytes: int | None = None) -> HttpResult:
        origin_reg = registrable(host_of(url))
        chain: list[dict] = []
        cur = url
        t0 = time.monotonic()
        headers = {"Range": f"bytes=0-{range_bytes - 1}"} if range_bytes else {}
        for _ in range(self.max_redirects + 1):
            self.limiter.wait(host_of(cur))
            try:
                with self.client.stream(method, cur, headers=headers) as r:
                    body = b""
                    for chunk in r.iter_bytes():
                        body += chunk
                        if len(body) >= max_bytes:
                            body = body[:max_bytes]
                            break
                    hdrs = {k.lower(): v for k, v in r.headers.items()}
                    cookies = r.headers.get_list("set-cookie")
                    status = r.status_code
            except (httpx.HTTPError, OSError) as e:
                return HttpResult(url, cur, None, error=type(e).__name__, chain=chain,
                                  elapsed_ms=int((time.monotonic() - t0) * 1000))
            loc = hdrs.get("location")
            chain.append({"url": cur, "status": status, "location": loc})
            if status in (301, 302, 303, 307, 308) and loc:
                nxt = urljoin(cur, loc)
                if registrable(host_of(nxt)) != origin_reg or urlparse(nxt).scheme not in ("http", "https"):
                    return HttpResult(url, cur, status, hdrs, cookies, b"", chain, int((time.monotonic() - t0) * 1000),
                                      error="redirect_off_domain_not_followed")
                cur = nxt
                continue
            return HttpResult(url, cur, status, hdrs, cookies, body, chain, int((time.monotonic() - t0) * 1000))
        return HttpResult(url, cur, None, chain=chain, error="too_many_redirects", elapsed_ms=int((time.monotonic() - t0) * 1000))

    # -- TLS ------------------------------------------------------------------
    def tls(self, host: str, port: int = 443) -> dict:
        return self._tls_once(host, port, 0)

    def _tls_once(self, host: str, port: int, attempt: int) -> dict:
        self.limiter.wait(host)
        out: dict = {"supported": False, "error": None, "verify_ok": None, "verify_error_class": None}
        for verify in (True, False):
            ctx = ssl.create_default_context()
            if not verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            try:
                with socket.create_connection((host, port), timeout=self.timeout) as s:
                    with ctx.wrap_socket(s, server_hostname=host) as ss:
                        der = ss.getpeercert(binary_form=True)
                        out.update(supported=True, protocol=ss.version(), cipher=(ss.cipher() or [None])[0])
                        out["verify_ok"] = verify
                        if der:
                            out["cert"] = parse_cert(der)
                        return out
            except ssl.SSLCertVerificationError as e:
                out["verify_ok"] = False
                out["verify_error"] = e.verify_message
                out["verify_error_class"] = classify_verify_error(e.verify_message)
                continue                                    # retry unverified to still read the certificate
            except (ssl.SSLError, OSError) as e:
                out["error"] = type(e).__name__
                if out.get("verify_error_class"):          # the first, verifying attempt already got a certificate and rejected it:
                    out["supported"] = True                # that is positive evidence of a TLS service even if re-reading it failed
                    return out
                if attempt == 0 and isinstance(e, (ConnectionResetError, TimeoutError)):
                    time.sleep(1.0)            # a single reset or timeout is weak evidence: try once more
                    return self._tls_once(host, port, attempt + 1)
                return out
        return out


def classify_verify_error(msg: str) -> str:
    m = (msg or "").lower()
    if "expired" in m:
        return "expired"
    if "self-signed" in m or "self signed" in m:
        return "self_signed"
    if "hostname mismatch" in m or "ip address mismatch" in m:
        return "hostname_mismatch"
    if "unable to get local issuer" in m or "unable to get issuer" in m or "unknown ca" in m:
        return "untrusted_issuer"
    return "other"


def parse_cert(der: bytes) -> dict:
    c = x509.load_der_x509_certificate(der)
    pk = c.public_key()
    if isinstance(pk, rsa.RSAPublicKey):
        ktype, kbits = "RSA", pk.key_size
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        ktype, kbits = "EC", pk.key_size
    else:
        ktype, kbits = type(pk).__name__, None
    not_after = c.not_valid_after_utc
    try:
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []

    def cn(name: x509.Name) -> str | None:
        attrs = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return attrs[0].value if attrs else None

    return {
        "subject_cn": cn(c.subject), "issuer_cn": cn(c.issuer), "san": san[:10],
        "not_before": c.not_valid_before_utc.isoformat(), "not_after": not_after.isoformat(),
        "days_left": (not_after - dt.datetime.now(dt.timezone.utc)).days,
        "key_type": ktype, "key_bits": kbits,
        "sig_hash": c.signature_hash_algorithm.name if c.signature_hash_algorithm else None,
        "self_signed": c.issuer == c.subject,
    }
