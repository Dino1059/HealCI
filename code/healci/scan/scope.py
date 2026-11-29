"""Scope guard: the only code path that decides whether a target may be scanned.

Principles (see docs/ETHICS_AND_SCOPE.md):
  * No target is scanned unless it is in the registry with a recorded basis.
  * Sites without owner consent (passive_public) are restricted to what an
    ordinary browser visit does, and only after the operator has filled in a
    contact address, an opt-out page and an ethics/supervisor reference.
  * Active-light probes (a fixed list of well-known paths, GET only, nothing
    stored from the response body) need owner consent or a site published for
    scanner testing.
  * Government/military domains, private address space and opted-out hosts are
    always refused.
"""
from __future__ import annotations

import csv
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

import yaml

from ..schemas import SCHEMA_VERSION, errors

from .parse import registrable

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
ORIGIN_FOR_BASIS = {"lab_local": "lab_synthetic", "lab_public": "lab_public", "consented": "consented",
                    "passive_public": "passive_public"}


@dataclass
class Decision:
    allowed: bool
    reason: str


class ScopeGuard:
    def __init__(self, cfg, optout_path: Path | None = None):
        self.cfg = cfg
        self.deny = [s.lower() for s in cfg.get("scan.denylist_suffixes", [])]
        self.optout: set[str] = set()
        if optout_path and optout_path.exists():
            for line in optout_path.read_text().splitlines():
                line = line.split("#")[0].strip().lower()
                if line:
                    self.optout.add(line)

    def _process_gates_missing(self) -> list[str]:
        return [k for k in ("contact_email", "opt_out_url", "ethics_ref") if not self.cfg.get(f"scan.{k}")]

    def check(self, target: dict, profile: str) -> Decision:
        host = (target.get("host") or "").lower()
        auth = target.get("authorization", {})
        basis = auth.get("basis")
        if profile not in ("passive", "active_light"):
            return Decision(False, f"unknown profile {profile!r}")
        if urlparse(target.get("url", "")).scheme not in ("http", "https"):
            return Decision(False, "only http(s) targets are supported")
        if any(host == s.lstrip(".") or host.endswith(s) for s in self.deny):
            return Decision(False, "host is on the deny list (government, military or education domain)")
        if host in self.optout or registrable(host) in self.optout:
            return Decision(False, "host or domain has opted out")
        if basis == "lab_local":
            if host not in LOCAL_HOSTS and not host.endswith(".lab.test"):
                return Decision(False, "lab_local targets must be localhost or a simulated *.lab.test host")
        else:
            if host in LOCAL_HOSTS:
                return Decision(False, "loopback address is only allowed for lab_local targets")
            try:
                ipaddress.ip_address(host)
            except ValueError:
                pass                      # a host name, as required
            else:
                return Decision(False, "IP-literal targets are not accepted; use a host name")
        if basis == "consented" and not (auth.get("ref") and auth.get("granted_at")):
            return Decision(False, "consented target needs authorization.ref and granted_at")
        if basis == "lab_public" and not auth.get("evidence_url"):
            return Decision(False, "lab_public target needs authorization.evidence_url showing it is meant for testing")
        if basis == "passive_public":
            missing = self._process_gates_missing()
            if missing:
                return Decision(False, "passive_public needs scan." + ", scan.".join(missing) + " in the config")
            if profile != "passive":
                return Decision(False, "targets without owner consent are limited to the passive profile")
        if profile == "active_light":
            if basis not in ("lab_local", "lab_public", "consented"):
                return Decision(False, "active_light requires lab or consented authorization")
            if auth.get("max_profile") != "active_light":
                return Decision(False, "authorization.max_profile does not allow active_light")
        return Decision(True, "allowed")

    def check_resolved(self, target: dict, dns: dict) -> Decision:
        if dns.get("private") and target["authorization"]["basis"] != "lab_local":
            return Decision(False, "host resolves to private address space")
        if dns.get("error"):
            return Decision(False, f"DNS failure: {dns['error']}")
        return Decision(True, "allowed")


# --- registry loading ---------------------------------------------------------

def _target(host: str, url: str, auth: dict, org: dict, tags: list[str]) -> dict:
    return {
        "schema_version": SCHEMA_VERSION, "id": re.sub(r"[^a-z0-9]+", "-", (host + ("-" + str(urlparse(url).port) if urlparse(url).port else "")).lower()).strip("-"),
        "url": url, "host": host.lower(),
        "org": {"sector": org.get("sector"), "size": org.get("size", "unknown"), "province": org.get("province")},
        "authorization": {"basis": auth["basis"], "ref": auth.get("ref", ""), "evidence_url": auth.get("evidence_url"),
                          "granted_at": auth.get("granted_at"), "max_profile": auth.get("max_profile", "passive")},
        "tags": tags, "data_origin": ORIGIN_FOR_BASIS[auth["basis"]],
    }


def load_targets_yaml(path: Path) -> list[dict]:
    out = []
    for item in yaml.safe_load(path.read_text()) or []:
        u = urlparse(item["url"])
        t = _target(u.hostname or "", item["url"], item["authorization"], item.get("org", {}), item.get("tags", []))
        errs = errors("target", t)
        if errs:
            raise ValueError(f"{path}: {item['url']}: {errs}")
        out.append(t)
    return out


def load_targets_csv(path: Path) -> tuple[list[dict], list[str]]:
    """SME registry import. Columns: domain, sector, size, province, basis, ref, granted_at, max_profile.

    Rows that are incomplete are rejected with a message instead of being scanned with defaults.
    """
    ok, bad = [], []
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip() and not l.lstrip().startswith("#")]
    for i, row in enumerate(csv.DictReader(lines), start=2):
        domain = (row.get("domain") or "").strip().lower().removeprefix("https://").removeprefix("http://").strip("/")
        basis = (row.get("basis") or "").strip()
        if not domain or basis not in ("consented", "passive_public"):
            bad.append(f"row {i}: needs domain and basis in {{consented, passive_public}}")
            continue
        t = _target(domain, f"https://{domain}/", {
            "basis": basis, "ref": (row.get("ref") or "").strip(), "granted_at": (row.get("granted_at") or "").strip() or None,
            "max_profile": (row.get("max_profile") or "passive").strip()},
            {"sector": (row.get("sector") or "").strip() or None, "size": (row.get("size") or "unknown").strip(),
             "province": (row.get("province") or "").strip() or None}, ["sme"])
        errs = errors("target", t)
        if errs:
            bad.append(f"row {i}: {errs}")
        else:
            ok.append(t)
    return ok, bad
