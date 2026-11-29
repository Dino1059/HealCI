"""Small shared helpers: time, hashing, JSONL, pipeline events, version parsing."""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import json
import re
import threading
from pathlib import Path
from typing import Any, Iterable, Iterator

_lock = threading.Lock()


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def short_hash(*parts: Any, n: int = 12) -> str:
    return sha256_bytes("|".join(str(p) for p in parts).encode())[:n]


def write_jsonl(path: Path, records: Iterable[dict], gz: bool = False) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    opener = gzip.open if gz else open
    n = 0
    with opener(path, "wt", encoding="utf-8") as f:
        for r in records:
            f.write(canonical_json(r) + "\n")
            n += 1
    return n


def read_jsonl(path: Path) -> Iterator[dict]:
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


def emit_event(data_dir: Path, source: str, event: str, **detail: Any) -> None:
    """Append one line to the pipeline event log that the dashboard tails."""
    rec = {"ts": utcnow(), "source": source, "event": event, "detail": detail}
    path = Path(data_dir) / "pipeline_events.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with _lock, open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


# --- version handling ------------------------------------------------------

_num = re.compile(r"\d+")


def parse_version(v: str) -> tuple:
    """Tolerant dotted-version key. '1.12.4' < '3.5.0'; '5.2-beta1' < '5.2'.

    Not a full semver implementation: it is only used to place a fingerprinted
    version inside an advisory range, and ties are resolved conservatively.
    """
    v = v.strip().lower().lstrip("v")
    m = re.match(r"([0-9][0-9.]*)(.*)$", v)
    main, rest = (m.group(1), m.group(2)) if m else ("0", v)
    nums = tuple(int(x) for x in _num.findall(main)) or (0,)
    while len(nums) > 1 and nums[-1] == 0:  # 1.0.0 == 1
        nums = nums[:-1]
    pre = 0 if re.search(r"(alpha|beta|rc|pre|dev|snapshot)", rest) else 1
    return (nums, pre)


def in_range(version: str, *, start_incl=None, start_excl=None, end_incl=None, end_excl=None) -> bool:
    k = parse_version(version)
    if start_incl and k < parse_version(start_incl):
        return False
    if start_excl and k <= parse_version(start_excl):
        return False
    if end_incl and k > parse_version(end_incl):
        return False
    if end_excl and k >= parse_version(end_excl):
        return False
    return True


def major(version: str) -> int:
    return parse_version(version)[0][0]
