"""KB matching and dashboard API tests on a tiny fixture KB (no network, no real snapshot)."""
import json
import sqlite3

import pytest

from healci.config import Config, load_config
from healci.kb.build import DDL, INDEXES
from healci.kb.query import KB
from healci.store import Store


@pytest.fixture()
def kb_path(tmp_path):
    p = tmp_path / "data" / "kb" / "kb-test" / "kb.sqlite"
    p.parent.mkdir(parents=True)
    db = sqlite3.connect(p)
    db.executescript(DDL)
    cve = lambda i, pub, score, kev=0, epss=None: (i, pub, pub, "Analyzed", f"desc {i}", json.dumps(["CWE-79"]), "3.1", score, "v", "high", "nvd", None, kev, None, epss, None, 1)  # noqa: E731
    db.executemany("INSERT INTO cve VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [
        cve("CVE-2019-11358", "2019-04-19", 6.1), cve("CVE-2020-11022", "2020-04-29", 6.9), cve("CVE-2025-0001", "2025-03-01", 9.8, kev=1, epss=0.9)])
    db.executemany("INSERT INTO cpe VALUES(?,?,?,?,?,?,?,?)", [
        ("CVE-2019-11358", "jquery", "jquery", None, None, None, "3.4.0", None),
        ("CVE-2020-11022", "jquery", "jquery", "1.2", None, None, "3.5.0", None),
        ("CVE-2025-0001", "jquery", "jquery", None, None, None, "3.7.2", None)])
    db.execute("INSERT INTO osv VALUES('GHSA-x', ?, 'npm', '2020-04-29', '2020-05-01', 'XSS in htmlPrefilter', '[]', NULL, 0)", (json.dumps(["CVE-2020-11022"]),))
    db.execute("INSERT INTO osv_affected VALUES('GHSA-x','npm','jquery','1.2',?,NULL,'[]')", ("3.5.0",))
    db.execute("INSERT INTO meta VALUES('snapshot', ?)", (json.dumps("kb-test"),))
    db.executescript(INDEXES)
    db.commit()
    db.close()
    return p


NVD, OSV = [("jquery", "jquery")], [("npm", "jquery")]


def test_matching_ranges_and_dedup_by_cve(kb_path):
    kb = KB(kb_path, "2025-01-01")
    advs = kb.advisories("jquery", "1.12.4", NVD, OSV)
    ids = {a["cve"][0] for a in advs}
    assert ids == {"CVE-2019-11358", "CVE-2020-11022"}            # CVE-2025-0001 is after T0; the OSV alias merges into the NVD record
    assert next(a for a in advs if a["cve"][0] == "CVE-2020-11022")["source"] == "nvd+osv"
    assert kb.advisories("jquery", "3.7.1", NVD, OSV) == []         # post-T0 view: nothing known for 3.7.1


def test_time_travel_changes_what_agents_know(kb_path):
    t1 = KB(kb_path, None)
    assert {a["cve"][0] for a in t1.advisories("jquery", "3.7.1", NVD, OSV)} == {"CVE-2025-0001"}
    assert t1.advisories("jquery", "3.7.1", NVD, OSV)[0]["kev"] is True


def test_min_fixed_version_is_the_smallest_safe_one(kb_path):
    kb = KB(kb_path, "2025-01-01")
    advs = kb.advisories("jquery", "1.12.4", NVD, OSV)
    assert kb.min_fixed_version("1.12.4", advs, NVD, OSV) == "3.5.0"


def test_dashboard_api_and_guarded_scan(tmp_path, kb_path):
    raw = load_config().raw
    raw["data_dir"] = str(kb_path.parents[2])
    cfg = Config(raw)
    from healci.dashboard.app import create_app
    from healci.lab import gen

    st = Store(cfg.data_dir / "healci.sqlite")
    t = gen.to_target(gen.generate(1, 4)[0])
    st.put("target", t)
    c = create_app(cfg).test_client()
    assert c.get("/api/overview").status_code == 200
    assert c.get("/api/findings").get_json() == []
    r = c.get("/api/targets?profile=passive").get_json()
    assert r["passive_public_unlocked"] is False and r["gates"]["ethics_ref"] is False      # process gates reported honestly
    # the scan endpoint only accepts registry ids and cannot override the guard
    assert c.post("/api/scan", json={"target_ids": ["not-in-registry"]}).status_code == 400
    assert c.post("/api/finding/nope/label", json={"label": "bogus"}).status_code == 400
    assert c.get("/api/finding/nope").status_code == 404
