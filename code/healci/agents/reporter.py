"""Reporter agent: turns the store's records for one run and target into a report an owner can act on.
English and Vietnamese. Deterministic templates: no LLM is needed, so the report cannot invent findings."""
from __future__ import annotations

import json
from pathlib import Path

from ..scan.rules import RULES

ORDER = ["critical", "high", "medium", "low", "info"]
T = {
    "en": {"title": "Security posture report", "summary": "Summary", "findings": "Findings", "evidence": "Evidence", "why": "Why it matters",
           "sev": "Severity", "fix": "Recommended fix", "status": "Status", "cve": "Known vulnerabilities", "none": "No findings.",
           "verified": "Fix verified on a simulated copy of your site (needs a test on staging before production)",
           "advice": "Advice only (not applied or verified)", "unverified": "Suggested; not verified", "scope": "Scan profile",
           "unc": "Unconfirmed: version matches that may already be patched",
           "unc_note": "The banner shows an upstream version number from a Linux distribution. Distributions usually back-port security fixes without changing "
                       "the version string, so these matches may not apply. Check the package changelog (for example `apt changelog <package>`) or update the packages.",
           "kb": "Knowledge base", "note": "This report describes only what a visitor's browser can observe"
           + ("; " "no passwords were tried and no data was changed.")},
    "vi": {"title": "Báo cáo an toàn thông tin website", "summary": "Tóm tắt", "findings": "Phát hiện", "evidence": "Bằng chứng",
           "why": "Vì sao quan trọng", "sev": "Mức độ", "fix": "Cách khắc phục đề xuất", "status": "Trạng thái", "cve": "Lỗ hổng đã biết",
           "none": "Không có phát hiện nào.", "verified": "Đã kiểm chứng trên bản mô phỏng website của bạn (cần thử trên môi trường staging trước khi áp dụng)",
           "advice": "Chỉ là khuyến nghị (chưa áp dụng, chưa kiểm chứng)", "unverified": "Đề xuất; chưa kiểm chứng", "scope": "Chế độ quét",
           "unc": "Chưa xác nhận: phiên bản khớp lỗ hổng nhưng có thể đã được vá",
           "unc_note": "Banner hiển thị số phiên bản gốc của bản phân phối Linux. Các bản phân phối thường vá lỗi bảo mật mà không đổi số phiên bản, nên những khớp này "
                       "có thể không áp dụng. Hãy kiểm tra changelog của gói (ví dụ `apt changelog <package>`) hoặc cập nhật gói.",
           "kb": "Cơ sở tri thức", "note": "Báo cáo chỉ mô tả những gì trình duyệt của khách truy cập có thể quan sát; không thử mật khẩu và không thay đổi dữ liệu."},
}
SEV_VI = {"critical": "Nghiêm trọng", "high": "Cao", "medium": "Trung bình", "low": "Thấp", "info": "Thông tin"}


def build_report(store, run_id: str, target_id: str, lang: str = "en") -> dict:
    t = T[lang]
    run = store.get("scan_run", run_id)
    target = store.get("target", target_id)
    fs = [f for f in store.all("finding", "WHERE run_id=? AND target_id=?", (run_id, target_id)) if f["status"] != "rejected"]
    items = []
    for f in fs:
        a = store.get("assessment", f["finding_id"])
        props = store.all("proposal", "WHERE finding_id=? ORDER BY round, json", (f["finding_id"],))
        best, vd = None, None
        for p in props:
            v = store.get("verdict", p["proposal_id"])
            if v and v["verified"]:
                best, vd = p, v
                break
        if best is None and props:
            sel = [p for p in props if p.get("critic")] or props
            best = sel[-1]
            vd = store.get("verdict", best["proposal_id"])
        status = ("verified" if vd and vd["verified"] else "advice" if best and best["kind"] == "advice" else "unverified")
        items.append({"finding": f, "assessment": a, "proposal": best, "verdict": vd, "status": status})
    items.sort(key=lambda i: (ORDER.index(i["assessment"]["severity"]) if i["assessment"] else 9, i["finding"]["rule_id"]))
    counts = {s: sum(1 for i in items if i["assessment"] and i["assessment"]["severity"] == s) for s in ORDER}
    unconfirmed = [f for f in store.all("finding", "WHERE run_id=? AND target_id=?", (run_id, target_id))
                   if f["status"] == "rejected" and f["rule_id"] == "COMP-VULN"]
    return {"run": run, "target": target, "lang": lang, "items": items, "counts": counts, "unconfirmed": unconfirmed}


def to_markdown(rep: dict) -> str:
    t = T[rep["lang"]]
    vi = rep["lang"] == "vi"
    tg, run = rep["target"], rep["run"]
    sev = (lambda s: SEV_VI[s]) if vi else (lambda s: s.capitalize())
    L = [f"# {t['title']}: {tg['host']}", "",
         f"{t['scope']}: `{run['profile']}` | {t['kb']}: `{run['kb_snapshot']}` | run `{run['run_id']}` | origin `{tg['data_origin']}`", "",
         f"## {t['summary']}", "", " | ".join(f"{sev(s)}: **{n}**" for s, n in rep["counts"].items()), "", f"## {t['findings']}", ""]
    if not rep["items"]:
        L.append(t["none"])
    for i in rep["items"]:
        f, a, p = i["finding"], i["assessment"], i["proposal"]
        meta = RULES[f["rule_id"]]
        title = meta["title_vi"] if vi else meta["title"]
        L += [f"### [{sev(a['severity']).upper()}] {title}", "", f"`{f['rule_id']}`" + (f" | {', '.join(f['cwe'])}" if f["cwe"] else ""), ""]
        L += [f"- **{t['evidence']}:** {f['evidence']['excerpt']}", f"- **{t['why']}:** {meta['impact']}", f"- **{t['sev']}:** {a['rationale']}"]
        if f["cve"]:
            L.append(f"- **{t['cve']}:** {', '.join(f['cve'][:8])}" + (" ..." if len(f["cve"]) > 8 else ""))
        if p:
            L += ["", f"**{t['fix']}** ({p['action_class']}): " + (meta["fix_vi"] if vi else p["rationale"]), ""]
            for fmt in ("nginx", "apache", "text"):
                if p["rendered"].get(fmt):
                    L += [f"```{'' if fmt == 'text' else fmt}", p["rendered"][fmt], "```"]
            L += ["", f"*{t['status']}: {t[i['status']]}*"]
            if i["verdict"] and i["verdict"]["verifiers"]["V3"]["status"] == "na":
                L.append(f"*{i['verdict']['verifiers']['V3']['detail']}*")
        L.append("")
    if rep.get("unconfirmed"):
        L += [f"## {t['unc']}", "", t["unc_note"], ""]
        for f in rep["unconfirmed"]:
            ft = f["features"]
            L.append(f"- {f['evidence']['excerpt']}" + (f" (KEV: {ft['n_kev']})" if ft.get("n_kev") else ""))
        L.append("")
    L += ["---", t["note"]]
    return "\n".join(L)


def write_reports(store, cfg, run_id: str, langs=("en", "vi")) -> list[Path]:
    run = store.get("scan_run", run_id)
    out = []
    d = cfg.outputs_dir / "reports" / run_id       # owner-facing reports are outputs, not inputs
    d.mkdir(parents=True, exist_ok=True)
    for tid in run["target_ids"]:
        if not store.get("target", tid):
            continue
        for lang in langs:
            rep = build_report(store, run_id, tid, lang)
            p = d / f"{tid}.{lang}.md"
            p.write_text(to_markdown(rep), encoding="utf-8")
            out.append(p)
        (d / f"{tid}.json").write_text(json.dumps({s: n for s, n in rep["counts"].items()}))
    return out
