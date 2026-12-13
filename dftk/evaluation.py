"""Compare recovery results with the ground-truth file written by `dftk mkimage`.

This produces the *performance results* for the report: recovery rate, and how many
recovered files are silently wrong (look recoverable but have the wrong content).
"""
import hashlib
import json


def _key(path, size):
    parent, _, name = path.rpartition("/")
    return (parent.lower(), name.lower()[1:], size)  # [1:] : first char may be lost on deleted files


def evaluate(truth_path, results):
    """results: list of dftk.fat32.Recovered. Returns (rows, summary)."""
    with open(truth_path, encoding="utf-8") as f:
        truth = json.load(f)
    index = {}
    for r in results:
        index[_key(r.entry.path, r.entry.size)] = r
    rows = []
    for t in truth["files"]:
        if t["state"] != "deleted":
            continue
        r = index.get(_key(t["path"], t["size"]))
        if r is None:
            rows.append({"path": t["path"], "scenario": t["scenario"], "found": False,
                         "exact": False, "status": "NOT FOUND", "content": "-"})
            continue
        exact = hashlib.sha256(r.data).hexdigest() == t["sha256"]
        rows.append({"path": t["path"], "scenario": t["scenario"], "found": True, "exact": exact,
                     "status": r.status, "content": r.content[0]})
    total = len(rows)
    found = sum(r["found"] for r in rows)
    exact = sum(r["exact"] for r in rows)
    silent = sum(1 for r in rows if r["found"] and not r["exact"] and r["status"] == "RECOVERABLE")
    caught = sum(1 for r in rows if r["found"] and not r["exact"] and r["content"] == "corrupt")
    wrong = sum(1 for r in rows if r["found"] and not r["exact"])
    summary = {"deleted_files": total, "found_in_directory": found, "recovered_exactly": exact,
               "recovery_rate": round(exact / total, 3) if total else None,
               "wrong_recoveries": wrong, "wrong_flagged_by_content_check": caught,
               "wrong_but_status_recoverable": silent}
    return rows, summary


def evaluate_carving(truth_path, carved):
    """Compare carved files (list of dftk.carve.Carved) with ground truth by SHA-256."""
    with open(truth_path, encoding="utf-8") as f:
        truth = json.load(f)
    by_sha = {c.sha256: c for c in carved}
    rows = []
    for t in truth["files"]:
        if t.get("state") in ("not-recoverable",) or t["state"] == "active" and "type" not in t and not t["path"].lower().endswith(
                (".jpg", ".png", ".zip", ".pdf", ".bmp")):
            continue
        c = by_sha.get(t["sha256"])
        rows.append({"path": t["path"], "scenario": t["scenario"], "recovered": c is not None,
                     "method": c.method if c else "-", "gap": c.gap if c else 0,
                     "expected_recoverable": t["state"] != "not-recoverable"})
    decoys = [t for t in truth["files"] if t.get("state") == "not-recoverable"]
    false_pos = sum(1 for d in decoys if d["sha256"] in by_sha)
    known = {t["sha256"] for t in truth["files"]}
    unknown = [c for c in carved if c.sha256 not in known]
    total = len(rows)
    ok = sum(r["recovered"] for r in rows)
    summary = {"carvable_files": total, "recovered_exactly": ok,
               "recovery_rate": round(ok / total, 3) if total else None,
               "by_contiguous": sum(1 for r in rows if r["method"] == "contiguous"),
               "by_bgc": sum(1 for r in rows if r["method"] == "bgc"),
               "decoys_accepted": false_pos, "carved_not_in_truth": len(unknown)}
    return rows, summary
