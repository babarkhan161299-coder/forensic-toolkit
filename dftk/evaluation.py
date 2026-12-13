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
