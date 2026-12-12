"""Module 1 - Evidence integrity: hashing, verification and evidence records.

Course basis: Case study slides (hash verification of recovered file against
source file) and Week 1 (integrity / provenance / reproducibility).
"""
import hashlib
import json
import os
import platform
import time
from datetime import datetime, timezone

ALGORITHMS = ("md5", "sha1", "sha256")
CHUNK = 1024 * 1024  # 1 MiB: constant memory use even for multi-GB disk images


def hash_file(path, algorithms=ALGORITHMS, chunk_size=CHUNK):
    """Hash a file with several algorithms in ONE pass.

    Returns dict: {"size": bytes, "seconds": float, "mb_per_s": float,
                   "md5": hex, "sha1": hex, "sha256": hex}
    """
    hashers = {name: hashlib.new(name) for name in algorithms}
    size = 0
    start = time.perf_counter()
    with open(path, "rb") as f:  # read-only: we never modify evidence
        while True:
            block = f.read(chunk_size)
            if not block:
                break
            size += len(block)
            for h in hashers.values():
                h.update(block)
    seconds = max(time.perf_counter() - start, 1e-9)
    result = {"size": size, "seconds": round(seconds, 4),
              "mb_per_s": round(size / 1024 / 1024 / seconds, 2)}
    for name, h in hashers.items():
        result[name] = h.hexdigest()
    return result


def verify_file(path, expected, algorithm="sha256"):
    """Compare a file with a known hash value. Returns (match: bool, actual: str)."""
    actual = hash_file(path, algorithms=(algorithm,))[algorithm]
    return actual.lower() == expected.strip().lower(), actual


def compare_files(path_a, path_b, algorithm="sha256"):
    """Compare two files by hash (e.g. source file vs recovered file)."""
    a = hash_file(path_a, algorithms=(algorithm,))[algorithm]
    b = hash_file(path_b, algorithms=(algorithm,))[algorithm]
    return a == b, a, b


def evidence_record(path, case_id="CASE-001", examiner="unknown", note=""):
    """Build an evidence record (who, what, when, hashes) for the report."""
    info = hash_file(path)
    st = os.stat(path)
    return {
        "case_id": case_id,
        "examiner": examiner,
        "note": note,
        "file": os.path.abspath(path),
        "size_bytes": info["size"],
        "md5": info["md5"],
        "sha1": info["sha1"],
        "sha256": info["sha256"],
        "hash_speed_mb_s": info["mb_per_s"],
        "file_modified_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
        "recorded_utc": datetime.now(timezone.utc).isoformat(),
        "host": platform.node(),
        "tool": "DFTK hashing module",
    }


def save_record(record, out_path):
    """Append the record to a JSON-lines evidence log (one record per line)."""
    with open(out_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
