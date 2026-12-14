"""Module 5b - File-system timeline and correlation with USB sessions.

Course basis: File System slides (MACE timestamps: Modified / Accessed / Created) and the case study
(was a USB disk connected? were files copied to it and later deleted?).

FAT32 stores Created, Modified (2 s resolution) and Accessed (date only) in LOCAL time. The event log is UTC,
so the tool needs the time-zone offset of the machine that wrote the files.
"""
from datetime import datetime, timedelta, timezone

from .fat32 import Fat32


def _utc(dt, tz_hours):
    return None if dt is None else (dt - timedelta(hours=tz_hours)).replace(tzinfo=timezone.utc)


def build_timeline(fs, tz_hours=0.0):
    """All C/M/A events of every entry (also deleted ones), sorted by UTC time."""
    events = []
    for e in fs.entries(include_deleted=True):
        for kind, dt in (("created", e.created), ("modified", e.modified), ("accessed", e.accessed)):
            t = _utc(dt, tz_hours)
            if t:
                events.append({"time": t, "kind": kind, "path": e.path, "size": e.size, "deleted": e.deleted, "is_dir": e.is_dir})
    events.sort(key=lambda x: (x["time"], x["path"], x["kind"]))
    return events


def _span(delta):
    secs = int(delta.total_seconds())
    if secs >= 86400:
        return f"{secs // 86400} days"
    if secs >= 3600:
        return f"{secs // 3600} h {secs % 3600 // 60} min"
    return f"{secs} s"


def find_anomalies(fs, tz_hours=0.0, now=None):
    """Timestamp patterns an examiner would look at. Returns a list of findings."""
    now = now or datetime.now(timezone.utc)
    out = []
    for e in fs.entries(include_deleted=True):
        if e.is_dir:
            continue
        c, m, a = _utc(e.created, tz_hours), _utc(e.modified, tz_hours), _utc(e.accessed, tz_hours)
        base = {"path": e.path, "deleted": e.deleted}
        if c and m and c - m > timedelta(seconds=2):
            out.append({**base, "kind": "copied?", "detail": f"created {c:%Y-%m-%d %H:%M:%S} is {_span(c - m)} after last modified "
                        f"{m:%Y-%m-%d %H:%M:%S}: typical of a file copied from another volume (copy keeps the old modified time)"})
        # FAT stores the access DATE only, in local time: compare local dates (no time-zone conversion)
        if e.created and e.accessed and e.accessed.date() < e.created.date():
            out.append({**base, "kind": "access-before-creation", "detail": f"accessed date {e.accessed:%Y-%m-%d} is earlier than creation {e.created:%Y-%m-%d}"})
        for name, t in (("created", c), ("modified", m), ("accessed", a)):
            if t and t > now:
                out.append({**base, "kind": "future-timestamp", "detail": f"{name} time {t:%Y-%m-%d %H:%M} is in the future"})
    return out


def correlate(events, sessions, tolerance_s=120):
    """For every USB session list the files created / modified while the device was plugged in."""
    tol = timedelta(seconds=tolerance_s)
    result = []
    for s in sessions:
        start, end = s["connected_utc"], s["disconnected_utc"]
        if end is None:
            continue
        created, modified = {}, {}
        for ev in events:
            if ev["is_dir"] or ev["kind"] == "accessed":
                continue
            if start - tol <= ev["time"] <= end + tol:
                (created if ev["kind"] == "created" else modified)[ev["path"]] = ev["deleted"]
        result.append({"device": f"{s['vendor']} {s['product']} ({s['serial']})", "connected_utc": start, "disconnected_utc": end,
                       "created": created, "modified": modified})
    return result
