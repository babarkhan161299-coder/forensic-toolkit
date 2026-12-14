"""Module 5a - USB evidence from the Windows event log.

Course basis: Case-study slides (Event Viewer, Microsoft-Windows-DriverFrameworks-UserMode/Operational).
  * Event 2003  - "The UMDF Host Process has been asked to load drivers for device
                   SWD\\WPDBUSENUM\\_??_USBSTOR#DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00#<serial>&0#{guid}"
                   -> a USB storage device was connected (vendor, product, revision, serial number, time)
  * Events 2100 / 2102 - "Received / Forwarded a finished Pnp or Power operation (27, 1) ... for device"
                   -> the device was removed (operation code 27 is the one shown on the disconnect slide)

Input: the log exported as XML (wevtutil qe ... /f:xml /rd:true, or Event Viewer "Save All Events As" -> XML)
or as CSV (PowerShell Get-WinEvent | Export-Csv). Times in XML are UTC.
"""
import csv
import io
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

CONNECT_ID = 2003
PNP_IDS = (2100, 2102)
USBSTOR_RE = re.compile(r"USBSTOR#(?P<cls>[A-Za-z]+)&VEN_(?P<vendor>[^&#]*)&PROD_(?P<product>[^&#]*)&REV_(?P<rev>[^#&]*)#(?P<serial>[^#]+)#", re.I)
OP_RE = re.compile(r"operation\s*\((\d+),\s*(\d+)\)", re.I)
ISO_RE = re.compile(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d+))?\s*(Z|[+-]\d\d:?\d\d)?$")


class LogError(Exception):
    pass


@dataclass
class UsbEvent:
    time: datetime          # always timezone-aware UTC
    event_id: int
    text: str
    device: dict = None     # {"vendor", "product", "revision", "serial"} for USB storage devices
    op: tuple = None        # (major, minor) from "Pnp or Power operation (27, 1)"


def parse_time(s, local_offset_hours=0.0):
    """Parse an event time to aware UTC. Strings without a zone are local times: subtract the offset."""
    s = s.strip()
    m = ISO_RE.match(s)
    if m:
        y, mo, d, h, mi, se, frac, tz = m.groups()
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(se), int((frac or "0")[:6].ljust(6, "0")))
        if tz == "Z":
            return dt.replace(tzinfo=timezone.utc)
        if tz:
            sign = 1 if tz[0] == "+" else -1
            hh, mm = int(tz[1:3]), int(tz[-2:])
            return (dt - sign * timedelta(hours=hh, minutes=mm)).replace(tzinfo=timezone.utc)
        return (dt - timedelta(hours=local_offset_hours)).replace(tzinfo=timezone.utc)
    for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return (datetime.strptime(s, fmt) - timedelta(hours=local_offset_hours)).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    raise LogError(f"cannot understand the time value: {s!r}")


def decode_text(raw):
    """Event exports come as UTF-8 or UTF-16 (PowerShell redirection writes UTF-16)."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8")
    if b"\x00" in raw[:200]:
        return raw.decode("utf-16-le", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _make_event(t, eid, text):
    dev = None
    m = USBSTOR_RE.search(text)
    if m:
        serial = re.sub(r"&\d+$", "", m.group("serial"))  # "4C53...7070&0" -> serial without the instance suffix
        dev = {"vendor": m.group("vendor"), "product": m.group("product").replace("_", " "),
               "revision": m.group("rev"), "serial": serial}
    o = OP_RE.search(text)
    return UsbEvent(t, eid, text, dev, (int(o.group(1)), int(o.group(2))) if o else None)


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def parse_xml(text):
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text.lstrip("\ufeff"))
    if not re.match(r"\s*<Events", text):
        text = "<Events>" + text + "</Events>"   # wevtutil prints bare <Event> elements without a root
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise LogError(f"XML is not valid: {e}")
    out = []
    for ev in root.iter():
        if _local(ev.tag) != "Event":
            continue
        eid = t = None
        for x in ev.iter():
            name = _local(x.tag)
            if name == "EventID" and eid is None:
                eid = int((x.text or "0").strip())
            elif name == "TimeCreated" and t is None:
                t = x.get("SystemTime")
        if eid is None or t is None:
            continue
        out.append(_make_event(parse_time(t), eid, " ".join(s.strip() for s in ev.itertext() if s.strip())))
    return out


def parse_csv(text, local_offset_hours=0.0):
    rows = list(csv.DictReader(io.StringIO(text)))
    if not rows:
        return []
    cols = {c.lower().strip(): c for c in rows[0]}

    def pick(*names):
        for n in names:
            if n in cols:
                return cols[n]
        raise LogError(f"CSV needs a column named one of {names}; found {list(rows[0])}")

    ct = pick("timecreated", "date and time", "logged", "timegenerated", "time")
    ci = pick("id", "eventid", "event id")
    out = []
    for r in rows:
        try:
            eid = int(r[ci])
        except (TypeError, ValueError):
            continue
        out.append(_make_event(parse_time(r[ct], local_offset_hours), eid, " ".join(str(v) for v in r.values() if v)))
    return out


def load_events(path, local_offset_hours=0.0):
    with open(path, "rb") as f:
        text = decode_text(f.read())
    head = text.lstrip("\ufeff \r\n\t")[:1]
    events = parse_xml(text) if head == "<" else parse_csv(text, local_offset_hours)
    events.sort(key=lambda e: e.time)
    return events


def analyze(events, remove_code=27, merge_seconds=10):
    """Group events per USB storage device and build connect/disconnect sessions."""
    by_dev = {}
    for e in events:
        if e.device:
            by_dev.setdefault(e.device["serial"], []).append(e)
    devices = []
    for serial, evs in by_dev.items():
        d = dict(evs[0].device)
        connects = []
        for e in evs:
            if e.event_id == CONNECT_ID and (not connects or (e.time - connects[-1]).total_seconds() > merge_seconds):
                connects.append(e.time)
        sessions = []
        for i, c in enumerate(connects):
            nxt = connects[i + 1] if i + 1 < len(connects) else None
            window = [e for e in evs if e.time > c and (nxt is None or e.time < nxt) and e.event_id in PNP_IDS]
            rem = next((e for e in window if e.op and e.op[0] == remove_code), None)
            if rem:
                end, how = rem.time, f"removal operation ({remove_code}, {rem.op[1]}) in event {rem.event_id}"
            elif window:
                end, how = window[-1].time, "estimated: last Pnp event before the next connection"
            else:
                end, how = None, "no disconnect event found"
            sessions.append({"connected_utc": c, "disconnected_utc": end, "end_method": how,
                             "duration_s": (end - c).total_seconds() if end else None})
        d.update({"serial": serial, "first_seen_utc": evs[0].time, "last_seen_utc": evs[-1].time,
                  "events": len(evs), "sessions": sessions,
                  "orphan_removal": not connects and any(e.op and e.op[0] == remove_code for e in evs)})
        devices.append(d)
    devices.sort(key=lambda d: d["first_seen_utc"])
    return devices


def analyze_file(path, remove_code=27, local_offset_hours=0.0):
    t0 = time.perf_counter()
    events = load_events(path, local_offset_hours)
    parse_s = time.perf_counter() - t0
    devices = analyze(events, remove_code)
    ids = {}
    for e in events:
        ids[e.event_id] = ids.get(e.event_id, 0) + 1
    return {"file": path, "events": len(events), "event_ids": dict(sorted(ids.items())),
            "usb_storage_events": sum(d["events"] for d in devices), "devices": devices,
            "parse_seconds": round(parse_s, 3),
            "events_per_second": int(len(events) / parse_s) if parse_s > 0 else None}
