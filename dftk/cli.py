"""Command-line interface. Each module adds its own sub-command here."""
import argparse
import sys

import hashlib
import json
import os
import re
import time

from . import __version__, hashing, partitions
from .fat32 import Fat32, FatError
from . import evaluation, testimage
from .carve import Carver, HANDLERS


def cmd_hash(args):
    info = hashing.hash_file(args.file)
    print(f"File   : {args.file}")
    print(f"Size   : {info['size']} bytes")
    print(f"MD5    : {info['md5']}")
    print(f"SHA-1  : {info['sha1']}")
    print(f"SHA-256: {info['sha256']}")
    print(f"Speed  : {info['mb_per_s']} MB/s ({info['seconds']} s)")
    if args.verify:
        ok, actual = hashing.verify_file(args.file, args.verify)
        print("VERIFY :", "MATCH" if ok else "MISMATCH - file differs from expected hash")
        return 0 if ok else 1
    if args.compare:
        ok, a, b = hashing.compare_files(args.file, args.compare)
        print(f"Other  : {args.compare}")
        print("COMPARE:", "IDENTICAL content (SHA-256 equal)" if ok else "DIFFERENT content")
        return 0 if ok else 1
    if args.record:
        rec = hashing.evidence_record(args.file, args.case, args.examiner, args.note)
        hashing.save_record(rec, args.record)
        print(f"Evidence record appended to {args.record}")
    return 0


def _fmt_dt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "-"


def cmd_mkimage(args):
    t = testimage.make_demo_image(args.out, args.scheme)
    print(f"Created {args.out} ({os.path.getsize(args.out)} bytes, {args.scheme.upper()}) and {args.out}.truth.json")
    n_del = sum(1 for f in t["files"] if f["state"] == "deleted")
    print(f"Ground truth: {len(t['files'])} files, {n_del} of them deleted")
    return 0


def cmd_parts(args):
    info = partitions.parse_partitions(args.image)
    print(f"Image size : {info['image_size']} bytes")
    print(f"Scheme     : {info['scheme']}")
    for k in ("disk_guid", "gpt_header_crc_ok", "gpt_entries_crc_ok", "gpt_backup_present"):
        if k in info:
            print(f"{k:11s}: {info[k]}")
    print(f"{'#':>2} {'Start LBA':>10} {'Sectors':>10} {'Size MB':>8}  Type")
    for p in info["partitions"]:
        extra = f"  name={p['name']}" if p.get("name") else ""
        boot = "  [bootable]" if p.get("bootable") else ""
        print(f"{p['index']:>2} {p['start_lba']:>10} {p['sectors']:>10} {p['size_bytes']/1048576:>8.1f}  {p['type_name']}{extra}{boot}")
    for w in info["warnings"]:
        print("WARNING:", w)
    return 0


def _open_fat(args):
    off, part = partitions.find_fat32(args.image, args.partition)
    if off is None:
        raise FatError("no FAT32 volume found (try --partition N, or check the image with 'parts')")
    return Fat32(args.image, off), part


def cmd_fat_info(args):
    fs, part = _open_fat(args)
    with fs:
        for k, v in fs.info().items():
            print(f"{k:22s}: {v}")
    return 0


def cmd_fat_ls(args):
    fs, _ = _open_fat(args)
    with fs:
        t0 = time.perf_counter()
        ents = fs.entries(include_deleted=True)
        dt = time.perf_counter() - t0
        print(f"{'STATE':7s} {'SIZE':>9s} {'MODIFIED':19s} {'CLUSTER':>7s}  PATH")
        shown = 0
        for e in ents:
            if args.deleted_only and not e.deleted:
                continue
            shown += 1
            kind = "DEL" if e.deleted else "ok"
            if e.is_dir:
                kind += "/dir"
            print(f"{kind:7s} {e.size:>9d} {_fmt_dt(e.modified):19s} {e.start_cluster:>7d}  {e.path}"
                  + (f"   <{e.name_note}>" if e.name_note else ""))
        nd = sum(1 for e in ents if e.deleted)
        print(f"\n{len(ents)} entries ({nd} deleted), listed {shown}, scan time {dt*1000:.1f} ms")
    return 0


def cmd_fat_recover(args):
    fs, _ = _open_fat(args)
    os.makedirs(args.out, exist_ok=True)
    with fs:
        t0 = time.perf_counter()
        results = []
        for e in fs.entries(include_deleted=True):
            if e.is_dir or (not args.all and not e.deleted):
                continue
            results.append(fs.recover(e))
        dt = time.perf_counter() - t0
        total = 0
        print(f"{'STATUS':12s} {'CONTENT':9s} {'SIZE':>8s} {'SHA-256 (first 16)':18s} FILE")
        for r in results:
            if not r.data:
                print(f"{r.status:12s} {'-':9s} {0:>8d} {'-':18s} {r.entry.path}  [{r.note}]")
                continue
            flat = re.sub(r"[^A-Za-z0-9._-]", "_", r.entry.path.replace("/", "__"))
            out = os.path.join(args.out, f"c{r.entry.start_cluster}_{flat}")
            with open(out, "wb") as f:
                f.write(r.data)
            total += len(r.data)
            h = hashlib.sha256(r.data).hexdigest()[:16]
            print(f"{r.status:12s} {r.content[0]:9s} {len(r.data):>8d} {h:18s} {r.entry.path}  [{r.note}; {r.content[1]}]")
        mb = total / 1048576
        print(f"\nRecovered {len(results)} files ({mb:.2f} MB) in {dt*1000:.1f} ms -> {args.out}")
        if args.truth:
            rows, s = evaluation.evaluate(args.truth, results)
            print("\nGround-truth evaluation (deleted files):")
            print(f"{'SCENARIO':28s} {'TOOL STATUS':12s} {'CONTENT':9s} EXACT  FILE")
            for r in rows:
                print(f"{r['scenario']:28s} {r['status']:12s} {r['content']:9s} {'YES' if r['exact'] else 'NO ':5s}  {r['path']}")
            print(json.dumps(s, indent=2))
    return 0


def cmd_mkraw(args):
    t = testimage.make_raw_image(args.out)
    print(f"Created {args.out} ({os.path.getsize(args.out)} bytes) and {args.out}.truth.json")
    print(f"Ground truth: {len(t['files'])} embedded files (contiguous, bi-fragmented, nested, decoy)")
    return 0


def cmd_carve(args):
    offset, cs = args.offset, args.cluster_size
    if args.fat:
        fs, _ = _open_fat(args)
        offset, cs = fs.offset + fs.data_start, fs.cluster_size
        fs.close()
    types = [t.strip().lower() for t in args.types.split(",")] if args.types else None
    for t in types or []:
        if t not in HANDLERS:
            raise FatError(f"unknown type '{t}' (choose from {', '.join(HANDLERS)})")
    carver = Carver(args.image, offset, cs, args.max_gap, types, use_bgc=not args.no_bgc)
    t0 = time.perf_counter()
    results = carver.carve()
    dt = time.perf_counter() - t0
    os.makedirs(args.out, exist_ok=True)
    scanned = (os.path.getsize(args.image) - offset) / 1048576
    print(f"Cluster size {cs}, data offset {offset}, BGC {'OFF' if args.no_bgc else 'ON'} (max gap {args.max_gap})")
    print(f"{'#':>3} {'TYPE':5s} {'CLUSTER':>7s} {'SIZE':>8s} {'METHOD':10s} {'GAP':>4s} {'CANDIDATES':>10s} {'TIME':>7s}  SHA-256")
    for i, r in enumerate(results, 1):
        name = f"{i:03d}_{r.type.lower()}_c{r.start_cluster}.{r.ext}"
        with open(os.path.join(args.out, name), "wb") as f:
            f.write(r.data)
        print(f"{i:>3} {r.type:5s} {r.start_cluster:>7d} {r.size:>8d} {r.method:10s} {r.gap:>4d} {r.candidates:>10d} {r.seconds:>6.2f}s  {r.sha256[:16]}")
    st = carver.stats
    print(f"\nHeaders found: {st['headers']}, carved: {len(results)} "
          f"(contiguous {st['contiguous']}, BGC {st['bgc']}), not recoverable: {st['failed']}")
    print(f"BGC candidates tested: {st['candidates']}, total time {dt:.2f} s, scanned {scanned:.1f} MB ({scanned/dt:.1f} MB/s)")
    print(f"Files written to {args.out}")
    if args.truth:
        rows, s = evaluation.evaluate_carving(args.truth, results)
        print("\nGround-truth evaluation:")
        print(f"{'FILE':22s} {'SCENARIO':28s} {'RECOVERED':9s} METHOD")
        for r in rows:
            print(f"{r['path']:22s} {r['scenario']:28s} {'YES' if r['recovered'] else 'NO':9s} {r['method']}"
                  + (f" (gap {r['gap']})" if r['gap'] else ""))
        print(json.dumps(s, indent=2))
    return 0


def _print_forgery(r):
    h = r["header"]
    print(f"\n=== {r['file']} ({h['size'][0]}x{h['size'][1]}) ===")
    print(f"JPEG header : quality ~{h.get('estimated_quality')}, tables {h.get('quantization_tables')}, EXIF tags {len(h['exif_tags'])}, thumbnail {h['exif_thumbnail']}")
    for lvl, msg in h["findings"]:
        print(f"   [{lvl.upper():4s}] {msg}")
    g = r["ghost"]
    dips = ", ".join(f"q{q}({d})" for q, d in g["dips"][:4]) or "none"
    print(f"Compression : earlier-save quality dips: {dips}  ({g['seconds']} s)")
    if g["detected"]:
        b = g["best"]
        print(f"   [FOUND] anomalous region bbox {b['bbox']}, {b['blocks']} blocks, contrast {b['contrast']}x at q{b['quality']}")
    else:
        print("   no region with a different compression history")
    for name, key in (("Copy-move SIFT", "copymove_sift"), ("Copy-move blocks", "copymove_blocks")):
        c = r[key]
        extra = f"{c.get('keypoints', c.get('blocks'))} {'keypoints' if 'keypoints' in c else 'blocks'}"
        print(f"{name:12s}: {'DETECTED' if c['detected'] else 'nothing found'} ({extra}, {c['seconds']} s)")
        for x in c["regions"]:
            detail = (f"{x['inliers']} matches, scale {x['scale']}, rotation {x['rotation_deg']} deg, shift {x['shift_px']}"
                      if "inliers" in x else f"{x['votes']} votes, shift {x['shift_px']}")
            print(f"   [FOUND] region {x['region_a']} <-> {x['region_b']}  ({detail})")
    if "evaluation" in r:
        ev = r["evaluation"]
        print("Ground truth: " + ", ".join(f"{k}={v}" for k, v in ev.items()))
    print(f"VERDICT     : {r['verdict']}   (total {r['seconds']} s)")


def cmd_forgery(args):
    from . import forgery
    os.makedirs(args.out, exist_ok=True)
    report = []
    for path in args.images:
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        r = forgery.analyze(path, reference=args.reference, original=args.original)
        png = forgery.render_overlay(path, r, os.path.join(args.out, "forgery_" + os.path.splitext(os.path.basename(path))[0] + ".png"))
        r.pop("_ghost_mask", None)
        r["overlay"] = png
        _print_forgery(r)
        print(f"Overlay image: {png}")
        report.append(r)
    with open(os.path.join(args.out, "forgery_report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\nJSON report: {os.path.join(args.out, 'forgery_report.json')}")
    return 0


def cmd_forgery_control(args):
    """False-positive control: authentic re-saves of one original must not be reported as forgeries."""
    from PIL import Image
    from . import forgery
    os.makedirs(args.out, exist_ok=True)
    with Image.open(args.original) as f:
        img = f.copy()
    fp = 0
    print(f"{'RE-SAVE':10s} {'GHOST':8s} {'SIFT':8s} {'BLOCKS':8s} VERDICT")
    for q in [int(x) for x in args.qualities.split(",")]:
        p = os.path.join(args.out, f"resave_q{q}.jpg")
        img.save(p, "JPEG", quality=q)
        r = forgery.analyze(p, original=args.original)
        flagged = bool(r["evidence"])
        fp += flagged
        print(f"q{q:<9d} {str(r['ghost']['detected']):8s} {str(r['copymove_sift']['detected']):8s} {str(r['copymove_blocks']['detected']):8s} {r['verdict']}")
    print(f"\nFalse positives: {fp} of {len(args.qualities.split(','))} authentic re-saves")
    return 0


def _fmt_utc(dt, tz=0.0):
    if dt is None:
        return "-"
    out = dt.strftime("%Y-%m-%d %H:%M:%S") + " UTC"
    if tz:
        from datetime import timedelta
        out += f"  ({(dt + timedelta(hours=tz)).strftime('%H:%M:%S')} local, UTC{tz:+g})"
    return out


def cmd_mkusb(args):
    t = testimage.make_usb_case(args.prefix, noise_events=args.noise, tz_hours=args.tz_offset)
    print(f"Created {args.prefix}.img (the suspect's USB stick), {args.prefix}_events.xml ({t['events']} events) and {args.prefix}.truth.json")
    print(f"Suspect device serial {t['suspect_device']}, local time zone UTC{args.tz_offset:+g}")
    return 0


def cmd_usb_log(args):
    from . import usblog
    r = usblog.analyze_file(args.log, args.remove_code, args.log_tz_offset)
    print(f"Log file : {args.log}")
    print(f"Events   : {r['events']} parsed in {r['parse_seconds']} s ({r['events_per_second']} events/s)")
    print("Event IDs: " + ", ".join(f"{k}x{v}" for k, v in r["event_ids"].items()))
    print(f"USB storage devices found: {len(r['devices'])}")
    for d in r["devices"]:
        print(f"\n  {d['vendor']} {d['product']}  rev {d['revision']}  serial {d['serial']}  ({d['events']} events)")
        if d["orphan_removal"]:
            print("     [NOTE] removal event but no connection event: the log starts after the device was plugged in")
        for i, s in enumerate(d["sessions"], 1):
            dur = f"{s['duration_s']:.0f} s" if s["duration_s"] is not None else "unknown"
            print(f"     session {i}: connected {_fmt_utc(s['connected_utc'], args.tz_offset)}")
            print(f"                disconnected {_fmt_utc(s['disconnected_utc'], args.tz_offset)}   duration {dur}   [{s['end_method']}]")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(r, f, indent=2, default=str)
        print(f"\nJSON report: {args.json}")
    return 0


def cmd_timeline(args):
    from datetime import datetime, timedelta, timezone
    from . import timeline, usblog
    fs, _ = _open_fat(args)
    with fs:
        events = timeline.build_timeline(fs, args.tz_offset)
        anomalies = timeline.find_anomalies(fs, args.tz_offset)
    print(f"File system timeline: {len(events)} timestamp events, local time zone assumed UTC{args.tz_offset:+g}")
    if args.csv:
        import csv as _csv
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = _csv.writer(f)
            w.writerow(["time_utc", "time_local", "kind", "path", "size", "deleted"])
            for e in events:
                w.writerow([e["time"].isoformat(), (e["time"] + timedelta(hours=args.tz_offset)).strftime("%Y-%m-%d %H:%M:%S"),
                            e["kind"], e["path"], e["size"], e["deleted"]])
        print(f"Full timeline written to {args.csv}")
    print("\nTimestamp findings:")
    for a in anomalies:
        print(f"  [{a['kind']:22s}] {a['path']}{' (DELETED)' if a['deleted'] else ''}\n      {a['detail']}")
    if not anomalies:
        print("  none")
    sessions, corr = [], []
    if args.usb_log:
        r = usblog.analyze_file(args.usb_log, args.remove_code, 0.0)
        for d in r["devices"]:
            for s in d["sessions"]:
                sessions.append({**s, "vendor": d["vendor"], "product": d["product"], "serial": d["serial"]})
        corr = timeline.correlate(events, sessions, args.tolerance)
        print(f"\nUSB sessions in the log: {len(sessions)}")
        for c in corr:
            print(f"\n  {c['device']}\n    plugged in {_fmt_utc(c['connected_utc'], args.tz_offset)}"
                  f"\n    removed    {_fmt_utc(c['disconnected_utc'], args.tz_offset)}")
            if c["created"] or c["modified"]:
                print(f"    FILES CREATED on this volume while the device was connected ({len(c['created'])}):")
                for p, deleted in c["created"].items():
                    print(f"       {p}{'   <- DELETED later' if deleted else ''}")
                for p in c["modified"]:
                    if p not in c["created"]:
                        print(f"       (modified) {p}")
            else:
                print("    no file activity on this volume during the session")
    else:
        print("\nFirst timeline entries:")
        for e in events[:args.limit]:
            print(f"  {e['time']:%Y-%m-%d %H:%M:%S} UTC  {e['kind'][0].upper()}  {e['path']}{' (DELETED)' if e['deleted'] else ''}")
    if args.truth:
        with open(args.truth, encoding="utf-8") as f:
            truth = json.load(f)
        found = {p.rsplit("/", 1)[-1] for c in corr for p in c["created"]}
        exp = set(truth["expected_created_in_session"])
        copied = {a["path"].rsplit("/", 1)[-1] for a in anomalies if a["kind"] == "copied?"}
        expc = set(truth["expected_copied"])
        pr = lambda f_, e_: (round(len(f_ & e_) / len(f_), 3) if f_ else None, round(len(f_ & e_) / len(e_), 3) if e_ else None)
        print("\nGround-truth evaluation:")
        print(f"  files created during a USB session : found {sorted(found)}  precision/recall = {pr(found, exp)}")
        print(f"  files flagged as copied             : found {sorted(copied)}  precision/recall = {pr(copied, expc)}")
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="dftk", description="Digital Forensics Toolkit")
    p.add_argument("--version", action="version", version=f"dftk {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    h = sub.add_parser("hash", help="hash a file, verify or compare (integrity)")
    h.add_argument("file")
    h.add_argument("--verify", metavar="SHA256", help="expected SHA-256 value")
    h.add_argument("--compare", metavar="OTHER_FILE", help="compare content with another file")
    h.add_argument("--record", metavar="LOG.jsonl", help="append an evidence record to this log")
    h.add_argument("--case", default="CASE-001")
    h.add_argument("--examiner", default="Hussain Babar")
    h.add_argument("--note", default="")
    h.set_defaults(func=cmd_hash)

    m = sub.add_parser("mkimage", help="create a demo FAT32 disk image with ground truth")
    m.add_argument("out")
    m.add_argument("--scheme", choices=("mbr", "gpt"), default="mbr")
    m.set_defaults(func=cmd_mkimage)

    pp = sub.add_parser("parts", help="analyse the partition table (MBR / GPT)")
    pp.add_argument("image")
    pp.set_defaults(func=cmd_parts)

    mr = sub.add_parser("mkraw", help="create a raw test image (no file system) for carving")
    mr.add_argument("out")
    mr.set_defaults(func=cmd_mkraw)

    cv = sub.add_parser("carve", help="file carving (header/footer + BGC for fragmented files)")
    cv.add_argument("image")
    cv.add_argument("--fat", action="store_true", help="take data offset and cluster size from the FAT32 volume")
    cv.add_argument("--partition", type=int, default=None)
    cv.add_argument("--offset", type=int, default=0, help="byte offset where cluster 0 of the data starts")
    cv.add_argument("--cluster-size", type=int, default=512)
    cv.add_argument("--max-gap", type=int, default=64, help="largest gap (in clusters) BGC will try")
    cv.add_argument("--types", help="comma list: " + ",".join(HANDLERS))
    cv.add_argument("--no-bgc", action="store_true", help="plain header/footer carving only")
    cv.add_argument("--out", default="carved_files")
    cv.add_argument("--truth", metavar="TRUTH.json")
    cv.set_defaults(func=cmd_carve)

    fg = sub.add_parser("forgery", help="image forgery detection (copy-move, compression history, JPEG header)")
    fg.add_argument("images", nargs="+")
    fg.add_argument("--original", help="untouched original: compares headers and measures localisation accuracy (IoU)")
    fg.add_argument("--reference", help="reference file for the JPEG header comparison only")
    fg.add_argument("--out", default="forgery_out")
    fg.set_defaults(func=cmd_forgery)

    fc = sub.add_parser("forgery-control", help="false-positive test on authentic re-saves of an original")
    fc.add_argument("original")
    fc.add_argument("--qualities", default="85,95")
    fc.add_argument("--out", default="forgery_control")
    fc.set_defaults(func=cmd_forgery_control)

    mu = sub.add_parser("mkusb", help="create a USB case: USB stick image + Windows event log + ground truth")
    mu.add_argument("prefix")
    mu.add_argument("--noise", type=int, default=2000, help="number of unrelated log events")
    mu.add_argument("--tz-offset", type=float, default=8.0, help="local time zone of the stick (hours from UTC)")
    mu.set_defaults(func=cmd_mkusb)

    ul = sub.add_parser("usb-log", help="USB connect/disconnect sessions from a DriverFrameworks event log (XML/CSV)")
    ul.add_argument("log")
    ul.add_argument("--remove-code", type=int, default=27, help="Pnp operation code that marks a removal (slide: 27)")
    ul.add_argument("--log-tz-offset", type=float, default=0.0, help="time zone of CSV logs without a zone (hours from UTC)")
    ul.add_argument("--tz-offset", type=float, default=0.0, help="also show local times for this zone")
    ul.add_argument("--json")
    ul.set_defaults(func=cmd_usb_log)

    tl = sub.add_parser("timeline", help="MACE timeline of a FAT32 volume, timestamp findings, correlation with USB sessions")
    tl.add_argument("image")
    tl.add_argument("--partition", type=int, default=None)
    tl.add_argument("--usb-log", help="event log (XML/CSV) to correlate with")
    tl.add_argument("--tz-offset", type=float, default=0.0, help="local time zone of the file system (hours from UTC)")
    tl.add_argument("--tolerance", type=int, default=120, help="seconds added around a session")
    tl.add_argument("--remove-code", type=int, default=27)
    tl.add_argument("--csv", help="write the complete timeline as CSV")
    tl.add_argument("--limit", type=int, default=25)
    tl.add_argument("--truth")
    tl.set_defaults(func=cmd_timeline)

    fat = sub.add_parser("fat32", help="FAT32 analysis").add_subparsers(dest="fat_cmd", required=True)
    for name, fn, helptext in (("info", cmd_fat_info, "boot sector / FAT summary"),
                               ("ls", cmd_fat_ls, "list files incl. deleted"),
                               ("recover", cmd_fat_recover, "recover deleted files")):
        x = fat.add_parser(name, help=helptext)
        x.add_argument("image")
        x.add_argument("--partition", type=int, default=None, help="partition number (default: first FAT32)")
        x.set_defaults(func=fn)
        if name == "ls":
            x.add_argument("--deleted-only", action="store_true")
        if name == "recover":
            x.add_argument("--out", default="recovered_files")
            x.add_argument("--all", action="store_true", help="also extract active files")
            x.add_argument("--truth", metavar="TRUTH.json", help="evaluate against ground truth")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as e:
        print(f"Error: file not found: {e.filename}", file=sys.stderr)
        return 2
    except FatError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 3
    except Exception as e:
        if e.__class__.__name__ == "LogError":
            print(f"Error: {e}", file=sys.stderr)
            return 4
        raise
