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
