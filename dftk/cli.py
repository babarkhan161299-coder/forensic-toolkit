"""Command-line interface. Each module adds its own sub-command here."""
import argparse
import sys

from . import __version__, hashing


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
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as e:
        print(f"Error: file not found: {e.filename}", file=sys.stderr)
        return 2
