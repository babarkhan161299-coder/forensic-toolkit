"""Module 2b - FAT32 file system analysis and deleted-file recovery.

Course basis: File System slides (boot sector / BPB, FAT, clusters, directory
entries, long file names, 0xE5 deletion marker).

Read-only. Never modifies the image.
"""
import math
import struct
import sys
from array import array
from dataclasses import dataclass
from datetime import datetime

from .validate import validate

EOC = 0x0FFFFFF8   # end-of-chain marker (this value and above)
BAD = 0x0FFFFFF7
ATTR_DIR, ATTR_VOLUME, ATTR_LFN = 0x10, 0x08, 0x0F


class FatError(Exception):
    pass


def lfn_checksum(short11):
    s = 0
    for b in short11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def dos_datetime(date, time, fine=0):
    """Decode FAT date/time words. Returns datetime or None if invalid/unset."""
    if date == 0:
        return None
    try:
        return datetime(1980 + (date >> 9), (date >> 5) & 0xF, date & 0x1F,
                        time >> 11, (time >> 5) & 0x3F, min(((time & 0x1F) * 2) + fine // 100, 59))
    except ValueError:
        return None


@dataclass
class DirEntry:
    path: str
    name: str
    short_name: str
    is_dir: bool
    deleted: bool
    size: int
    start_cluster: int
    created: object
    modified: object
    accessed: object
    has_lfn: bool
    name_note: str
    entry_offset: int  # absolute byte offset of the 32-byte short entry in the image

    @property
    def parent(self):
        return self.path.rsplit("/", 1)[0] if "/" in self.path else ""


@dataclass
class Recovered:
    entry: DirEntry
    data: bytes
    status: str       # ACTIVE / RECOVERABLE / PARTIAL / OVERWRITTEN / EMPTY / INVALID / BROKEN-CHAIN
    note: str
    clusters: list
    content: tuple    # (valid|corrupt|unchecked, reason)


class Fat32:
    def __init__(self, path, offset=0):
        self.path = path
        self.offset = offset
        self.f = open(path, "rb")
        try:
            self._parse_boot()
            self._load_fat()
        except Exception:
            self.f.close()
            raise

    def close(self):
        self.f.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    # ---- low level -------------------------------------------------------
    def _read(self, pos, n):
        self.f.seek(self.offset + pos)
        data = self.f.read(n)
        if len(data) < n:
            raise FatError(f"read beyond end of image (offset {pos}, wanted {n}, got {len(data)})")
        return data

    def _parse_boot(self):
        try:
            bs = self._read(0, 512)
        except FatError:
            raise FatError("image too small to contain a boot sector")
        if bs[510:512] != b"\x55\xaa":
            raise FatError("boot sector signature 0x55AA missing - not a FAT volume at this offset")
        bps, spc, reserved, nfats, root_ent, tot16, media, fat16 = struct.unpack_from("<HBHBHHBH", bs, 11)
        tot32, fat32sz = struct.unpack_from("<II", bs, 32)[0], struct.unpack_from("<I", bs, 36)[0]
        root_cluster = struct.unpack_from("<I", bs, 44)[0]
        if bps not in (512, 1024, 2048, 4096):
            raise FatError(f"invalid bytes per sector: {bps}")
        if spc == 0 or spc & (spc - 1):
            raise FatError(f"invalid sectors per cluster: {spc}")
        if reserved == 0 or nfats == 0:
            raise FatError("invalid BPB (reserved sectors or FAT count is zero)")
        if fat16 != 0 or root_ent != 0 or fat32sz == 0:
            raise FatError("not FAT32 (looks like FAT12/FAT16 or another file system)")
        if root_cluster < 2:
            raise FatError(f"invalid root cluster {root_cluster}")
        self.bps, self.spc, self.reserved, self.nfats = bps, spc, reserved, nfats
        self.fat_size = fat32sz
        self.total_sectors = tot32 or tot16
        self.root_cluster = root_cluster
        self.serial = struct.unpack_from("<I", bs, 67)[0]
        self.label = bs[71:82].decode("cp437", "replace").rstrip()
        self.fs_type = bs[82:90].decode("ascii", "replace").rstrip()
        self.cluster_size = bps * spc
        self.fat_start = reserved * bps
        self.data_start = (reserved + nfats * fat32sz) * bps
        data_sectors = self.total_sectors - reserved - nfats * fat32sz
        self.cluster_count = data_sectors // spc
        self.max_cluster = self.cluster_count + 1
        self.warnings = []
        if (self.cluster_count + 2) * 4 > fat32sz * bps:
            self.warnings.append("FAT is smaller than the cluster count requires (damaged BPB?)")
        if self.cluster_count < 65525:
            self.warnings.append("cluster count < 65525: by Microsoft's rule this is FAT16-sized")

    def _load_fat(self):
        raw = self._read(self.fat_start, self.fat_size * self.bps)
        self.fat = array("I")
        self.fat.frombytes(raw[: len(raw) // 4 * 4])
        if sys.byteorder == "big":
            self.fat.byteswap()
        self.fat_copies_match = None
        if self.nfats > 1:
            try:
                raw2 = self._read(self.fat_start + self.fat_size * self.bps, self.fat_size * self.bps)
                self.fat_copies_match = raw2 == raw
            except FatError:
                self.fat_copies_match = False
            if self.fat_copies_match is False:
                self.warnings.append("FAT1 and FAT2 differ (inconsistent file system or tampering)")

    def fat_entry(self, c):
        if c < 0 or c >= len(self.fat):
            return BAD
        return self.fat[c] & 0x0FFFFFFF

    def cluster_offset(self, c):
        return self.data_start + (c - 2) * self.cluster_size

    def read_cluster(self, c):
        return self._read(self.cluster_offset(c), self.cluster_size)

    def chain(self, start, limit=1 << 22):
        """Follow the FAT chain. Returns (clusters, complete)."""
        out, seen, c, complete = [], set(), start, False
        while len(out) < limit:
            if c < 2 or c > self.max_cluster or c in seen:
                break
            seen.add(c)
            out.append(c)
            nxt = self.fat_entry(c)
            if nxt >= EOC:
                complete = True
                break
            if nxt in (0, 1, BAD):
                break
            c = nxt
        return out, complete

    # ---- info ------------------------------------------------------------
    def info(self):
        free = sum(1 for c in range(2, self.max_cluster + 1) if self.fat_entry(c) == 0)
        return {
            "label": self.label, "serial": f"{self.serial:08X}", "fs_type": self.fs_type,
            "bytes_per_sector": self.bps, "sectors_per_cluster": self.spc,
            "cluster_size": self.cluster_size, "reserved_sectors": self.reserved,
            "fats": self.nfats, "sectors_per_fat": self.fat_size,
            "total_sectors": self.total_sectors, "cluster_count": self.cluster_count,
            "root_cluster": self.root_cluster, "free_clusters": free,
            "fat_copies_match": self.fat_copies_match, "warnings": list(self.warnings),
        }

    # ---- directory walking ----------------------------------------------
    def entries(self, include_deleted=True):
        return list(self.walk(include_deleted))

    def walk(self, include_deleted=True):
        yield from self._walk_dir(self.root_cluster, "", 0, set(), include_deleted)

    def _walk_dir(self, cluster, prefix, depth, visited, include_deleted):
        if depth > 32 or cluster in visited:
            return
        visited.add(cluster)
        clusters, _ = self.chain(cluster)
        raw = b"".join(self.read_cluster(c) for c in clusters)
        lfn = []
        for i in range(0, len(raw) - 31, 32):
            e = raw[i:i + 32]
            if e[0] == 0x00:
                break  # end of directory
            attr = e[11]
            if (attr & 0x3F) == ATTR_LFN:
                lfn.append(e)
                continue
            parts, lfn = lfn, []
            if (attr & ATTR_VOLUME) and not (attr & ATTR_DIR):
                continue
            if e[0] == 0x2E:
                continue  # '.' and '..'
            deleted = e[0] == 0xE5
            if deleted and not include_deleted:
                continue
            entry = self._make_entry(e, parts, deleted, prefix,
                                     self.offset + self.cluster_offset(clusters[i // self.cluster_size])
                                     + i % self.cluster_size)
            yield entry
            if entry.is_dir and not entry.deleted and entry.start_cluster >= 2:
                yield from self._walk_dir(entry.start_cluster, entry.path, depth + 1, visited, include_deleted)

    @staticmethod
    def _decode_short(raw11, ntres, first=None):
        b = bytearray(raw11)
        if b[0] == 0x05:
            b[0] = 0xE5
        if first is not None:
            b[0] = first
        base = bytes(b[:8]).decode("cp437", "replace").rstrip(" ")
        ext = bytes(b[8:11]).decode("cp437", "replace").rstrip(" ")
        if ntres & 0x08:
            base = base.lower()
        if ntres & 0x10:
            ext = ext.lower()
        return base + ("." + ext if ext else "")

    def _make_entry(self, e, lfn_parts, deleted, prefix, entry_offset):
        raw11, attr, ntres = e[0:11], e[11], e[12]
        fine = e[13]
        crt_t, crt_d, acc_d, hi, wrt_t, wrt_d, lo, size = struct.unpack_from("<HHHHHHHI", e, 14)
        start = (hi << 16) | lo
        name, note, has_lfn, short_first = None, "", False, None
        long_name = None
        if lfn_parts:
            sums = {p[13] for p in lfn_parts}
            data = b"".join(p[1:11] + p[14:26] + p[28:32] for p in reversed(lfn_parts))
            text = data.decode("utf-16le", "replace")
            if "\x00" in text:
                text = text[:text.index("\x00")]
            if len(sums) == 1:
                target = sums.pop()
                if not deleted:
                    if lfn_checksum(raw11) == target:
                        long_name = text
                else:
                    # first byte of the short name was overwritten by 0xE5: brute-force it from the checksum
                    for c in range(0x20, 0x7F):
                        if lfn_checksum(bytes([c]) + raw11[1:]) == target:
                            long_name, short_first = text, c
                            note = "name restored from long-file-name entries"
                            break
        has_lfn = long_name is not None
        if deleted and short_first is None:
            short_first = ord("_")
            if not has_lfn:
                note = "first character of name lost (shown as _)"
        short = self._decode_short(raw11, ntres, short_first if deleted else None)
        name = long_name if long_name else short
        return DirEntry(
            path=(prefix + "/" + name) if prefix else name,
            name=name, short_name=short, is_dir=bool(attr & ATTR_DIR), deleted=deleted,
            size=size, start_cluster=start,
            created=dos_datetime(crt_d, crt_t, fine), modified=dos_datetime(wrt_d, wrt_t),
            accessed=dos_datetime(acc_d, 0), has_lfn=has_lfn, name_note=note,
            entry_offset=entry_offset)

    # ---- extraction / recovery --------------------------------------------
    def recover(self, entry):
        """Extract an active file via its FAT chain, or recover a deleted one.

        Deleted files: Windows zeroes the FAT chain on deletion, so the cluster list is
        lost. We assume the file was stored contiguously from its first cluster and check
        which of those clusters are still unallocated.
        """
        cs = self.cluster_size
        need = math.ceil(entry.size / cs)
        if entry.size == 0:
            return Recovered(entry, b"", "EMPTY", "zero-length file", [], validate(entry.name, b""))
        if not entry.deleted:
            clusters, complete = self.chain(entry.start_cluster)
            data = b"".join(self.read_cluster(c) for c in clusters)[:entry.size]
            if not complete or len(clusters) < need:
                status, note = "BROKEN-CHAIN", f"FAT chain has {len(clusters)} of {need} clusters"
            else:
                status, note = "ACTIVE", f"{len(clusters)} clusters via FAT chain"
            return Recovered(entry, data, status, note, clusters, validate(entry.name, data))
        s = entry.start_cluster
        if s < 2 or s + need - 1 > self.max_cluster:
            return Recovered(entry, b"", "INVALID", "start cluster / size outside the volume", [],
                             ("unchecked", "no data"))
        clusters = list(range(s, s + need))
        free = sum(1 for c in clusters if self.fat_entry(c) == 0)
        data = b"".join(self.read_cluster(c) for c in clusters)[:entry.size]
        if free == need:
            status, note = "RECOVERABLE", f"all {need} clusters unallocated (assumes contiguous storage)"
        elif free == 0:
            status, note = "OVERWRITTEN", f"all {need} clusters reallocated to other files"
        else:
            status, note = "PARTIAL", f"{need - free} of {need} clusters reallocated to other files"
        return Recovered(entry, data, status, note, clusters, validate(entry.name, data))
