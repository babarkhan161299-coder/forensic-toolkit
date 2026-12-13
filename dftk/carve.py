"""Module 3 - File carving: header/footer carving + Bi-fragmentation Gap Carving (BGC).

Course basis: File Carving slides.
  * Header/footer carving: find a file's start by its signature, find its end by footer /
    internal structure (works for contiguous files, needs no file-system metadata).
  * BGC (Garfinkel): a file split into two fragments with a gap between them.
      Step 1  gap carving    - for gap size G = 1..max_gap and every split point, remove G
                               clusters between header cluster and footer cluster and
                               re-assemble the rest as a candidate file.
      Step 2  object validation - accept the first candidate that is a valid file.

Supported types: JPEG (rigorous entropy decoder), PNG (chunk CRCs), ZIP (CRC of members),
PDF (xref table), BMP (size field, contiguous only).
"""
import hashlib
import mmap
import os
import re
import struct
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from io import BytesIO

from . import jpegcheck


# ---------------------------------------------------------------------------------
# File-type handlers
# ---------------------------------------------------------------------------------
class Handler:
    name = "?"
    ext = "bin"
    slack = 0           # allowed bytes between validated end and candidate end
    reject_constant = False   # compressed formats never contain a whole cluster of one repeated byte

    def matches(self, head):          # first bytes of a cluster
        raise NotImplementedError

    def ends(self, stream):           # possible footer end offsets, ascending
        return []

    def validate(self, buf):          # -> end offset or None (strict, full)
        raise NotImplementedError

    def contiguous(self, stream):
        """Try to find a complete valid file at offset 0 of `stream`. Returns end or None."""
        for e in self.ends(stream):
            end = self.validate(stream[:e])
            if end is not None and 0 <= e - end <= self.slack:
                return end
        return None

    def session(self, stream):        # optional accelerated BGC session
        return None


class JpegHandler(Handler):
    name, ext = "JPEG", "jpg"
    reject_constant = True

    def matches(self, head):
        return head[:3] == b"\xff\xd8\xff"

    def ends(self, stream):
        out, p = [], stream.find(b"\xff\xd9")
        while p != -1:
            out.append(p + 2)
            p = stream.find(b"\xff\xd9", p + 2)
        return out

    def validate(self, buf):
        return jpegcheck.validate_full(buf)

    def contiguous(self, stream):
        try:
            s = jpegcheck.Session(stream)
        except jpegcheck.Unsupported:
            return super().contiguous(stream)
        return s.end if s.ok else None

    def session(self, stream):
        try:
            return jpegcheck.Session(stream)
        except jpegcheck.Unsupported:
            return None


class PngHandler(Handler):
    name, ext = "PNG", "png"
    reject_constant = True
    SIG = b"\x89PNG\r\n\x1a\n"
    IEND = b"IEND\xaeB`\x82"

    def matches(self, head):
        return head[:8] == self.SIG

    def ends(self, stream):
        out, p = [], stream.find(self.IEND)
        while p != -1:
            out.append(p + 8)
            p = stream.find(self.IEND, p + 8)
        return out

    def validate(self, buf):
        if buf[:8] != self.SIG:
            return None
        pos, n, seen_ihdr = 8, len(buf), False
        while pos + 12 <= n:
            length = struct.unpack_from(">I", buf, pos)[0]
            ctype = buf[pos + 4:pos + 8]
            if length > 0x7FFFFFFF or pos + 12 + length > n:
                return None
            if zlib.crc32(buf[pos + 4:pos + 8 + length]) & 0xFFFFFFFF != struct.unpack_from(">I", buf, pos + 8 + length)[0]:
                return None
            if pos == 8 and ctype != b"IHDR":
                return None
            pos += 12 + length
            if ctype == b"IEND":
                return pos
        return None


class ZipHandler(Handler):
    name, ext = "ZIP", "zip"

    def matches(self, head):
        return head[:4] == b"PK\x03\x04"

    def ends(self, stream):
        out, p = [], stream.find(b"PK\x05\x06")
        while p != -1:
            if p + 22 <= len(stream):
                clen = struct.unpack_from("<H", stream, p + 20)[0]
                out.append(p + 22 + clen)
            p = stream.find(b"PK\x05\x06", p + 4)
        return out

    def validate(self, buf):
        p = buf.rfind(b"PK\x05\x06")
        if p < 0 or p + 22 > len(buf):
            return None
        end = p + 22 + struct.unpack_from("<H", buf, p + 20)[0]
        if end > len(buf):
            return None
        try:
            with zipfile.ZipFile(BytesIO(buf[:end])) as z:
                if z.testzip() is not None or not z.namelist():
                    return None
        except Exception:
            return None
        return end


class PdfHandler(Handler):
    """PDF: header, %%EOF, startxref -> xref table -> every object, and every stream is checked
    (FlateDecode streams must inflate with a valid Adler-32; plain streams must be printable text)."""
    name, ext = "PDF", "pdf"
    slack = 2

    def matches(self, head):
        return head[:5] == b"%PDF-"

    def ends(self, stream):
        out, p = [], stream.find(b"%%EOF")
        while p != -1:
            e = p + 5
            if stream[e:e + 2] == b"\r\n":
                e += 2
            elif stream[e:e + 1] in (b"\n", b"\r"):
                e += 1
            out.append(e)
            p = stream.find(b"%%EOF", p + 5)
        return out

    @staticmethod
    def _check_object(buf, off):
        m = re.match(rb"\d+ \d+ obj", buf[off:off + 24])
        if not m:
            return False
        end = buf.find(b"endobj", off)
        if end < 0:
            return False
        body = buf[off:end]
        sp = body.find(b"stream")
        if sp < 0:
            return True
        dic = body[:sp]
        lm = re.search(rb"/Length\s+(\d+)(?!\s+\d+\s+R)", dic)
        start = off + sp + 6
        if buf[start:start + 2] == b"\r\n":
            start += 2
        elif buf[start:start + 1] == b"\n":
            start += 1
        if lm is None:
            return True
        length = int(lm.group(1))
        data = buf[start:start + length]
        if len(data) != length or not buf[start + length:start + length + 12].lstrip().startswith(b"endstream"):
            return False
        if b"/FlateDecode" in dic:
            try:
                zlib.decompress(data)
            except zlib.error:
                return False
        elif b"/Filter" not in dic and data:
            if b"\x00" in data:
                return False
            printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
            return printable / len(data) >= 0.995
        return True

    def validate(self, buf):
        if buf[:5] != b"%PDF-":
            return None
        e = buf.rfind(b"%%EOF")
        s = buf.rfind(b"startxref", 0, e if e >= 0 else len(buf))
        if e < 0 or s < 0:
            return None
        m = re.match(rb"startxref\s+(\d+)", buf[s:s + 40])
        if not m:
            return None
        off = int(m.group(1))
        if off >= s:
            return None
        if buf[off:off + 4] == b"xref":
            hdr = re.match(rb"xref\s+(\d+)\s+(\d+)\s*", buf[off:off + 40])
            if not hdr:
                return None
            count = int(hdr.group(2))
            p = off + hdr.end()
            for i in range(count):
                ent = re.match(rb"(\d{10}) (\d{5}) ([nf])", buf[p:p + 20])
                if not ent:
                    return None
                if ent.group(3) == b"n" and not self._check_object(buf, int(ent.group(1))):
                    return None
                p += 20
        else:
            if not re.match(rb"\d+ \d+ obj", buf[off:off + 24]) or b"/XRef" not in buf[off:off + 400]:
                return None
        end = e + 5
        if buf[end:end + 2] == b"\r\n":
            end += 2
        elif buf[end:end + 1] in (b"\n", b"\r"):
            end += 1
        return end


class BmpHandler(Handler):
    name, ext = "BMP", "bmp"

    def matches(self, head):
        if len(head) < 30 or head[:2] != b"BM" or head[6:10] != b"\0\0\0\0":
            return False
        size = struct.unpack_from("<I", head, 2)[0]
        off = struct.unpack_from("<I", head, 10)[0]
        dib = struct.unpack_from("<I", head, 14)[0]
        if dib not in (12, 40, 52, 56, 108, 124) or not (14 + dib <= off < size):
            return False
        if dib >= 40:
            w, h = struct.unpack_from("<ii", head, 18)
            return 0 < w < 30000 and 0 < abs(h) < 30000
        return True

    def contiguous(self, stream):
        size = struct.unpack_from("<I", stream, 2)[0]
        return size if size <= len(stream) else None

    def validate(self, buf):
        return None  # no footer, so no gap carving for BMP


HANDLERS = {h.name.lower(): h for h in (JpegHandler(), PngHandler(), ZipHandler(), PdfHandler(), BmpHandler())}


# ---------------------------------------------------------------------------------
# BGC
# ---------------------------------------------------------------------------------
def bgc(handler, stream, cs, max_gap, max_footers=8, session=None):
    """Bi-fragmentation gap carving on `stream` (bytes starting at the header cluster).

    Returns dict(data, base_clusters, gap, tested) or dict(tested=n) on failure.
    Cluster index 0 is the header cluster. Candidate = first i clusters + clusters from
    i+G up to the footer; G = gap size in clusters.
    """
    tested = 0
    # plausibility filter: zero-filled / constant clusters (typical gap content) decode as "valid"
    # compressed data, so a candidate that keeps one of them is never accepted
    bad_prefix = [0]
    if handler.reject_constant:
        for b in range(0, len(stream), cs):
            c = stream[b:b + cs]
            bad_prefix.append(bad_prefix[-1] + (1 if len(c) > 1 and c.count(c[:1]) == len(c) else 0))
    bad_in = lambda a, b: bad_prefix and len(bad_prefix) > 1 and (bad_prefix[min(b + 1, len(bad_prefix) - 1)] - bad_prefix[a]) > 0
    for fe in handler.ends(stream)[:max_footers]:
        f_block = (fe - 1) // cs
        if f_block < 2:
            continue
        i_max = f_block - 1
        if session is not None and session.fail_pos is not None:
            i_max = min(i_max, (session.fail_pos + 2048) // cs + 1)  # break point cannot lie beyond the decode failure
        for G in range(1, max_gap + 1):
            for i in range(1, i_max + 1):
                s2 = i + G
                if s2 > f_block:
                    break
                if handler.reject_constant and (bad_in(0, i - 1) or bad_in(s2, f_block)):
                    continue
                cand = stream[:i * cs] + stream[s2 * cs:fe]
                tested += 1
                if session is not None:
                    end = session.resume(cand, i * cs)
                else:
                    end = handler.validate(cand)
                if end is not None and 0 <= len(cand) - end <= handler.slack:
                    return {"data": cand[:end], "base_clusters": i, "gap": G, "second_start": s2,
                            "footer_block": f_block, "tested": tested}
    return {"tested": tested}


# ---------------------------------------------------------------------------------
# Carver
# ---------------------------------------------------------------------------------
@dataclass
class Carved:
    type: str
    ext: str
    start_cluster: int
    size: int
    method: str                   # contiguous | bgc
    sha256: str
    clusters: list = field(default_factory=list)   # (first, count) runs
    gap: int = 0
    candidates: int = 0
    seconds: float = 0.0
    data: bytes = b""


class Carver:
    def __init__(self, path, offset=0, cluster_size=512, max_gap=64, types=None,
                 use_bgc=True, max_file_clusters=2048):
        self.path, self.offset, self.cs = path, offset, cluster_size
        self.max_gap, self.use_bgc, self.max_file_clusters = max_gap, use_bgc, max_file_clusters
        self.handlers = [HANDLERS[t] for t in (types or HANDLERS)]
        self.stats = {"headers": 0, "contiguous": 0, "bgc": 0, "failed": 0, "candidates": 0}

    def carve(self):
        size = os.path.getsize(self.path)
        total = (size - self.offset) // self.cs
        results, claimed = [], set()
        with open(self.path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            read = lambda k, n: mm[self.offset + k * self.cs: self.offset + (k + n) * self.cs]
            for k in range(total):
                if k in claimed:
                    continue
                head = read(k, 1)[:64]
                for h in self.handlers:
                    if not h.matches(head):
                        continue
                    self.stats["headers"] += 1
                    r = self._carve_one(h, k, min(self.max_file_clusters, total - k), read)
                    if r is None:
                        self.stats["failed"] += 1
                        continue
                    for a, c in r.clusters:
                        claimed.update(range(a, a + c))
                    results.append(r)
                    self.stats[r.method] += 1
                    break
        return results

    def _carve_one(self, h, k, limit, read):
        t0 = time.perf_counter()
        stream = read(k, limit)
        end = h.contiguous(stream)
        if end is not None:
            data = stream[:end]
            n = -(-end // self.cs)
            return Carved(h.name, h.ext, k, end, "contiguous", hashlib.sha256(data).hexdigest(),
                          [(k, n)], 0, 0, time.perf_counter() - t0, data)
        if not self.use_bgc:
            return None
        sess = h.session(stream)
        res = bgc(h, stream, self.cs, self.max_gap, session=sess)
        self.stats["candidates"] += res["tested"]
        if "data" not in res:
            return None
        i, s2, fb = res["base_clusters"], res["second_start"], res["footer_block"]
        runs = [(k, i), (k + s2, fb - s2 + 1)]
        data = res["data"]
        return Carved(h.name, h.ext, k, len(data), "bgc", hashlib.sha256(data).hexdigest(),
                      runs, res["gap"], res["tested"], time.perf_counter() - t0, data)
