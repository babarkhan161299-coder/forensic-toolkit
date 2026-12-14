"""Test-data generator: builds a small FAT32 disk image (MBR or GPT) with known
ground truth: active files, deleted files, a partially overwritten deleted file and
fragmented files. Used to *measure* recovery accuracy (performance results).

Course basis: File System slides (MBR/GPT, FAT32 layout, directory entries, LFN).
"""
import hashlib
import io
import json
import math
import struct
import uuid
import zlib
from datetime import datetime

DIR_CLUSTERS = 4  # each directory gets 4 contiguous clusters = 64 entries


def _dos_dt(dt):
    date = ((dt.year - 1980) << 9) | (dt.month << 5) | dt.day
    time = (dt.hour << 11) | (dt.minute << 5) | (dt.second // 2)
    return date, time, (dt.second % 2) * 100


def _checksum(short11):
    s = 0
    for b in short11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def _valid83(name):
    if name != name.upper() or name.count(".") > 1:
        return False
    base, _, ext = name.partition(".")
    bad = set(' "*+,/:;<=>?[\\]|')
    return 1 <= len(base) <= 8 and len(ext) <= 3 and not (set(name) & bad)


class Fat32ImageBuilder:
    def __init__(self, total_sectors=70000, scheme="mbr", part_start=2048, label="DFTKTEST"):
        self.bps, self.spc, self.reserved = 512, 1, 32
        self.cs = self.bps * self.spc
        self.total, self.scheme, self.part_start = total_sectors, scheme, part_start
        self.label = label
        gpt_tail = 34 if scheme == "gpt" else 0
        self.part_sectors = total_sectors - part_start - gpt_tail
        upper = (self.part_sectors - self.reserved) // self.spc
        self.fat_sectors = math.ceil((upper + 2) * 4 / self.bps)
        data_sectors = self.part_sectors - self.reserved - 2 * self.fat_sectors
        self.cluster_count = data_sectors // self.spc
        self.max_cluster = self.cluster_count + 1
        self.img = bytearray(total_sectors * self.bps)
        self.fat = [0] * (self.cluster_count + 2)
        self.fat[0], self.fat[1] = 0x0FFFFFF8, 0x0FFFFFFF
        self.data_start = (part_start + self.reserved + 2 * self.fat_sectors) * self.bps
        self.reserved_set = set()
        self.dirs = {}
        self.shorts = {}
        self.files = {}
        self.truth = []
        self._init_root()

    # ---- allocation -------------------------------------------------------
    def _coff(self, c):
        return self.data_start + (c - 2) * self.cs

    def take(self, n):
        out, c = [], 2
        while len(out) < n:
            if c > self.max_cluster:
                raise RuntimeError("image full")
            if self.fat[c] == 0 and c not in self.reserved_set:
                out.append(c)
            c += 1
        self.reserved_set.update(out)
        return out

    def take_contiguous(self, n):
        c = 2
        while c + n - 1 <= self.max_cluster:
            run = range(c, c + n)
            if all(self.fat[x] == 0 and x not in self.reserved_set for x in run):
                self.reserved_set.update(run)
                return list(run)
            c += 1
        raise RuntimeError("image full")

    def link(self, clusters):
        for a, b in zip(clusters, clusters[1:]):
            self.fat[a] = b
        self.fat[clusters[-1]] = 0x0FFFFFFF
        self.reserved_set.difference_update(clusters)

    def _write_clusters(self, clusters, data):
        for i, c in enumerate(clusters):
            chunk = data[i * self.cs:(i + 1) * self.cs]
            o = self._coff(c)
            self.img[o:o + self.cs] = chunk.ljust(self.cs, b"\0")

    # ---- directories ------------------------------------------------------
    def _init_root(self):
        cl = self.take_contiguous(DIR_CLUSTERS)
        self.link(cl)
        self.dirs[""] = {"clusters": cl, "n": 0}

    def _add_entries(self, dirpath, entries):
        d = self.dirs[dirpath]
        if d["n"] + len(entries) > DIR_CLUSTERS * self.cs // 32:
            raise RuntimeError("directory full")
        base = self._coff(d["clusters"][0])
        idxs = []
        for e in entries:
            o = base + d["n"] * 32
            self.img[o:o + 32] = e
            idxs.append(d["n"])
            d["n"] += 1
        return idxs

    def _names(self, dirpath, name):
        """Return list of directory-entry byte strings (LFN entries first) and the short entry template."""
        used = self.shorts.setdefault(dirpath, set())
        if _valid83(name):
            short = name
            base, _, ext = name.partition(".")
            raw = base.ljust(8).encode("cp437") + ext.ljust(3).encode("cp437")
            used.add(raw)
            return [], raw
        clean = lambda s: "".join(ch for ch in s.upper() if ch.isalnum() or ch in "_-$~!#%&'(){}@^`")
        base, _, ext = name.rpartition(".") if "." in name else (name, "", "")
        n = 1
        while True:
            raw = (clean(base)[:6] + f"~{n}").ljust(8).encode("cp437") + clean(ext)[:3].ljust(3).encode("cp437")
            if raw not in used:
                break
            n += 1
        used.add(raw)
        chk = _checksum(raw)
        u = name.encode("utf-16le")
        chars = [u[i:i + 2] for i in range(0, len(u), 2)]
        chars.append(b"\0\0")
        while len(chars) % 13:
            chars.append(b"\xff\xff")
        chunks = [chars[i:i + 13] for i in range(0, len(chars), 13)]
        out = []
        for k, ch in enumerate(chunks, 1):
            seq = k | (0x40 if k == len(chunks) else 0)
            c = b"".join(ch)
            e = bytes([seq]) + c[0:10] + bytes([0x0F, 0, chk]) + c[10:22] + b"\0\0" + c[22:26]
            out.append(e)
        return list(reversed(out)), raw

    def _short_entry(self, raw11, attr, start, size, when, created=None, accessed=None):
        """`when` is the last-modified time; created / accessed default to it."""
        cd, ct, fine = _dos_dt(created or when)
        wd, wt, _ = _dos_dt(when)
        ad = _dos_dt(accessed or when)[0]
        return (raw11 + bytes([attr, 0, fine]) + struct.pack("<HHH", ct, cd, ad)
                + struct.pack("<H", start >> 16) + struct.pack("<HH", wt, wd)
                + struct.pack("<H", start & 0xFFFF) + struct.pack("<I", size))

    def mkdir(self, path, when):
        if path in self.dirs:
            return
        parent = path.rsplit("/", 1)[0] if "/" in path else ""
        self.mkdir(parent, when) if parent and parent not in self.dirs else None
        name = path.rsplit("/", 1)[-1]
        cl = self.take_contiguous(DIR_CLUSTERS)
        self.link(cl)
        self.dirs[path] = {"clusters": cl, "n": 0}
        pc = self.dirs[parent]["clusters"][0] if parent else 2
        self._add_entries(path, [self._short_entry(b".".ljust(11), 0x10, cl[0], 0, when),
                                 self._short_entry(b"..".ljust(11), 0x10, 0 if parent == "" else pc, 0, when)])
        lfn, raw = self._names(parent, name)
        self._add_entries(parent, lfn + [self._short_entry(raw, 0x10, cl[0], 0, when)])

    # ---- files ------------------------------------------------------------
    def create_file(self, path, data, when, scenario="active", gap=0, created=None, accessed=None):
        parent = path.rsplit("/", 1)[0] if "/" in path else ""
        name = path.rsplit("/", 1)[-1]
        if parent:
            self.mkdir(parent, when)
        n = max(1, math.ceil(len(data) / self.cs))
        if gap:
            n1 = n // 2
            p1 = self.take(n1)
            g = self.take(gap)
            p2 = self.take(n - n1)
            clusters = p1 + p2
            self.reserved_set.difference_update(g)  # gap becomes free again
        else:
            clusters = self.take(n)
        self.link(clusters)
        self._write_clusters(clusters, data)
        lfn, raw = self._names(parent, name)
        idx = self._add_entries(parent, lfn + [self._short_entry(raw, 0x20, clusters[0], len(data), when, created, accessed)])
        self.files[path] = {"dir": parent, "idx": idx, "clusters": clusters}
        self.truth.append({"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                           "state": "active", "scenario": scenario, "start_cluster": clusters[0]})
        return clusters

    def delete_file(self, path):
        f = self.files[path]
        base = self._coff(self.dirs[f["dir"]]["clusters"][0])
        for i in f["idx"]:
            self.img[base + i * 32] = 0xE5
        for c in f["clusters"]:
            self.fat[c] = 0  # Windows frees the chain; data clusters stay untouched
        for t in self.truth:
            if t["path"] == path:
                t["state"] = "deleted"

    # ---- finishing ---------------------------------------------------------
    def _boot_sector(self):
        b = bytearray(512)
        b[0:3] = b"\xeb\x58\x90"
        b[3:11] = b"MSWIN4.1"
        struct.pack_into("<HBHBHHBH", b, 11, self.bps, self.spc, self.reserved, 2, 0, 0, 0xF8, 0)
        struct.pack_into("<HH", b, 24, 63, 255)
        struct.pack_into("<I", b, 28, self.part_start)
        struct.pack_into("<I", b, 32, self.part_sectors)
        struct.pack_into("<I", b, 36, self.fat_sectors)
        struct.pack_into("<HHIHH", b, 40, 0, 0, 2, 1, 6)
        b[64] = 0x80
        b[66] = 0x29
        struct.pack_into("<I", b, 67, 0xD1F7C0DE)
        b[71:82] = self.label.ljust(11).encode("ascii")
        b[82:90] = b"FAT32   "
        b[510:512] = b"\x55\xaa"
        return bytes(b)

    def _fsinfo(self):
        b = bytearray(512)
        free = sum(1 for c in range(2, self.max_cluster + 1) if self.fat[c] == 0)
        struct.pack_into("<I", b, 0, 0x41615252)
        struct.pack_into("<I", b, 484, 0x61417272)
        struct.pack_into("<II", b, 488, free, 0xFFFFFFFF)
        struct.pack_into("<I", b, 508, 0xAA550000)
        return bytes(b)

    def finish(self, disk_guid=None):
        ps = self.part_start * self.bps
        for off, blob in ((0, self._boot_sector()), (1, self._fsinfo()), (6, self._boot_sector())):
            self.img[ps + off * 512: ps + off * 512 + 512] = blob
        fat = struct.pack("<%dI" % len(self.fat), *self.fat)
        fat = fat.ljust(self.fat_sectors * self.bps, b"\0")
        for k in range(2):
            o = ps + (self.reserved + k * self.fat_sectors) * self.bps
            self.img[o:o + len(fat)] = fat
        if self.scheme == "mbr":
            m = bytearray(512)
            struct.pack_into("<I", m, 440, 0x12345678)
            m[446:462] = bytes([0x80, 0xFE, 0xFF, 0xFF, 0x0C, 0xFE, 0xFF, 0xFF]) + struct.pack("<II", self.part_start, self.part_sectors)
            m[510:512] = b"\x55\xaa"
            self.img[0:512] = m
        else:
            self._write_gpt()
        return bytes(self.img)

    def _write_gpt(self):
        m = bytearray(512)
        m[446:462] = bytes([0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF]) + struct.pack("<II", 1, min(self.total - 1, 0xFFFFFFFF))
        m[510:512] = b"\x55\xaa"
        self.img[0:512] = m
        ent = bytearray(128 * 128)
        e = (uuid.UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").bytes_le + uuid.UUID(int=0xA11CE).bytes_le
             + struct.pack("<QQQ", self.part_start, self.part_start + self.part_sectors - 1, 0)
             + "DATA".encode("utf-16le").ljust(72, b"\0"))
        ent[0:128] = e
        ecrc = zlib.crc32(bytes(ent)) & 0xFFFFFFFF
        last = self.total - 1
        guid = uuid.UUID(int=0xD15C).bytes_le

        def header(cur, bak, ent_lba):
            h = bytearray(92)
            h[0:8] = b"EFI PART"
            struct.pack_into("<IIII", h, 8, 0x00010000, 92, 0, 0)
            struct.pack_into("<QQQQ", h, 24, cur, bak, 34, last - 33)
            h[56:72] = guid
            struct.pack_into("<QIII", h, 72, ent_lba, 128, 128, ecrc)
            struct.pack_into("<I", h, 16, zlib.crc32(bytes(h)) & 0xFFFFFFFF)
            return bytes(h).ljust(512, b"\0")

        self.img[512:1024] = header(1, last, 2)
        self.img[1024:1024 + len(ent)] = ent
        self.img[(last - 32) * 512:(last - 32) * 512 + len(ent)] = ent
        self.img[last * 512:last * 512 + 512] = header(last, 1, last - 32)


# ---- demo scenario -------------------------------------------------------------
def synth_jpeg(seed, w, h):
    import numpy as np
    from PIL import Image
    rng = np.random.default_rng(seed)
    x = np.broadcast_to(np.linspace(0, 255, w)[None, :, None], (h, w, 1))
    y = np.broadcast_to(np.linspace(0, 255, h)[:, None, None], (h, w, 1))
    z = np.full((h, w, 1), (seed * 53) % 256)
    arr = np.clip(np.concatenate([x, y, z], axis=2) + rng.normal(0, 25, (h, w, 3)), 0, 255).astype("uint8")
    buf = io.BytesIO()
    Image.fromarray(arr).save(buf, "JPEG", quality=85)
    return buf.getvalue()


def _filler(seed, nbytes):
    """Deterministic random bytes that contain no JPEG end marker (so they cannot fake a footer)."""
    import numpy as np
    while True:
        data = np.random.default_rng(seed).bytes(nbytes)
        if b"\xff\xd9" not in data and data[:3] != b"\xff\xd8\xff":
            return data
        seed += 1000


def make_demo_image(out_path, scheme="mbr"):
    """Create the demo image and out_path + '.truth.json'. Returns the truth dict."""
    b = Fat32ImageBuilder(scheme=scheme)
    t = lambda d, h=10: datetime(2026, 11, d, h, 30, 12)
    b.mkdir("photos", t(1))
    b.mkdir("docs", t(1))
    b.create_file("README.txt", b"Demo disk for the DFTK forensic toolkit.\n" * 5, t(2))
    b.create_file("photos/IMG_0001.JPG", synth_jpeg(1, 320, 240), t(3), "active-contiguous")
    b.create_file("photos/IMG_0002.JPG", synth_jpeg(2, 320, 240), t(4), "deleted-intact")
    j3 = synth_jpeg(3, 320, 240)
    b.create_file("photos/IMG_0003.JPG", j3, t(5), "deleted-then-overwritten")
    b.create_file("docs/Quarterly Report 2026.txt", ("Revenue grew 12 percent.\n" * 120).encode(), t(6))
    b.create_file("docs/secret_plan.txt", ("Meet at the harbour at midnight.\n" * 60).encode(), t(7), "deleted-intact")
    # A fragmented file has a "gap": clusters in the middle that belong to some other file.
    # Each gap is filled right away by a normal active file, so both files are bi-fragmented.
    b.create_file("photos/IMG_FRAG.JPG", synth_jpeg(4, 480, 360), t(8), "active-fragmented", gap=20)
    b.create_file("docs/gap_filler_1.bin", _filler(11, 20 * 512), t(8), "active-gap-filler")
    b.create_file("photos/DEL_FRAG.JPG", synth_jpeg(5, 480, 360), t(9), "deleted-fragmented", gap=20)
    b.create_file("docs/gap_filler_2.bin", _filler(12, 20 * 512), t(9), "active-gap-filler")
    # overwrite: delete IMG_0003, then a new file reuses the first 40% of its clusters
    b.delete_file("photos/IMG_0003.JPG")
    b.create_file("docs/new_notes.txt", b"N" * int(len(j3) * 0.4), t(10), "active-reuses-clusters")
    for p in ("photos/IMG_0002.JPG", "docs/secret_plan.txt", "photos/DEL_FRAG.JPG"):
        b.delete_file(p)
    data = b.finish()
    with open(out_path, "wb") as f:
        f.write(data)
    truth = {"image": out_path, "scheme": scheme, "partition_start_lba": b.part_start,
             "cluster_size": b.cs, "files": b.truth}
    with open(out_path + ".truth.json", "w", encoding="utf-8") as f:
        json.dump(truth, f, indent=2)
    return truth


# ---- raw carving test image (no file system, like the DFRWS challenge in the slides) ----
def _synth_png(seed, w, h):
    import numpy as np
    from PIL import Image
    rng = np.random.default_rng(seed)
    x = np.broadcast_to(np.linspace(0, 255, w)[None, :, None], (h, w, 1))
    y = np.broadcast_to(np.linspace(0, 255, h)[:, None, None], (h, w, 1))
    arr = np.clip(np.concatenate([x, y, np.full((h, w, 1), 90)], axis=2) + rng.normal(0, 12, (h, w, 3)), 0, 255).astype("uint8")
    buf = io.BytesIO()
    Image.fromarray(arr).save(buf, "PNG")
    return buf.getvalue()


def _synth_bmp(seed, w, h):
    import numpy as np
    from PIL import Image
    rng = np.random.default_rng(seed)
    arr = rng.integers(0, 256, (h, w, 3), dtype="uint8")
    buf = io.BytesIO()
    Image.fromarray(arr).save(buf, "BMP")
    return buf.getvalue()


def _synth_zip(seed, members, size):
    import zipfile
    import numpy as np
    rng = np.random.default_rng(seed)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(members):
            z.writestr(f"file_{i}.dat", rng.bytes(size))
    return buf.getvalue()


def _synth_pdf(seed, pages, flate=False):
    """Small valid PDF with a classic xref table. Text is random hex so it does not compress to nothing."""
    import numpy as np
    import zlib as _z
    rng = np.random.default_rng(seed)
    text = b"".join(b"BT /F1 10 Tf 40 %d Td (%s) Tj ET\n" % (800 - (i % 60) * 12, rng.bytes(24).hex().encode())
                    for i in range(pages * 60))
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R >>"]
    if flate:
        body = _z.compress(text)
        objs.append(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(body) + body + b"\nendstream")
    else:
        objs.append(b"<< /Length %d >>\nstream\n" % len(text) + text + b"endstream")
    out = bytearray(b"%PDF-1.4\n")
    offs = []
    for n, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % n + o + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n" % (len(objs) + 1) + b"0000000000 65535 f \n"
    for o in offs:
        out += b"%010d 00000 n \n" % o
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def make_raw_image(out_path, seed=7, cluster_size=512, total_clusters=12000):
    """Random data with embedded files: some contiguous, some bi-fragmented (gap filled with
    random data, or with another whole file), plus a truncated decoy. Writes out_path and
    out_path + '.truth.json'."""
    import numpy as np
    rng = np.random.default_rng(seed)
    cs = cluster_size
    img = bytearray(rng.bytes(total_clusters * cs))
    files = []
    cursor = [20]

    def write(first, data):
        img[first * cs:first * cs + len(data)] = data

    def add(name, kind, data, scenario, frags):
        files.append({"path": name, "type": kind, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                      "state": "carvable", "scenario": scenario, "fragments": frags})

    def contiguous(name, kind, data, at=None):
        first = cursor[0] if at is None else at
        n = -(-len(data) // cs)
        write(first, data)
        add(name, kind, data, "contiguous", [[first, n]])
        if at is None:
            cursor[0] += n + int(rng.integers(3, 40))
        return first, n

    def bifragmented(name, kind, data, gap, nested=None):
        n = -(-len(data) // cs)
        n1 = max(2, int(n * rng.uniform(0.3, 0.7)))
        first = cursor[0]
        write(first, data[:n1 * cs])
        write(first + n1 + gap, data[n1 * cs:])
        add(name, kind, data, f"bi-fragmented (gap {gap})", [[first, n1], [first + n1 + gap, n - n1]])
        if nested:
            nname, nkind, ndata = nested
            contiguous(nname, nkind, ndata, at=first + n1 + 2)
        cursor[0] += n + gap + int(rng.integers(3, 40))

    contiguous("photo_a.jpg", "JPEG", synth_jpeg(21, 320, 240))
    contiguous("logo.png", "PNG", _synth_png(22, 160, 120))
    bifragmented("photo_b.jpg", "JPEG", synth_jpeg(23, 400, 300), 12)
    bifragmented("photo_c.jpg", "JPEG", synth_jpeg(24, 480, 360), 40,
                 nested=("archive.zip", "ZIP", _synth_zip(25, 2, 5000)))
    bifragmented("chart.png", "PNG", _synth_png(26, 200, 150), 9)
    bifragmented("backup.zip", "ZIP", _synth_zip(27, 4, 6000), 25)
    contiguous("report.pdf", "PDF", _synth_pdf(30, 2))
    bifragmented("manual.pdf", "PDF", _synth_pdf(31, 6, flate=True), 7)
    bifragmented("notes.pdf", "PDF", _synth_pdf(32, 3), 11)
    contiguous("bitmap.bmp", "BMP", _synth_bmp(28, 128, 96))
    decoy = synth_jpeg(29, 320, 240)[:6000]
    first = cursor[0]
    write(first, decoy)
    files.append({"path": "decoy_truncated.jpg", "type": "JPEG", "size": len(decoy), "sha256": hashlib.sha256(decoy).hexdigest(),
                  "state": "not-recoverable", "scenario": "truncated, no footer", "fragments": [[first, 12]]})
    with open(out_path, "wb") as f:
        f.write(img)
    truth = {"image": out_path, "kind": "raw", "cluster_size": cs, "files": files}
    with open(out_path + ".truth.json", "w", encoding="utf-8") as f:
        json.dump(truth, f, indent=2)
    return truth


# ---- USB case: the workstation's event log + the USB stick that goes with it ------------------
def _usb_event_xml(rec_id, t, eid, computer, instance, text):
    from xml.sax.saxutils import escape
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            f"<Provider Name='Microsoft-Windows-DriverFrameworks-UserMode' Guid='{{2e35aaeb-857f-4beb-a418-2e6c0e54d988}}'/>"
            f"<EventID>{eid}</EventID><Version>0</Version><Level>4</Level><Task>{eid // 100}</Task><Opcode>1</Opcode>"
            f"<Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='{t.strftime('%Y-%m-%dT%H:%M:%S.%f')}0Z'/>"
            f"<EventRecordID>{rec_id}</EventRecordID><Correlation/><Execution ProcessID='1180' ThreadID='4412'/>"
            f"<Channel>Microsoft-Windows-DriverFrameworks-UserMode/Operational</Channel><Computer>{computer}</Computer>"
            f"<Security UserID='S-1-5-19'/></System><UserData><InstanceId>{escape(instance)}</InstanceId></UserData>"
            f"<RenderingInfo Culture='en-US'><Message>{escape(text)}</Message></RenderingInfo></Event>")


def make_usb_case(prefix, noise_events=2000, seed=5, tz_hours=8):
    """Create prefix.img (the suspect's USB stick, FAT32), prefix_events.xml (the workstation's
    DriverFrameworks log, UTC) and prefix.truth.json. FAT times are local time (UTC + tz_hours)."""
    import numpy as np
    from datetime import timedelta
    rng = np.random.default_rng(seed)
    GUID = "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"

    def inst(vendor, product, rev, serial):
        return f"SWD\\WPDBUSENUM\\_??_USBSTOR#DISK&VEN_{vendor}&PROD_{product}&REV_{rev}#{serial}&0#{GUID}"

    sandisk = inst("SANDISK", "ULTRA", "1.00", "4C530001191023112070")
    kingston = inst("KINGSTON", "DATATRAVELER_3.0", "PMAP", "001CC0EC34A7F0A1")
    z = lambda *a: datetime(*a)
    sessions = [("SANDISK ULTRA", sandisk, z(2026, 11, 10, 9, 12, 14), z(2026, 11, 10, 9, 15, 42)),
                ("KINGSTON DATATRAVELER 3.0", kingston, z(2026, 11, 18, 23, 41, 5), z(2026, 11, 18, 23, 52, 48)),
                ("SANDISK ULTRA", sandisk, z(2026, 11, 19, 8, 30, 0), z(2026, 11, 19, 8, 41, 10))]
    events, rec = [], [1000]

    def add(t, eid, instance, text):
        rec[0] += 1
        events.append((t, _usb_event_xml(rec[0], t, eid, "WORKSTATION-07", instance, text)))

    for name, instance, c, d in sessions:
        add(c, 2003, instance, f"The UMDF Host Process ({{6a60bcf1-264a-4dcd-a30e-ac90419427c0}}) has been asked to load drivers for device {instance}.")
        add(c + timedelta(milliseconds=40), 2010, instance, f"Loading drivers to control a newly discovered device {instance}.")
        for k in range(3):
            t = c + timedelta(seconds=1 + k)
            add(t, 2100, instance, f"Received a Pnp or Power operation (22, {k}) for device {instance}.")
            add(t, 2105, instance, f"Forwarded a Pnp or Power operation (22, {k}) to the lower driver for device {instance}.")
            add(t, 2101, instance, f"Completed a Pnp or Power operation (22, {k}) for device {instance} with status 0x0.")
        add(d, 2100, instance, f"Received a Pnp or Power operation (27, 1) for device {instance}.")
        add(d + timedelta(milliseconds=800), 2102, instance, f"Forwarded a finished Pnp or Power operation (27, 1) to the lower driver for device {instance} with status 0x0.")
    # an orphan removal (the log starts after the device was plugged in) and unrelated noise
    other = inst("GENERIC", "FLASH_DISK", "8.07", "AA00000000000489")
    add(z(2026, 11, 2, 14, 0, 1), 2102, other, f"Forwarded a finished Pnp or Power operation (27, 1) to the lower driver for device {other} with status 0x0.")
    ids = (2004, 2006, 2100, 2101, 2105, 2106)
    base = z(2026, 11, 1)
    for i in range(noise_events):
        t = base + timedelta(seconds=int(rng.integers(0, 30 * 86400)))
        node = f"SWD\\DRIVERENUM\\HID#VID_046D&PID_C077#{int(rng.integers(1, 9))}&2F{int(rng.integers(0, 99)):02d}"
        eid = int(ids[int(rng.integers(0, len(ids)))])
        add(t, eid, node, f"Pnp or Power operation ({int(rng.integers(1, 26))}, 1) for device {node}.")
    events.sort(key=lambda x: x[0])
    with open(prefix + "_events.xml", "w", encoding="utf-8") as f:
        f.write("\n".join(x[1] for x in events) + "\n")

    # ---- the USB stick (Kingston), used on the night of 18/19 November; FAT times are local time
    L = lambda *a: datetime(*a) + timedelta(hours=tz_hours)
    b = Fat32ImageBuilder(label="KINGSTON")
    mod = lambda *a: datetime(*a)
    b.mkdir("backup", L(2026, 11, 18, 23, 43, 50))
    files = [("backup/Poster.pdf", 20000, mod(2026, 9, 3, 11, 20, 0), L(2026, 11, 18, 23, 44, 10), True),
             ("backup/battery_design_v3.docx", 26000, mod(2026, 10, 12, 16, 5, 44), L(2026, 11, 18, 23, 46, 32), True),
             ("backup/supplier_list.xlsx", 14000, mod(2026, 10, 28, 9, 30, 2), L(2026, 11, 18, 23, 47, 55), True),
             ("team_notes.txt", 3000, L(2026, 11, 18, 23, 48, 50), L(2026, 11, 18, 23, 49, 3), False),
             ("holiday.jpg", 18000, mod(2026, 7, 2, 18, 10, 0), mod(2026, 7, 2, 18, 10, 0), False)]
    for i, (path, n, m, c, deleted) in enumerate(files):
        b.create_file(path, np.random.default_rng(100 + i).bytes(n), m, "usb-case", created=c, accessed=c)
    for path, *_, deleted in files:
        if deleted:
            b.delete_file(path)
    with open(prefix + ".img", "wb") as f:
        f.write(b.finish())
    truth = {"image": prefix + ".img", "partition_start_lba": b.part_start, "tz_offset_hours": tz_hours,
             "suspect_device": "001CC0EC34A7F0A1",
             "suspect_session_utc": [sessions[1][2].isoformat(), sessions[1][3].isoformat()],
             "expected_created_in_session": sorted(p.rsplit("/", 1)[-1] for p, *_ in files if p != "holiday.jpg"),
             "expected_copied": sorted(p.rsplit("/", 1)[-1] for p, n, m, c, d in files if c > m),
             "deleted": sorted(p.rsplit("/", 1)[-1] for p, *_, d in files if d), "events": len(events)}
    with open(prefix + ".truth.json", "w", encoding="utf-8") as f:
        json.dump(truth, f, indent=2)
    return truth
