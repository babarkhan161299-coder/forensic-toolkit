"""Module 2a - Partition table analysis (MBR and GPT).

Course basis: File System slides (MBR layout, partition entries, GPT header,
protective MBR). Read-only; assumes 512-byte sectors.
"""
import os
import struct
import uuid
import zlib

SECTOR = 512

MBR_TYPES = {
    0x00: "Empty", 0x01: "FAT12", 0x04: "FAT16 (<32MB)", 0x05: "Extended (CHS)",
    0x06: "FAT16", 0x07: "NTFS / exFAT / HPFS", 0x0B: "FAT32 (CHS)", 0x0C: "FAT32 (LBA)",
    0x0E: "FAT16 (LBA)", 0x0F: "Extended (LBA)", 0x82: "Linux swap", 0x83: "Linux",
    0xEE: "GPT protective", 0xEF: "EFI System",
}
GPT_TYPES = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI System",
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft basic data",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux filesystem",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft reserved",
}


def _part(index, start_lba, sectors, type_name, **extra):
    d = {"index": index, "start_lba": start_lba, "sectors": sectors,
         "size_bytes": sectors * SECTOR, "offset_bytes": start_lba * SECTOR,
         "type_name": type_name}
    d.update(extra)
    return d


def _parse_gpt(f, size, info):
    f.seek(SECTOR)
    h = f.read(SECTOR)
    if h[:8] != b"EFI PART":
        info["warnings"].append("Protective MBR present but GPT header (EFI PART) not found at LBA 1")
        return
    hsize = struct.unpack_from("<I", h, 12)[0]
    crc = struct.unpack_from("<I", h, 16)[0]
    hdr = bytearray(h[:hsize])
    hdr[16:20] = b"\0\0\0\0"
    info["gpt_header_crc_ok"] = (zlib.crc32(bytes(hdr)) & 0xFFFFFFFF) == crc
    backup_lba, first_usable, last_usable = struct.unpack_from("<QQQ", h, 32)
    info["disk_guid"] = str(uuid.UUID(bytes_le=h[56:72]))
    ent_lba, n_ent, ent_size, ent_crc = struct.unpack_from("<QIII", h, 72)
    f.seek(ent_lba * SECTOR)
    ents = f.read(n_ent * ent_size)
    info["gpt_entries_crc_ok"] = (zlib.crc32(ents) & 0xFFFFFFFF) == ent_crc
    if not info["gpt_header_crc_ok"]:
        info["warnings"].append("GPT header CRC32 mismatch (header modified or damaged)")
    if not info["gpt_entries_crc_ok"]:
        info["warnings"].append("GPT partition-entry array CRC32 mismatch")
    # backup header
    f.seek(backup_lba * SECTOR)
    b = f.read(SECTOR)
    info["gpt_backup_present"] = b[:8] == b"EFI PART"
    if not info["gpt_backup_present"]:
        info["warnings"].append("Backup GPT header not found at the expected last sector")
    idx = 0
    for i in range(n_ent):
        e = ents[i * ent_size:(i + 1) * ent_size]
        if len(e) < 128 or e[:16] == b"\0" * 16:
            continue
        tguid = str(uuid.UUID(bytes_le=e[:16]))
        first, last = struct.unpack_from("<QQ", e, 32)
        name = e[56:128].decode("utf-16le", "replace").split("\0")[0]
        idx += 1
        p = _part(idx, first, last - first + 1, GPT_TYPES.get(tguid, tguid),
                  name=name, type_guid=tguid)
        if first < first_usable or last > last_usable:
            info["warnings"].append(f"GPT partition {idx} lies outside the usable LBA range")
        if last * SECTOR >= size:
            info["warnings"].append(f"GPT partition {idx} extends beyond the end of the image")
        info["partitions"].append(p)


def parse_partitions(path):
    """Parse MBR/GPT of a raw disk image. Returns dict with scheme, partitions, warnings."""
    size = os.path.getsize(path)
    info = {"image_size": size, "scheme": "unknown", "partitions": [], "warnings": []}
    with open(path, "rb") as f:
        s0 = f.read(SECTOR)
        if len(s0) < SECTOR:
            info["warnings"].append("Image smaller than one sector")
            return info
        if s0[0x52:0x5A] == b"FAT32   ":
            info["scheme"] = "none (FAT32 volume image, no partition table)"
            info["partitions"].append(_part(1, 0, size // SECTOR, "FAT32 volume"))
            return info
        if s0[510:512] != b"\x55\xaa":
            info["warnings"].append("MBR signature 0x55AA missing")
            return info
        info["scheme"] = "MBR"
        entries = []
        for i in range(4):
            e = s0[446 + 16 * i: 462 + 16 * i]
            status, ptype = e[0], e[4]
            lba, nsec = struct.unpack_from("<II", e, 8)
            if ptype == 0 and nsec == 0:
                continue
            entries.append((i + 1, status, ptype, lba, nsec))
        if any(t == 0xEE for _, _, t, _, _ in entries):
            info["scheme"] = "GPT (with protective MBR)"
            _parse_gpt(f, size, info)
            return info
        boot = 0
        for i, status, ptype, lba, nsec in entries:
            if status & 0x80:
                boot += 1
            if ptype in (0x05, 0x0F):
                info["warnings"].append(f"Partition {i} is an extended partition (logical partitions are not followed)")
            if (lba + nsec) * SECTOR > size:
                info["warnings"].append(f"Partition {i} extends beyond the end of the image")
            info["partitions"].append(_part(i, lba, nsec, MBR_TYPES.get(ptype, "Unknown"),
                                            type_code=ptype, bootable=bool(status & 0x80)))
        if boot > 1:
            info["warnings"].append("More than one partition is flagged bootable")
        ps = sorted(info["partitions"], key=lambda p: p["start_lba"])
        for a, b in zip(ps, ps[1:]):
            if a["start_lba"] + a["sectors"] > b["start_lba"]:
                info["warnings"].append(f"Partitions {a['index']} and {b['index']} overlap")
    return info


def find_fat32(path, index=None):
    """Return (byte_offset, partition_dict) of the requested / first FAT32 volume."""
    info = parse_partitions(path)
    with open(path, "rb") as f:
        for p in info["partitions"]:
            if index is not None and p["index"] != index:
                continue
            f.seek(p["offset_bytes"])
            bs = f.read(SECTOR)
            if bs[0x52:0x5A] == b"FAT32   ":
                return p["offset_bytes"], p
    return None, None
