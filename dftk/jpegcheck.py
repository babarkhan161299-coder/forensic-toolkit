"""Rigorous JPEG validation: a baseline JPEG entropy-stream decoder (no pixels produced).

Course basis: JPEG layout slides (SOI, DQT, SOF, DHT, SOS, entropy-coded data, EOI) and the
BGC slide "Object Validation" (simple fast tests vs rigorous slower tests).

A JPEG is accepted only if
  * the headers parse (SOF0/SOF1, DHT, optional DRI, one interleaved SOS),
  * the Huffman-coded data decodes into EXACTLY the number of MCUs given by width/height,
  * restart markers (if any) appear in the right places, and
  * the data ends with the EOI marker right after the last MCU.
Wrongly assembled fragments almost never satisfy all of these, which is what makes the
brute-force gap search of BGC reliable.

The decoder can record checkpoints (one per MCU) so that BGC can resume decoding near the
fragmentation point instead of decoding the whole prefix again for every candidate.
"""
from bisect import bisect_right


class Unsupported(Exception):
    """File is a JPEG we cannot validate with this decoder (progressive, arithmetic, ...)."""


class Header:
    pass


def _build_lut(counts, symbols):
    """16-bit lookup: value = (code_length << 8) | symbol, 0 = invalid code."""
    lut = [0] * 65536
    code = 0
    k = 0
    for length in range(1, 17):
        for _ in range(counts[length - 1]):
            if k >= len(symbols):
                raise Unsupported("bad Huffman table")
            start = code << (16 - length)
            end = (code + 1) << (16 - length)
            if end > 65536:
                raise Unsupported("bad Huffman table")
            lut[start:end] = [(length << 8) | symbols[k]] * (end - start)
            k += 1
            code += 1
        code <<= 1
    return lut


def parse_header(buf):
    """Parse JPEG headers up to and including SOS. Raises Unsupported if not possible."""
    if buf[:2] != b"\xff\xd8":
        raise Unsupported("no SOI marker")
    n = len(buf)
    pos = 2
    h = Header()
    h.ri = 0
    tables = {}
    frame = None
    while True:
        if pos + 4 > n or buf[pos] != 0xFF:
            raise Unsupported("headers truncated or damaged")
        m = buf[pos + 1]
        if m == 0xFF:
            pos += 1
            continue
        if m == 0x01 or 0xD0 <= m <= 0xD8:
            pos += 2
            continue
        length = (buf[pos + 2] << 8) | buf[pos + 3]
        end = pos + 2 + length
        if length < 2 or end > n:
            raise Unsupported("segment runs past available data")
        seg = buf[pos + 4:end]
        if m == 0xC4:
            p = 0
            while p + 17 <= len(seg):
                tc_th = seg[p]
                counts = list(seg[p + 1:p + 17])
                total = sum(counts)
                symbols = list(seg[p + 17:p + 17 + total])
                tables[(tc_th >> 4, tc_th & 15)] = _build_lut(counts, symbols)
                p += 17 + total
        elif m in (0xC0, 0xC1):
            if seg[0] != 8:
                raise Unsupported("only 8-bit precision supported")
            height = (seg[1] << 8) | seg[2]
            width = (seg[3] << 8) | seg[4]
            nc = seg[5]
            comps = []
            for i in range(nc):
                cid, hv = seg[6 + 3 * i], seg[7 + 3 * i]
                comps.append((cid, hv >> 4, hv & 15))
            frame = (width, height, comps)
        elif 0xC2 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC):
            raise Unsupported("progressive / lossless / arithmetic JPEG")
        elif m == 0xDD:
            h.ri = (seg[0] << 8) | seg[1]
        elif m == 0xDA:
            if frame is None:
                raise Unsupported("SOS before SOF")
            width, height, comps = frame
            ns = seg[0]
            if ns != len(comps) or seg[1 + 2 * ns] != 0 or seg[2 + 2 * ns] != 63:
                raise Unsupported("non-interleaved or multi-scan JPEG")
            sel = {}
            for i in range(ns):
                sel[seg[1 + 2 * i]] = (seg[2 + 2 * i] >> 4, seg[2 + 2 * i] & 15)
            hmax = max(c[1] for c in comps)
            vmax = max(c[2] for c in comps)
            h.width, h.height = width, height
            h.total = -(-width // (8 * hmax)) * -(-height // (8 * vmax))
            h.layout = []
            for ci, (cid, hh, vv) in enumerate(comps):
                if cid not in sel:
                    raise Unsupported("scan does not use all components")
                td, ta = sel[cid]
                try:
                    dc, ac = tables[(0, td)], tables[(1, ta)]
                except KeyError:
                    raise Unsupported("missing Huffman table")
                h.layout += [(ci, dc, ac)] * (hh * vv)
            h.ncomp = len(comps)
            h.entropy_start = end
            return h
        pos = end


class JpegDecoder:
    def __init__(self, header):
        self.h = header

    def initial_state(self):
        return (self.h.entropy_start, 0, 0, (0,) * self.h.ncomp, 0, 0)

    def run(self, buf, state, rec=None):
        """Decode from `state`. Returns (True, end_offset, mcu) or (False, reason, pos, mcu).

        If `rec` is a list, a checkpoint tuple is appended at the start of every MCU.
        """
        pos, acc, nbits, preds, mcu, since = state
        preds = list(preds)
        n = len(buf)
        total, ri, layout = self.h.total, self.h.ri, self.h.layout
        while mcu < total:
            if rec is not None:
                rec.append((pos, acc, nbits, tuple(preds), mcu, since))
            if ri and since == ri:
                if nbits >= 8:
                    return (False, "extra bits before restart marker", pos, mcu)
                exp = 0xD0 + ((mcu // ri) - 1) % 8
                if pos + 1 >= n or buf[pos] != 0xFF or buf[pos + 1] != exp:
                    return (False, "restart marker missing", pos, mcu)
                pos += 2
                acc = 0
                nbits = 0
                since = 0
                for i in range(len(preds)):
                    preds[i] = 0
            for ci, dc, ac in layout:
                # ---- DC coefficient
                while nbits < 32 and pos < n:
                    b = buf[pos]
                    if b == 0xFF:
                        if pos + 1 >= n or buf[pos + 1] != 0:
                            break
                        pos += 2
                    else:
                        pos += 1
                    acc = (acc << 8) | b
                    nbits += 8
                peek = ((acc >> (nbits - 16)) if nbits >= 16 else (acc << (16 - nbits))) & 0xFFFF
                e = dc[peek]
                length = e >> 8
                if e == 0 or length > nbits:
                    return (False, "invalid DC code or data ended", pos, mcu)
                nbits -= length
                s = e & 0xFF
                if s > 11:
                    return (False, "DC category out of range", pos, mcu)
                if s:
                    if s > nbits:
                        return (False, "data ended inside DC value", pos, mcu)
                    v = (acc >> (nbits - s)) & ((1 << s) - 1)
                    nbits -= s
                    preds[ci] += v if v >= (1 << (s - 1)) else v - (1 << s) + 1
                acc &= (1 << nbits) - 1
                # ---- AC coefficients
                k = 1
                while k < 64:
                    while nbits < 32 and pos < n:
                        b = buf[pos]
                        if b == 0xFF:
                            if pos + 1 >= n or buf[pos + 1] != 0:
                                break
                            pos += 2
                        else:
                            pos += 1
                        acc = (acc << 8) | b
                        nbits += 8
                    peek = ((acc >> (nbits - 16)) if nbits >= 16 else (acc << (16 - nbits))) & 0xFFFF
                    e = ac[peek]
                    length = e >> 8
                    if e == 0 or length > nbits:
                        return (False, "invalid AC code or data ended", pos, mcu)
                    nbits -= length
                    rs = e & 0xFF
                    s = rs & 15
                    if s == 0:
                        acc &= (1 << nbits) - 1
                        if rs == 0xF0:
                            k += 16
                            continue
                        if rs == 0:
                            break
                        return (False, "illegal AC symbol", pos, mcu)
                    k += rs >> 4
                    if k > 63:
                        return (False, "AC index overflow", pos, mcu)
                    if s > nbits:
                        return (False, "data ended inside AC value", pos, mcu)
                    nbits -= s
                    acc &= (1 << nbits) - 1
                    k += 1
            mcu += 1
            since += 1
        if nbits >= 8:
            return (False, "extra data after last MCU", pos, mcu)
        if pos + 1 < n and buf[pos] == 0xFF and buf[pos + 1] == 0xD9:
            return (True, pos + 2, mcu)
        return (False, "EOI marker missing after last MCU", pos, mcu)


class Session:
    """Contiguous decode of a stream that starts at the JPEG header, with checkpoints.

    ok        -> the stream already contains one complete valid JPEG: `end` is its size
    fail_pos  -> byte position where decoding broke (upper bound for the fragmentation point)
    resume()  -> test a re-assembled candidate buffer that shares its first `prefix_len`
                 bytes with the stream, resuming at the last checkpoint inside the prefix
    """

    def __init__(self, stream):
        self.header = parse_header(stream)  # may raise Unsupported
        self.dec = JpegDecoder(self.header)
        self.rec = []
        res = self.dec.run(stream, self.dec.initial_state(), self.rec)
        self.ok = res[0]
        self.end = res[1] if self.ok else None
        self.fail_pos = res[2] if not self.ok else None
        self.positions = [r[0] for r in self.rec]

    def resume(self, candidate, prefix_len):
        j = bisect_right(self.positions, prefix_len) - 1
        if j < 0:
            return None
        res = self.dec.run(candidate, self.rec[j])
        return res[1] if res[0] else None


def validate_full(buf):
    """Full strict validation of a standalone buffer. Returns end offset or None."""
    try:
        h = parse_header(buf)
    except Unsupported:
        return None
    dec = JpegDecoder(h)
    res = dec.run(buf, dec.initial_state())
    return res[1] if res[0] else None
