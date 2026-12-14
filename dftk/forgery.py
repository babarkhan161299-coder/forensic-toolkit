"""Module 4 - Passive-blind image forgery detection.

Course basis: Image Forgery Detection slides.
  * Copy-Move Forgery Detection (CMFD)  slides 26-31
        - block method: split into blocks, extract DCT features, sort, match, vote on shift vectors
        - keypoint method: SIFT features matched inside the same image + RANSAC similarity transform
          (handles scaled / rotated copies, slide 18 "geometric transformation")
  * Format-based detection, JPEG header (slides 50-51): quantization tables, EXIF, structure
  * JPEG compression properties (slides 24, 52-54): recompression error ("JPEG ghost" / ELA)
        shows regions whose compression history differs from the rest of the image

Every detector returns plain dicts so results can be printed, saved as JSON and evaluated.
"""
import io
import json
import os
import struct
import time

import cv2
import numpy as np
from PIL import ExifTags, Image
from scipy import ndimage as ndi

# JPEG Annex K standard luminance table (row-major), used to estimate the quality factor
STD_LUM = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55,
           14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62,
           18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92,
           49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99]
EDITORS = ("photoshop", "gimp", "lightroom", "snapseed", "pixelmator", "paint", "canva", "picsart", "affinity")
BLOCK = 16  # block size (pixels) of the compression-anomaly map


# --------------------------------------------------------------------------------------
# 1. JPEG header analysis
# --------------------------------------------------------------------------------------
def quality_from_table(table):
    """Best libjpeg quality factor for a luminance table. Returns (quality, total_abs_error)."""
    best = (None, 1e9)
    for q in range(1, 101):
        scale = 5000 // q if q < 50 else 200 - 2 * q
        t = [min(255, max(1, (v * scale + 50) // 100)) for v in STD_LUM]
        err = sum(abs(a - b) for a, b in zip(t, table))
        if err < best[1]:
            best = (q, err)
    return best


def jpeg_segments(path, limit=1 << 20):
    """List the marker segments up to the first scan: [(name, length)]."""
    with open(path, "rb") as f:
        buf = f.read(limit)
    out, pos = [], 2
    names = {0xE0: "APP0 (JFIF)", 0xE1: "APP1 (EXIF/XMP)", 0xE2: "APP2 (ICC/MPF)", 0xED: "APP13 (Photoshop)",
             0xFE: "COM (comment)", 0xDB: "DQT", 0xC0: "SOF0", 0xC2: "SOF2 (progressive)", 0xC4: "DHT", 0xDD: "DRI"}
    has_thumb = False
    while pos + 4 <= len(buf) and buf[pos] == 0xFF:
        m = buf[pos + 1]
        if m == 0xDA:
            break
        length = struct.unpack_from(">H", buf, pos + 2)[0]
        if m == 0xE1 and buf[pos + 4:pos + 8] == b"Exif" and b"\xff\xd8" in buf[pos + 10:pos + 2 + length]:
            has_thumb = True
        if m in names:
            out.append((names[m], length))
        elif 0xE0 <= m <= 0xEF:
            out.append((f"APP{m - 0xE0}", length))
        pos += 2 + length
    return out, has_thumb


def analyze_header(path, reference=None):
    with Image.open(path) as im:
        return _analyze_header(im, path, reference)


def _analyze_header(im, path, reference):
    info = {"file": os.path.basename(path), "size": list(im.size), "format": im.format}
    findings = []
    q = getattr(im, "quantization", None) or {}
    if q:
        lum = list(q[0])
        qual, err = quality_from_table(lum)
        info["quantization_tables"] = len(q)
        info["estimated_quality"] = qual
        info["table_fits_libjpeg"] = err == 0
        info["lum_table_first8"] = lum[:8]
    segs, thumb = jpeg_segments(path) if im.format == "JPEG" else ([], False)
    info["segments"] = [s[0] for s in segs]
    info["exif_thumbnail"] = thumb
    info["progressive"] = bool(im.info.get("progressive"))
    ex = im.getexif()
    tags = {ExifTags.TAGS.get(k, str(k)): v for k, v in ex.items()}
    sub = {}
    try:
        sub = {ExifTags.TAGS.get(k, str(k)): v for k, v in ex.get_ifd(0x8769).items()}
    except Exception:
        pass
    info["exif_tags"] = sorted(set(tags) | set(sub))
    for key in ("Make", "Model", "Software", "DateTime", "DateTimeOriginal"):
        v = tags.get(key) or sub.get(key)
        if v:
            info[key] = str(v)
    if "Make" not in info and "Model" not in info:
        findings.append(("info", "No camera Make/Model in EXIF (metadata stripped, rewritten or never present)"))
    sw = info.get("Software", "").lower()
    if sw:
        findings.append(("warn" if any(e in sw for e in EDITORS) else "info", f"Software tag: {info['Software']}"))
    if info.get("estimated_quality") and not info.get("table_fits_libjpeg"):
        findings.append(("info", "Quantization table is not a standard libjpeg table (custom encoder, e.g. a camera)"))
    if reference:
        r = analyze_header(reference)
        info["reference"] = os.path.basename(reference)
        if r.get("lum_table_first8") != info.get("lum_table_first8"):
            findings.append(("warn", f"Quantization tables differ from the reference: quality {r.get('estimated_quality')} -> "
                                     f"{info.get('estimated_quality')} (image was re-saved / recompressed)"))
        if r["size"] != info["size"]:
            findings.append(("warn", f"Image size differs from reference: {r['size']} vs {info['size']}"))
        added = sorted(set(info["exif_tags"]) - set(r["exif_tags"]))
        lost = sorted(set(r["exif_tags"]) - set(info["exif_tags"]))
        if added:
            findings.append(("warn", f"EXIF tags added since the reference: {', '.join(added)}"))
        if lost:
            findings.append(("warn", f"EXIF tags missing compared with the reference: {', '.join(lost)}"))
        if r["exif_thumbnail"] != info["exif_thumbnail"]:
            findings.append(("warn", "EXIF thumbnail present in only one of the two files"))
        if r["segments"] != info["segments"]:
            findings.append(("info", f"JPEG segment layout differs: {r['segments']} vs {info['segments']}"))
    info["findings"] = findings
    return info


# --------------------------------------------------------------------------------------
# 2. Compression-history anomaly ("JPEG ghost" / error level analysis)
# --------------------------------------------------------------------------------------
def _recompress_error(img, q):
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=q)
    buf.seek(0)
    r = Image.open(buf).convert("RGB")
    return np.abs(np.asarray(img).astype(np.int16) - np.asarray(r).astype(np.int16)).mean(axis=2)


def _blockmap(x, b=BLOCK):
    h, w = x.shape[0] // b * b, x.shape[1] // b * b
    return x[:h, :w].reshape(h // b, b, w // b, b).mean(axis=(1, 3))


def quality_dips(img, tiles=4, tile=384, qs=range(70, 99), min_dip=0.012):
    """Recompress grid-aligned tiles at many qualities. A dip in the error curve marks a quality
    the image was saved at before. Returns [(quality, dip_strength)] strongest first."""
    W, H = img.size
    rng = np.random.default_rng(1)
    tile = min(tile, W // 8 * 8, H // 8 * 8)
    qs = list(qs)
    curves = []
    for _ in range(tiles):
        x = int(rng.integers(0, max(1, (W - tile) // 8))) * 8
        y = int(rng.integers(0, max(1, (H - tile) // 8))) * 8
        t = img.crop((x, y, x + tile, y + tile))
        curves.append([_recompress_error(t, q).mean() for q in qs])
    mean = np.median(np.array(curves), axis=0)
    dips = [(qs[i], float((mean[i - 1] + mean[i + 1]) / 2 - mean[i])) for i in range(1, len(qs) - 1)]
    return sorted([d for d in dips if d[1] >= min_dip], key=lambda d: -d[1])


def _region(e, k=3.0, min_blocks=150):
    bg = float(np.median(e))
    sc = max(1.4826 * float(np.median(np.abs(e - bg))), 0.05)
    flag = e > bg + max(k * sc, 0.3)
    flag = ndi.binary_opening(flag, iterations=1)
    flag = ndi.binary_closing(flag, iterations=3)
    flag = ndi.binary_fill_holes(flag)
    lab, n = ndi.label(flag)
    if n == 0:
        return None, bg
    sizes = ndi.sum(flag, lab, range(1, n + 1))
    k_best = 1 + int(np.argmax(sizes))
    if sizes[k_best - 1] < min_blocks:
        return None, bg
    return lab == k_best, bg


def ghost_analysis(path, max_candidates=4, min_area=0.015, min_contrast=2.5):
    t0 = time.perf_counter()
    with Image.open(path) as f:
        img = f.convert("RGB")
    W, H = img.size
    img = img.crop((0, 0, W // 8 * 8, H // 8 * 8))  # whole 8x8 blocks only: partial edge blocks give false errors
    dips = quality_dips(img)
    cands, best = [], None
    for q, strength in dips[:max_candidates]:
        e = _blockmap(_recompress_error(img, q))
        # a region must cover at least `min_area` of the image: small textured areas (fur, foliage) always
        # recompress with a larger error and would otherwise be reported as forgeries
        mask, bg = _region(e, min_blocks=max(150, int(min_area * e.size)))
        c = {"quality": q, "dip": round(strength, 3), "background_error": round(bg, 3), "flagged": False}
        if mask is not None:
            contrast = float(e[mask].mean()) / max(bg, 0.05)
            ys, xs = np.where(mask)
            c.update({"blocks": int(mask.sum()), "contrast": round(contrast, 1),
                      "bbox": [int(xs.min() * BLOCK), int(ys.min() * BLOCK), int((xs.max() + 1) * BLOCK), int((ys.max() + 1) * BLOCK)]})
            if contrast >= min_contrast:
                c["flagged"] = True
                c["_mask"] = mask
                if best is None or contrast > best["contrast"]:
                    best = c
        cands.append(c)
    return {"dips": [(q, round(s, 3)) for q, s in dips[:5]], "candidates": [{k: v for k, v in c.items() if k != "_mask"} for c in cands],
            "detected": best is not None, "best": None if best is None else {k: v for k, v in best.items() if k != "_mask"},
            "_mask": None if best is None else best["_mask"], "seconds": round(time.perf_counter() - t0, 2)}


# --------------------------------------------------------------------------------------
# 3. Copy-move detection, keypoint method (SIFT + RANSAC)  - robust to scale and rotation
# --------------------------------------------------------------------------------------
def _box(pts, pad=0.12):
    lo, hi = pts.min(axis=0), pts.max(axis=0)
    p = (hi - lo) * pad
    return [int(lo[0] - p[0]), int(lo[1] - p[1]), int(hi[0] + p[0]), int(hi[1] + p[1])]


def copymove_sift(path, side=1600, ratio=0.6, min_dist=60, min_inliers=10, max_regions=3):
    t0 = time.perf_counter()
    g = cv2.imread(path, cv2.IMREAD_GRAYSCALE)
    s = min(1.0, side / max(g.shape))
    g2 = cv2.resize(g, None, fx=s, fy=s, interpolation=cv2.INTER_AREA) if s < 1 else g
    kp, des = cv2.SIFT_create().detectAndCompute(g2, None)
    res = {"keypoints": 0 if kp is None else len(kp), "regions": [], "detected": False}
    if des is None or len(kp) < 10:
        res["seconds"] = round(time.perf_counter() - t0, 2)
        return res
    pts = np.array([k.pt for k in kp], np.float32)
    knn = cv2.BFMatcher(cv2.NORM_L2).knnMatch(des, des, k=3)  # neighbour 0 is the keypoint itself
    pairs = []
    for i, m in enumerate(knn):
        if len(m) < 3:
            continue
        a, b = m[1], m[2]
        j = a.trainIdx
        if j != i and a.distance < ratio * b.distance and i < j and np.linalg.norm(pts[i] - pts[j]) > min_dist:
            pairs.append((i, j))
    res["matched_pairs"] = len(pairs)
    A = np.float32([pts[i] for i, j in pairs]) if pairs else np.zeros((0, 2), np.float32)
    B = np.float32([pts[j] for i, j in pairs]) if pairs else np.zeros((0, 2), np.float32)
    for _ in range(max_regions):
        if len(A) < min_inliers:
            break
        M, inl = cv2.estimateAffinePartial2D(A, B, method=cv2.RANSAC, ransacReprojThreshold=4, maxIters=5000, confidence=0.995)
        if M is None or int(inl.sum()) < min_inliers:
            break
        inl = inl.ravel() == 1
        scale = float(np.hypot(M[0, 0], M[1, 0]))
        rot = float(np.degrees(np.arctan2(M[1, 0], M[0, 0])))
        res["regions"].append({"inliers": int(inl.sum()), "scale": round(scale, 3), "rotation_deg": round(rot, 1),
                               "shift_px": [round(float(M[0, 2] / s)), round(float(M[1, 2] / s))],
                               "region_a": _box(A[inl] / s), "region_b": _box(B[inl] / s)})
        A, B = A[~inl], B[~inl]
    res["detected"] = bool(res["regions"])
    res["seconds"] = round(time.perf_counter() - t0, 2)
    return res


# --------------------------------------------------------------------------------------
# 4. Copy-move detection, block method (DCT features + sorting + shift-vector voting)
# --------------------------------------------------------------------------------------
def _dct_basis(n, k):
    x = np.arange(n)
    return np.array([np.cos((2 * x + 1) * u * np.pi / (2 * n)) * (np.sqrt(1 / n) if u == 0 else np.sqrt(2 / n))
                     for u in range(k)], np.float32)


def copymove_blocks(path, scale=0.5, block=16, stride=2, k=4, q=8.0, neighbours=6, min_shift=24, min_votes=50, min_std=2.0):
    """Classic block matching: overlapping blocks -> low-frequency DCT features -> lexicographic
    sort -> compare neighbours in the sorted list -> vote on the shift vector. Needs an exact
    translation: it does not survive scaling or rotation of the copied region."""
    from numpy.lib.stride_tricks import sliding_window_view as swv
    t0 = time.perf_counter()
    g = cv2.imread(path, cv2.IMREAD_GRAYSCALE)
    g = cv2.resize(g, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA).astype(np.float32)
    C = _dct_basis(block, k)
    win = swv(g, (block, block))[::stride, ::stride]
    ny, nx = win.shape[:2]
    feats = np.empty((ny, nx, k * k), np.float32)
    sd = np.empty((ny, nx), np.float32)
    for y in range(ny):
        blk = win[y]
        feats[y] = np.einsum("ub,xbc,vc->xuv", C, blk, C).reshape(nx, k * k)
        sd[y] = blk.reshape(nx, -1).std(axis=1)
    F = feats.reshape(-1, k * k)
    P = np.stack(np.meshgrid(np.arange(nx), np.arange(ny)), -1).reshape(-1, 2) * stride
    keep = sd.reshape(-1) >= min_std  # flat blocks (sky, wall) match everything: ignore them
    F, P = F[keep], P[keep]
    order = np.lexsort(np.round(F[:, :6] / q).astype(np.int32).T[::-1])
    Fs, Ps = F[order], P[order]
    A_all, B_all = [], []
    for d in range(1, neighbours + 1):
        ok = np.linalg.norm(Fs[d:] - Fs[:-d], axis=1) < q * 0.75
        a, b = Ps[:-d][ok], Ps[d:][ok]
        dv = b - a
        flip = (dv[:, 1] < 0) | ((dv[:, 1] == 0) & (dv[:, 0] < 0))
        a, b = np.where(flip[:, None], b, a), np.where(flip[:, None], a, b)
        far = np.hypot(*(b - a).T) >= min_shift
        A_all.append(a[far])
        B_all.append(b[far])
    res = {"blocks": int(len(F)), "detected": False, "top_votes": [], "regions": []}
    if A_all and sum(len(a) for a in A_all):
        A, B = np.concatenate(A_all), np.concatenate(B_all)
        dv = B - A
        code = (dv[:, 0] + 100000) * 200001 + (dv[:, 1] + 100000)
        u, inv, cnt = np.unique(code, return_inverse=True, return_counts=True)
        top = np.argsort(-cnt)[:3]
        for t in top:
            vec = dv[inv == t][0]
            res["top_votes"].append({"shift_px": [int(round(vec[0] / scale)), int(round(vec[1] / scale))], "votes": int(cnt[t])})
        if cnt[top[0]] >= min_votes:
            sel = inv == top[0]
            ha = (A[sel] + block / 2) / scale
            hb = (B[sel] + block / 2) / scale
            res["regions"].append({"votes": int(cnt[top[0]]), "region_a": _box(ha, 0.04), "region_b": _box(hb, 0.04),
                                   "shift_px": res["top_votes"][0]["shift_px"]})
            res["detected"] = True
    res["seconds"] = round(time.perf_counter() - t0, 2)
    return res


# --------------------------------------------------------------------------------------
# Evaluation helpers + overall analysis
# --------------------------------------------------------------------------------------
def ground_truth_mask(forged_path, original_path, thresh=30):
    """Pixel-difference ground truth (largest changed region), only used to MEASURE the detectors."""
    a = cv2.imread(forged_path).astype(np.int16)
    b = cv2.imread(original_path).astype(np.int16)
    if a.shape != b.shape:
        return None
    d = np.abs(a - b).max(axis=2) > thresh
    d = ndi.binary_closing(d, iterations=5)
    lab, n = ndi.label(d)
    if n == 0:
        return None
    sizes = ndi.sum(d, lab, range(1, n + 1))
    return ndi.binary_fill_holes(lab == 1 + int(np.argmax(sizes)))


def _iou_boxes(a, b):
    x0, y0, x1, y1 = max(a[0], b[0]), max(a[1], b[1]), min(a[2], b[2]), min(a[3], b[3])
    inter = max(0, x1 - x0) * max(0, y1 - y0)
    union = (a[2] - a[0]) * (a[3] - a[1]) + (b[2] - b[0]) * (b[3] - b[1]) - inter
    return inter / union if union else 0.0


def analyze(path, reference=None, original=None):
    """Run all detectors. `reference`: file to compare the JPEG header with. `original`: untouched
    original, used to compute the ground-truth forged region and report IoU."""
    t0 = time.perf_counter()
    out = {"file": os.path.basename(path)}
    out["header"] = analyze_header(path, reference or original)
    gh = ghost_analysis(path)
    mask = gh.pop("_mask")
    out["ghost"] = gh
    out["copymove_sift"] = copymove_sift(path)
    out["copymove_blocks"] = copymove_blocks(path)
    evidence = []
    if gh["detected"]:
        b = gh["best"]
        evidence.append(f"compression-history anomaly at {b['bbox']} (saved before at q~{b['quality']}, contrast {b['contrast']}x)")
    for name, key in (("SIFT", "copymove_sift"), ("block-DCT", "copymove_blocks")):
        for r in out[key]["regions"]:
            evidence.append(f"copy-move ({name}): region {r['region_a']} duplicated at {r['region_b']}"
                            + (f", scale {r['scale']}, rotation {r['rotation_deg']} deg" if "scale" in r else f", shift {r['shift_px']}"))
    out["evidence"] = evidence
    out["header_warnings"] = [m for lvl, m in out["header"]["findings"] if lvl == "warn"]
    out["verdict"] = "TAMPERING SUSPECTED" if evidence else ("metadata differences only" if out["header_warnings"] else "no evidence of tampering found")
    if original:
        gt = ground_truth_mask(path, original)
        if gt is not None:
            ys, xs = np.where(gt)
            gt_box = [int(xs.min()), int(ys.min()), int(xs.max()) + 1, int(ys.max()) + 1]
            ev = {"gt_bbox": gt_box}
            if mask is not None:
                h, w = mask.shape
                gtb = gt[:h * BLOCK, :w * BLOCK].reshape(h, BLOCK, w, BLOCK).mean(axis=(1, 3)) > 0.5
                inter, uni = int((mask & gtb).sum()), int((mask | gtb).sum())
                ev["ghost_iou"] = round(inter / uni, 3) if uni else 0.0
                ev["ghost_precision"] = round(inter / max(1, int(mask.sum())), 3)
                ev["ghost_recall"] = round(inter / max(1, int(gtb.sum())), 3)
            for key in ("copymove_sift", "copymove_blocks"):
                regs = out[key]["regions"]
                if regs:
                    best = max(max(_iou_boxes(r["region_a"], gt_box), _iou_boxes(r["region_b"], gt_box)) for r in regs)
                    ev[key + "_bbox_iou"] = round(best, 3)
            out["evaluation"] = ev
    out["seconds"] = round(time.perf_counter() - t0, 2)
    out["_ghost_mask"] = mask
    return out


def render_overlay(path, result, out_path, max_side=1600):
    """Save the image with detected regions drawn on it (red: compression anomaly,
    green/blue: the two copies found by copy-move detection)."""
    im = cv2.imread(path)
    s = min(1.0, max_side / max(im.shape[:2]))
    im = cv2.resize(im, None, fx=s, fy=s, interpolation=cv2.INTER_AREA)
    mask = result.get("_ghost_mask")
    if mask is not None:
        m = cv2.resize(mask.astype(np.uint8), (int(mask.shape[1] * BLOCK * s), int(mask.shape[0] * BLOCK * s)), interpolation=cv2.INTER_NEAREST)
        ov = im.copy()
        ov[:m.shape[0], :m.shape[1]][m > 0] = (0, 0, 255)
        im = cv2.addWeighted(ov, 0.35, im, 0.65, 0)
    thick = max(2, int(4 * s * 2))
    for key, color in (("copymove_sift", (0, 200, 0)), ("copymove_blocks", (255, 120, 0))):
        for r in result[key]["regions"]:
            for tag, reg in (("A", r["region_a"]), ("B", r["region_b"])):
                p0, p1 = (int(reg[0] * s), int(reg[1] * s)), (int(reg[2] * s), int(reg[3] * s))
                cv2.rectangle(im, p0, p1, color, thick)
                cv2.putText(im, f"{key[9:]}-{tag}", (p0[0], max(20, p0[1] - 8)), cv2.FONT_HERSHEY_SIMPLEX, 0.8, color, 2)
    cv2.imwrite(out_path, im)
    return out_path
