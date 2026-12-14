import io
import os
import tempfile
import unittest

import cv2
import numpy as np
from PIL import Image

from dftk import forgery


def fractal(seed, size=900):
    """Textured test picture (random multi-scale noise): plenty of keypoints, no repeated content."""
    rng = np.random.default_rng(seed)
    img = np.zeros((size, size, 3), np.float32)
    for octave, amp in ((8, 90), (16, 60), (32, 40), (64, 25), (128, 12)):
        small = rng.random((size // octave + 2, size // octave + 2, 3)).astype(np.float32)
        img += amp * cv2.resize(small, (size, size), interpolation=cv2.INTER_CUBIC)
    return np.clip(img, 0, 255).astype(np.uint8)


def save(arr, path, q):
    Image.fromarray(arr).save(path, "JPEG", quality=q)


class ForgeryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        base = fractal(1)
        # "camera" original: saved once at quality 85, then decoded again
        save(base, f"{d}/camera.jpg", 85)
        with Image.open(f"{d}/camera.jpg") as f:
            cam = np.asarray(f.convert("RGB")).copy()
        cls.camera = f"{d}/camera.jpg"
        # splice: paste a patch from another picture, re-save at a higher quality
        sp = cam.copy()
        patch = cv2.resize(fractal(2, 700), (300, 300), interpolation=cv2.INTER_AREA)
        sp[300:600, 450:750] = patch
        save(sp, f"{d}/splice.jpg", 93)
        cls.splice = f"{d}/splice.jpg"
        # exact copy-move (translation only) and scaled copy-move
        cm = cam.copy()
        cm[100:260, 100:260] = cam[500:660, 600:760]
        save(cm, f"{d}/copy_exact.jpg", 93)
        cls.copy_exact = f"{d}/copy_exact.jpg"
        cs = cam.copy()
        src = cam[500:700, 100:300]
        cs[150:150 + 260, 450:450 + 260] = cv2.resize(src, (260, 260), interpolation=cv2.INTER_CUBIC)
        save(cs, f"{d}/copy_scaled.jpg", 93)
        cls.copy_scaled = f"{d}/copy_scaled.jpg"
        cls.resave = f"{d}/resave.jpg"
        with Image.open(cls.camera) as f:
            f.save(cls.resave, "JPEG", quality=93)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_quality_estimation_matches_libjpeg(self):
        for q in (50, 75, 90, 95):
            buf = io.BytesIO()
            Image.fromarray(fractal(3, 64)).save(buf, "JPEG", quality=q)
            buf.seek(0)
            with Image.open(buf) as f:
                est, err = forgery.quality_from_table(list(f.quantization[0]))
            self.assertEqual((est, err), (q, 0))

    def test_header_reference_comparison(self):
        h = forgery.analyze_header(self.splice, reference=self.camera)
        warns = [m for lvl, m in h["findings"] if lvl == "warn"]
        self.assertTrue(any("Quantization tables differ" in m for m in warns))
        self.assertEqual(h["estimated_quality"], 93)

    def test_authentic_image_is_clean(self):
        for p in (self.camera, self.resave):
            r = forgery.analyze(p)
            self.assertFalse(r["ghost"]["detected"], p)
            self.assertFalse(r["copymove_sift"]["detected"], p)
            self.assertFalse(r["copymove_blocks"]["detected"], p)
            self.assertEqual(r["evidence"], [], p)

    def test_splice_localised_by_compression_history(self):
        r = forgery.analyze(self.splice, original=self.camera)
        self.assertTrue(r["ghost"]["detected"])
        self.assertGreaterEqual(r["evaluation"]["ghost_iou"], 0.5)
        self.assertFalse(r["copymove_sift"]["detected"])

    def test_exact_copy_move_found_by_both_methods(self):
        r = forgery.analyze(self.copy_exact)
        self.assertTrue(r["copymove_sift"]["detected"])
        self.assertTrue(r["copymove_blocks"]["detected"])
        shift = r["copymove_blocks"]["regions"][0]["shift_px"]
        self.assertLessEqual(abs(abs(shift[0]) - 500), 6)
        self.assertLessEqual(abs(abs(shift[1]) - 400), 6)

    def test_scaled_copy_move_needs_keypoints(self):
        r = forgery.analyze(self.copy_scaled)
        self.assertTrue(r["copymove_sift"]["detected"])
        sc = r["copymove_sift"]["regions"][0]["scale"]
        self.assertTrue(abs(sc - 1.3) < 0.15 or abs(sc - 1 / 1.3) < 0.1, sc)
        self.assertFalse(r["copymove_blocks"]["detected"])      # block matching cannot follow a scale change

    def test_overlay_is_written(self):
        r = forgery.analyze(self.copy_exact)
        out = os.path.join(self.tmp.name, "ov.png")
        forgery.render_overlay(self.copy_exact, r, out)
        self.assertTrue(os.path.getsize(out) > 1000)


if __name__ == "__main__":
    unittest.main()
