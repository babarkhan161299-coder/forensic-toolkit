import json
import os
import tempfile
import unittest

from dftk import evaluation, jpegcheck, testimage
from dftk.carve import Carver, HANDLERS, bgc


class RawCarvingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.img = os.path.join(cls.tmp.name, "raw.img")
        cls.truth = testimage.make_raw_image(cls.img)
        cls.tp = cls.img + ".truth.json"

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_carver(self, use_bgc):
        c = Carver(self.img, 0, 512, 64, use_bgc=use_bgc)
        res = c.carve()
        return c, res, *evaluation.evaluate_carving(self.tp, res)

    def test_plain_carving_misses_fragmented_files(self):
        c, res, rows, s = self.run_carver(False)
        self.assertEqual(s["by_bgc"], 0)
        self.assertEqual(s["recovered_exactly"], 5)           # only the contiguous files
        self.assertEqual(s["carved_not_in_truth"], 0)

    def test_bgc_recovers_all_fragmented_files_exactly(self):
        c, res, rows, s = self.run_carver(True)
        self.assertEqual(s["recovered_exactly"], s["carvable_files"])
        self.assertEqual(s["by_bgc"], 6)
        self.assertEqual(s["decoys_accepted"], 0)
        self.assertEqual(s["carved_not_in_truth"], 0)          # no false positives

    def test_bgc_finds_the_true_gap_size(self):
        c, res, rows, s = self.run_carver(True)
        for r in rows:
            if r["method"] == "bgc":
                expected = int(next(t for t in self.truth["files"] if t["path"] == r["path"])["scenario"].split("gap ")[1].rstrip(")"))
                self.assertEqual(r["gap"], expected, r["path"])


class ValidatorTests(unittest.TestCase):
    def test_png_zip_pdf_reject_damage(self):
        samples = {"png": testimage._synth_png(1, 100, 80), "zip": testimage._synth_zip(2, 2, 3000),
                   "pdf": testimage._synth_pdf(3, 2, flate=True)}
        for name, data in samples.items():
            h = HANDLERS[name]
            self.assertEqual(h.validate(data), len(data), name)
            bad = bytearray(data)
            bad[len(bad) // 2] ^= 0xFF
            self.assertIsNone(h.validate(bytes(bad)), name)

    def test_jpeg_decoder_accepts_and_rejects(self):
        d = testimage.synth_jpeg(1, 320, 240)
        self.assertEqual(jpegcheck.validate_full(d), len(d))
        self.assertIsNone(jpegcheck.validate_full(d[:-3]))
        self.assertIsNone(jpegcheck.validate_full(d[:5000] + d[8000:]))   # 3000 bytes removed

    def test_bgc_on_a_synthetic_jpeg_stream(self):
        import numpy as np
        cs = 512
        d = testimage.synth_jpeg(2, 320, 240)
        n = -(-len(d) // cs)
        i, gap = n // 2, 17
        h = HANDLERS["jpeg"]
        fillers = {"zeros": b"\x00" * (gap * cs), "constant": b"\x11" * (gap * cs),
                   "random": testimage._filler(5, gap * cs),
                   "ascii text": (b"The quick brown fox jumps over the lazy dog. " * 200)[:gap * cs]}
        for name, filler in fillers.items():
            stream = d[:i * cs] + filler + d[i * cs:] + b"\x00" * 4096
            res = bgc(h, stream, cs, 40, session=h.session(stream))
            self.assertEqual(res.get("data"), d, name)
            self.assertEqual((res["base_clusters"], res["gap"]), (i, gap), name)


class FatImageCarvingTest(unittest.TestCase):
    def test_carving_a_fat32_image_recovers_fragmented_deleted_file(self):
        with tempfile.TemporaryDirectory() as d:
            img = os.path.join(d, "demo.img")
            tr = testimage.make_demo_image(img)
            from dftk.fat32 import Fat32
            with Fat32(img, tr["partition_start_lba"] * 512) as fs:
                off, cs = fs.offset + fs.data_start, fs.cluster_size
            res = Carver(img, off, cs, 64, types=["jpeg"]).carve()
            got = {r.sha256: r for r in res}
            for scenario in ("deleted-intact", "deleted-fragmented", "active-fragmented"):
                for t in [f for f in tr["files"] if f["scenario"] == scenario and f["path"].endswith(".JPG")]:
                    self.assertIn(t["sha256"], got, t["path"])
            frag = next(f for f in tr["files"] if f["scenario"] == "deleted-fragmented")
            self.assertEqual(got[frag["sha256"]].method, "bgc")
            self.assertEqual(got[frag["sha256"]].gap, 20)
            over = next(f for f in tr["files"] if f["scenario"] == "deleted-then-overwritten")
            self.assertNotIn(over["sha256"], got)       # header cluster was overwritten: not carvable


if __name__ == "__main__":
    unittest.main()
