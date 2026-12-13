import hashlib
import json
import os
import tempfile
import unittest

from dftk import evaluation, hashing, partitions, testimage
from dftk.fat32 import Fat32, FatError, lfn_checksum
from dftk.validate import validate


class DemoImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.img = os.path.join(cls.tmp.name, "demo.img")
        cls.truth = testimage.make_demo_image(cls.img)
        cls.truth_path = cls.img + ".truth.json"
        cls.fs = Fat32(cls.img, cls.truth["partition_start_lba"] * 512)
        cls.entries = cls.fs.entries()

    @classmethod
    def tearDownClass(cls):
        cls.fs.close()
        cls.tmp.cleanup()

    def by_scenario(self, scenario):
        t = next(f for f in self.truth["files"] if f["scenario"] == scenario)
        e = next(e for e in self.entries
                 if e.parent.lower() == t["path"].rpartition("/")[0].lower()
                 and e.size == t["size"] and e.name.lower()[1:] == t["path"].rpartition("/")[2].lower()[1:])
        return t, e

    def test_mbr_partition(self):
        info = partitions.parse_partitions(self.img)
        self.assertEqual(info["scheme"], "MBR")
        self.assertEqual(len(info["partitions"]), 1)
        self.assertEqual(info["partitions"][0]["start_lba"], 2048)
        self.assertEqual(info["warnings"], [])

    def test_boot_sector(self):
        i = self.fs.info()
        self.assertEqual((i["bytes_per_sector"], i["sectors_per_cluster"], i["fats"]), (512, 1, 2))
        self.assertEqual(i["label"], "DFTKTEST")
        self.assertTrue(i["fat_copies_match"])

    def test_active_files_extract_exactly(self):
        for t in self.truth["files"]:
            if t["state"] != "active":
                continue
            e = next(x for x in self.entries if x.path == t["path"])
            r = self.fs.recover(e)
            self.assertEqual(r.status, "ACTIVE", t["path"])
            self.assertEqual(hashlib.sha256(r.data).hexdigest(), t["sha256"], t["path"])

    def test_fragmented_active_file_follows_fat_chain(self):
        t, e = self.by_scenario("active-fragmented")
        r = self.fs.recover(e)
        self.assertNotEqual(r.clusters, list(range(r.clusters[0], r.clusters[0] + len(r.clusters))))
        self.assertEqual(hashlib.sha256(r.data).hexdigest(), t["sha256"])

    def test_deleted_long_name_restored(self):
        e = next(x for x in self.entries if x.deleted and x.size == 1980)
        self.assertEqual(e.name, "secret_plan.txt")

    def test_deleted_short_name_first_char_lost(self):
        e = next(x for x in self.entries if x.deleted and x.name.startswith("_MG_0002"))
        self.assertEqual(e.name, "_MG_0002.JPG")

    def test_deleted_intact_recovered_exactly(self):
        for sc in ("deleted-intact",):
            for t in [f for f in self.truth["files"] if f["scenario"] == sc]:
                e = next(x for x in self.entries if x.deleted and x.size == t["size"])
                r = self.fs.recover(e)
                self.assertEqual(r.status, "RECOVERABLE")
                self.assertEqual(hashlib.sha256(r.data).hexdigest(), t["sha256"])
                self.assertEqual(r.content[0], "valid")

    def test_overwritten_detected(self):
        t, e = self.by_scenario("deleted-then-overwritten")
        r = self.fs.recover(e)
        self.assertEqual(r.status, "PARTIAL")
        self.assertNotEqual(hashlib.sha256(r.data).hexdigest(), t["sha256"])
        self.assertEqual(r.content[0], "corrupt")

    def test_deleted_fragmented_not_silently_accepted(self):
        t, e = self.by_scenario("deleted-fragmented")
        r = self.fs.recover(e)
        self.assertNotEqual(hashlib.sha256(r.data).hexdigest(), t["sha256"])
        self.assertEqual(r.content[0], "corrupt")  # content check catches the wrong data

    def test_evaluation_summary(self):
        results = [self.fs.recover(e) for e in self.entries if e.deleted and not e.is_dir]
        rows, s = evaluation.evaluate(self.truth_path, results)
        self.assertEqual(s["deleted_files"], 4)
        self.assertEqual(s["recovered_exactly"], 2)
        self.assertEqual(s["wrong_but_status_recoverable"], 0)

    def test_image_not_modified(self):
        before = hashing.hash_file(self.img)["sha256"]
        for e in self.entries:
            if not e.is_dir:
                self.fs.recover(e)
        after = hashing.hash_file(self.img)["sha256"]
        self.assertEqual(before, after)


class OtherTests(unittest.TestCase):
    def test_gpt_image(self):
        with tempfile.TemporaryDirectory() as d:
            img = os.path.join(d, "g.img")
            tr = testimage.make_demo_image(img, "gpt")
            info = partitions.parse_partitions(img)
            self.assertTrue(info["scheme"].startswith("GPT"))
            self.assertTrue(info["gpt_header_crc_ok"] and info["gpt_entries_crc_ok"] and info["gpt_backup_present"])
            self.assertEqual(info["partitions"][0]["start_lba"], 2048)
            off, _ = partitions.find_fat32(img)
            with Fat32(img, off) as fs:
                self.assertEqual(len([e for e in fs.entries() if e.deleted]), 4)

    def test_gpt_tampering_detected(self):
        with tempfile.TemporaryDirectory() as d:
            img = os.path.join(d, "g.img")
            testimage.make_demo_image(img, "gpt")
            with open(img, "r+b") as f:
                f.seek(1024 + 32)  # change first LBA of partition 1
                f.write(b"\x01")
            info = partitions.parse_partitions(img)
            self.assertFalse(info["gpt_entries_crc_ok"])
            self.assertTrue(any("CRC32" in w for w in info["warnings"]))

    def test_garbage_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "junk.img")
            with open(p, "wb") as f:
                f.write(os.urandom(100000))
            with self.assertRaises(FatError):
                Fat32(p)
            self.assertEqual(partitions.parse_partitions(p)["partitions"], [])

    def test_lfn_checksum_known_value(self):
        self.assertNotEqual(lfn_checksum(b"README  TXT"), lfn_checksum(b"_EADME  TXT"))

    def test_validate(self):
        self.assertEqual(validate("a.jpg", b"\xff\xd8junk")[0], "corrupt")
        self.assertEqual(validate("a.txt", b"hello")[0], "valid")
        self.assertEqual(validate("a.bin", b"x")[0], "unchecked")


if __name__ == "__main__":
    unittest.main()
