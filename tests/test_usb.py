import json
import os
import tempfile
import unittest
from datetime import datetime, timezone

from dftk import testimage, timeline, usblog
from dftk.fat32 import Fat32

SLIDE_2003 = ("The UMDF Host Process ({6a60bcf1-264a-4dcd-a30e-ac90419427c0}) has been asked to load drivers for device "
              "SWD\\WPDBUSENUM\\_??_USBSTOR#DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00#4C530001191023112070&0#{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}.")
SLIDE_2102 = ("Forwarded a finished Pnp or Power operation (27, 1) to the lower driver for device SWD\\WPDBUSENUM\\_??_USBSTOR#DISK&VEN_SANDISK"
              "&PROD_ULTRA&REV_1.00#4C530001191023112070&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b} with status 0x0.")


class ParsingTests(unittest.TestCase):
    def test_messages_from_the_course_slides(self):
        t = usblog.parse_time("2017-03-27T21:02:14.1234567Z")
        e = usblog._make_event(t, 2003, SLIDE_2003)
        self.assertEqual(e.device, {"vendor": "SANDISK", "product": "ULTRA", "revision": "1.00", "serial": "4C530001191023112070"})
        e2 = usblog._make_event(t, 2102, SLIDE_2102)
        self.assertEqual(e2.op, (27, 1))

    def test_time_formats(self):
        z = usblog.parse_time("2026-11-18T23:41:05.5Z")
        self.assertEqual((z.hour, z.tzinfo), (23, timezone.utc))
        self.assertEqual(usblog.parse_time("2026-11-19 07:41:05", 8).hour, 23)           # local time, UTC+8
        self.assertEqual(usblog.parse_time("3/27/2017 9:03:06 PM").hour, 21)
        self.assertEqual(usblog.parse_time("2026-11-19T07:41:05+08:00").hour, 23)
        with self.assertRaises(usblog.LogError):
            usblog.parse_time("yesterday evening")

    def test_utf16_and_csv_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            xml = os.path.join(d, "u16.xml")
            xml8 = os.path.join(d, "u8.xml")
            testimage.make_usb_case(os.path.join(d, "c"), noise_events=50)
            with open(os.path.join(d, "c_events.xml"), encoding="utf-8") as f:
                text = f.read()
            with open(xml, "w", encoding="utf-16") as f:      # what PowerShell redirection produces
                f.write(text)
            self.assertEqual(usblog.analyze_file(xml)["events"], usblog.analyze_file(os.path.join(d, "c_events.xml"))["events"])
            csvp = os.path.join(d, "e.csv")
            with open(csvp, "w", encoding="utf-8") as f:
                f.write("TimeCreated,Id,Message\n")
                f.write(f'11/18/2026 11:41:05 PM,2003,"{SLIDE_2003}"\n')
                f.write(f'11/18/2026 11:52:48 PM,2102,"{SLIDE_2102}"\n')
            r = usblog.analyze_file(csvp)
            self.assertEqual(r["devices"][0]["sessions"][0]["duration_s"], 703.0)
            bad = os.path.join(d, "bad.csv")
            with open(bad, "w") as f:
                f.write("a,b\n1,2\n")
            with self.assertRaises(usblog.LogError):
                usblog.analyze_file(bad)


class CaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.prefix = os.path.join(cls.tmp.name, "case")
        cls.truth = testimage.make_usb_case(cls.prefix, noise_events=1000)
        cls.report = usblog.analyze_file(cls.prefix + "_events.xml")
        cls.fs = Fat32(cls.prefix + ".img", cls.truth["partition_start_lba"] * 512)

    @classmethod
    def tearDownClass(cls):
        cls.fs.close()
        cls.tmp.cleanup()

    def sessions(self, report=None):
        r = report or self.report
        return [s | {"vendor": d["vendor"], "product": d["product"], "serial": d["serial"]} for d in r["devices"] for s in d["sessions"]]

    def test_devices_and_sessions(self):
        by = {d["serial"]: d for d in self.report["devices"]}
        self.assertEqual(set(by), {"4C530001191023112070", "001CC0EC34A7F0A1", "AA00000000000489"})
        self.assertEqual(len(by["4C530001191023112070"]["sessions"]), 2)
        k = by["001CC0EC34A7F0A1"]["sessions"][0]
        self.assertEqual(k["connected_utc"], datetime(2026, 11, 18, 23, 41, 5, tzinfo=timezone.utc))
        self.assertEqual(k["duration_s"], 703.0)
        self.assertTrue(by["AA00000000000489"]["orphan_removal"])
        self.assertEqual(by["AA00000000000489"]["sessions"], [])

    def test_wrong_remove_code_falls_back_to_estimate(self):
        r = usblog.analyze_file(self.prefix + "_events.xml", remove_code=99)
        k = next(d for d in r["devices"] if d["serial"] == "001CC0EC34A7F0A1")["sessions"][0]
        self.assertIn("estimated", k["end_method"])

    def test_copied_files_found_even_after_deletion(self):
        found = {a["path"].rsplit("/", 1)[-1] for a in timeline.find_anomalies(self.fs, 8) if a["kind"] == "copied?"}
        self.assertEqual(found, set(self.truth["expected_copied"]))
        flagged = {a["path"] for a in timeline.find_anomalies(self.fs, 8)}
        self.assertNotIn("holiday.jpg", flagged)                  # old personal file: nothing unusual

    def test_correlation_with_correct_time_zone(self):
        corr = timeline.correlate(timeline.build_timeline(self.fs, 8), self.sessions())
        created = {p.rsplit("/", 1)[-1] for c in corr for p in c["created"]}
        self.assertEqual(created, set(self.truth["expected_created_in_session"]))
        hit = next(c for c in corr if "KINGSTON" in c["device"])
        self.assertEqual(sum(1 for deleted in hit["created"].values() if deleted), 3)

    def test_wrong_time_zone_breaks_the_correlation(self):
        corr = timeline.correlate(timeline.build_timeline(self.fs, 0), self.sessions())
        self.assertEqual(sum(len(c["created"]) for c in corr), 0)   # FAT local time was taken as UTC

    def test_parsing_speed(self):
        with tempfile.TemporaryDirectory() as d:
            testimage.make_usb_case(os.path.join(d, "big"), noise_events=10000)
            r = usblog.analyze_file(os.path.join(d, "big_events.xml"))
            self.assertGreater(r["events"], 10000)
            self.assertLess(r["parse_seconds"], 20)


if __name__ == "__main__":
    unittest.main()
