# DFTK - Digital Forensics Toolkit

Course project for **Data Recovery and Digital Forensics** (final report, December 2026).
Author: **Hussain Babar**, student ID **202614090106**.

DFTK is a command-line digital forensics toolkit written in Python. Its functions follow the topics of the course:
integrity checking, partition and FAT32 analysis with deleted-file recovery, file carving including
fragmented files (bi-fragmentation gap carving), image forgery detection, and USB-device evidence from
Windows event logs with a file-system timeline.

All tools are **read-only**: they never modify the evidence. Every module comes with a generator of
test data **with known ground truth**, so recovery rates and detection accuracy are measured, not assumed.

## Modules

| # | Module | Course topic | Main commands |
|---|--------|--------------|---------------|
| 1 | Evidence integrity | hash verification, case study | `hash` |
| 2 | Partitions and FAT32 | MBR/GPT, FAT, directory entries, deleted files | `parts`, `fat32 info/ls/recover` |
| 3 | File carving | header/footer carving, BGC, object validation | `carve` |
| 4 | Image forgery detection | copy-move, JPEG header, compression history | `forgery`, `forgery-control` |
| 5 | USB events and timeline | Event IDs 2003/2100/2102, MACE timestamps | `usb-log`, `timeline` |

Test-data generators: `mkimage` (FAT32 image), `mkraw` (raw image for carving), `mkusb` (USB stick + event log).

## Install

Python 3.10 or newer (developed with 3.12) on Windows, Linux or macOS.

```
git clone https://github.com/babarkhan161299-coder/forensic-toolkit.git
cd forensic-toolkit
python -m pip install -r requirements.txt
```

## Quick start

```
python -m dftk --help

# 1. integrity
python -m dftk hash photo.jpg
python -m dftk hash photo.jpg --compare other.jpg
python -m dftk hash photo.jpg --record evidence_log.jsonl --case CASE-001 --examiner "Name"

# 2. partitions, FAT32, deleted files (demo image with ground truth)
python -m dftk mkimage demo.img
python -m dftk parts demo.img
python -m dftk fat32 ls demo.img
python -m dftk fat32 recover demo.img --out recovered --truth demo.img.truth.json

# 3. carving: plain header/footer versus BGC for fragmented files
python -m dftk mkraw raw.img
python -m dftk carve raw.img --no-bgc --out carved_plain --truth raw.img.truth.json
python -m dftk carve raw.img --out carved_bgc --truth raw.img.truth.json
python -m dftk carve demo.img --fat --types jpeg --out carved_demo

# 4. image forgery
python -m dftk forgery suspect.jpg --original original.jpg --out forgery_out
python -m dftk forgery-control original.jpg

# 5. USB evidence
python -m dftk mkusb usbdemo/usb_case
python -m dftk usb-log usbdemo/usb_case_events.xml --tz-offset 8
python -m dftk timeline usbdemo/usb_case.img --usb-log usbdemo/usb_case_events.xml --tz-offset 8 --truth usbdemo/usb_case.truth.json
```

To analyse a real Windows log, enable *Applications and Services Logs > Microsoft > Windows >
DriverFrameworks-UserMode > Operational*, then export it with
`wevtutil qe Microsoft-Windows-DriverFrameworks-UserMode/Operational /f:xml /rd:true > usb.xml`.

## Tests

```
python -m unittest discover -s tests
```

42 unit tests (hashing 3, partitions/FAT32 16, carving 7, forgery 7, USB/timeline 9). Some tests search thousands of
gap candidates and take several minutes on a slow machine.

## Project layout

```
dftk/
  hashing.py      module 1  hashes, verification, evidence records
  partitions.py   module 2  MBR / GPT parser (CRC checks, overlap checks)
  fat32.py        module 2  FAT32 parser, long names, deleted-file recovery
  validate.py     module 2  content validation of recovered files
  carve.py        module 3  signature carving, BGC, PNG/ZIP/PDF/BMP handlers
  jpegcheck.py    module 3  baseline-JPEG entropy decoder used as validator
  forgery.py      module 4  copy-move (SIFT and block DCT), compression history, JPEG header
  usblog.py       module 5  event-log parser and USB sessions
  timeline.py     module 5  MACE timeline, anomalies, correlation with USB sessions
  evaluation.py             comparison of results with ground truth
  testimage.py              generators of test images and logs with ground truth
  cli.py                    command-line interface
tests/                      unit tests
```

## Results (measured on the author's laptop)

| Test | Result |
|------|--------|
| Raw image, 11 carvable files, plain header/footer carving | 5 of 11 recovered exactly |
| Same image with BGC | **11 of 11** recovered exactly, 0 false positives, truncated decoy rejected |
| FAT32 image, 4 JPEGs (2 contiguous, 2 fragmented) carved with BGC | 4 of 4, gap size 20 found for both fragmented files |
| Copy-move, SIFT (scaled copy, scale 1.43) | detected, box IoU 0.82 |
| Copy-move, block DCT (exact copy) | detected, 98 votes, box IoU 0.97 |
| Splice localisation (compression history) | IoU 0.96 |
| Authentic re-saves of the original | 0 of 2 false alarms |
| USB case: files created during the suspect session | precision 1.0, recall 1.0 |

## Known limitations

* BGC handles **two** fragments (one gap); files in three or more pieces are not recovered.
* The compression-history detector needs a region of at least 1.5 % of the image; small pasted objects are missed.
* Block-based copy-move detection fails on scaled or rotated copies (the SIFT method handles them).
* Resampling detection was tested and did not work on strongly JPEG-compressed images, so it is not included.
* FAT32 only (no NTFS `$SI`/`$FN` timestamp comparison); recovery of deleted files assumes contiguous storage.
* FAT timestamps are local time, event logs are UTC: the time-zone offset must be given (`--tz-offset`).

## Use of AI assistance

The design and code of this toolkit were developed with the help of an AI assistant (Claude, by Anthropic), as allowed
by the course rules. The author chose the project scope, prepared the forged test photographs, ran every command and test
on his own computer, collected the measurements, and verified the results.
