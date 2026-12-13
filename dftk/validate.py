"""Content validation: does a recovered/carved file still look like a valid file?

Used by the FAT32 recovery module now and by the carving module later.
A recovered file can have the right size and still contain wrong data
(e.g. fragmented file recovered as if contiguous), so metadata alone is not enough.
"""
import io
import zipfile

SIGNATURES = [
    (b"\xff\xd8\xff", "JPEG"),
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"GIF87a", "GIF"),
    (b"GIF89a", "GIF"),
    (b"%PDF-", "PDF"),
    (b"PK\x03\x04", "ZIP"),
    (b"BM", "BMP"),
]


def detect_type(data):
    """Return file type name from the first bytes (header signature) or None."""
    for sig, name in SIGNATURES:
        if data.startswith(sig):
            return name
    return None


def _image_decode(data):
    from PIL import Image
    im = Image.open(io.BytesIO(data))
    im.load()  # full decode: raises on truncated / broken data


def validate(name, data):
    """Return (status, reason). status: 'valid' | 'corrupt' | 'unchecked'."""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext in ("jpg", "jpeg"):
        if not data.startswith(b"\xff\xd8"):
            return "corrupt", "missing JPEG start marker (FFD8)"
        if not data.endswith(b"\xff\xd9"):
            return "corrupt", "missing JPEG end marker (FFD9)"
        try:
            _image_decode(data)
        except Exception as e:  # PIL raises several error types
            return "corrupt", f"decode error: {type(e).__name__}"
        return "valid", "JPEG markers present and image decodes"
    if ext == "png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            return "corrupt", "missing PNG signature"
        if b"IEND" not in data[-16:]:
            return "corrupt", "missing IEND chunk"
        try:
            _image_decode(data)
        except Exception as e:
            return "corrupt", f"decode error: {type(e).__name__}"
        return "valid", "PNG structure and decode OK"
    if ext == "zip":
        try:
            bad = zipfile.ZipFile(io.BytesIO(data)).testzip()
        except Exception as e:
            return "corrupt", f"zip error: {type(e).__name__}"
        return ("corrupt", f"bad member {bad}") if bad else ("valid", "zip CRCs OK")
    if ext == "pdf":
        if not data.startswith(b"%PDF-"):
            return "corrupt", "missing %PDF header"
        if b"%%EOF" not in data[-1024:]:
            return "corrupt", "missing %%EOF trailer"
        return "valid", "PDF header and trailer present"
    if ext in ("txt", "log", "csv", "md"):
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return "corrupt", "not valid UTF-8 text"
        return "valid", "valid UTF-8 text"
    return "unchecked", f"no validator for .{ext}" if ext else "no extension"
