from pathlib import Path
import hashlib
import re
import struct

root = Path(__file__).resolve().parent
source = root / "vendor/fav/usermode/driver_blob.h"
out = root / "build/AegisSpoofer.sys"
text = source.read_text(encoding="utf-8")
match = re.search(r"g_driverSys\[\]\s*=\s*\{(.*?)\};", text, re.S)
if not match:
    raise SystemExit("Embedded driver array not found")
data = bytes(int(value, 16) for value in re.findall(r"0x([0-9A-Fa-f]{1,2})", match.group(1)))
if data[:2] != b"MZ":
    raise SystemExit("Embedded driver is not a PE image")
pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
if data[pe_offset:pe_offset + 4] != b"PE\0\0":
    raise SystemExit("Invalid PE signature")
machine, sections = struct.unpack_from("<HH", data, pe_offset + 4)
optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
magic = struct.unpack_from("<H", data, pe_offset + 24)[0]
if machine != 0x8664 or magic != 0x20B:
    raise SystemExit("Driver is not a 64-bit PE image")
out.parent.mkdir(parents=True, exist_ok=True)
out.write_bytes(data)
print(f"Created: {out}")
print(f"Size: {len(data):,} bytes")
print(f"Sections: {sections}; optional-header size: {optional_size}")
print(f"SHA-256: {hashlib.sha256(data).hexdigest()}")
