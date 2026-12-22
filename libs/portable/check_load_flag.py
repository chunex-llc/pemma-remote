#!/usr/bin/env python3
"""Prints the DependentLoadFlags of a Windows program (0x800 = LOAD_LIBRARY_SEARCH_SYSTEM32)."""
import struct
import sys

data = open(sys.argv[1], "rb").read()
pe = struct.unpack_from("<I", data, 0x3C)[0]
assert data[pe:pe + 4] == b"PE\0\0", "not a PE file"
opt = pe + 24
magic = struct.unpack_from("<H", data, opt)[0]
# Data directories start at 112 (PE32+) or 96 (PE32); the load config is entry 10.
dirs = opt + (112 if magic == 0x20B else 96)
rva, size = struct.unpack_from("<II", data, dirs + 10 * 8)
assert rva and size, "no load configuration directory"
sections = struct.unpack_from("<H", data, pe + 6)[0]
opt_size = struct.unpack_from("<H", data, pe + 20)[0]
table = opt + opt_size
offset = None
for i in range(sections):
    name, vsize, vaddr, rawsize, rawptr = struct.unpack_from("<8sIIII", data, table + i * 40)
    if vaddr <= rva < vaddr + max(vsize, rawsize):
        offset = rva - vaddr + rawptr
        break
assert offset is not None, "load configuration is in no section"
# IMAGE_LOAD_CONFIG_DIRECTORY64: ... ProcessHeapFlags(4) CSDVersion(2) DependentLoadFlags(2) at 78.
# (PE32 has a different layout, and this program is 64-bit only.)
assert magic == 0x20B, "expected a 64-bit program"
print(hex(struct.unpack_from("<H", data, offset + 78)[0]))
