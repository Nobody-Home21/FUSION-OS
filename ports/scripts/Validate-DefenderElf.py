#!/usr/bin/env python3
import pathlib
import struct
import sys

USER_MINIMUM = 0x0000008000000000
USER_MAXIMUM = 0x000000FFFFFFFFFF
MAXIMUM_IMAGE_BYTES = 512 * 1024 * 1024
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PF_X = 1
PF_W = 2
PF_R = 4


def fail(message: str) -> None:
    raise SystemExit(message)


def validate(path: pathlib.Path) -> None:
    data = path.read_bytes()
    if len(data) < 64:
        fail(f"{path}: truncated ELF header")
    identity = data[:16]
    if identity[:4] != b"\x7fELF" or identity[4:7] != bytes((2, 1, 1)):
        fail(f"{path}: expected ELF64 little-endian current-version image")
    fields = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    elf_type, machine, version, entry, phoff, _, _, ehsize, phentsize, phnum, _, _, _ = fields
    if elf_type != 2 or machine != 62 or version != 1:
        fail(f"{path}: expected x86-64 ET_EXEC")
    if ehsize < 64 or phentsize < 56 or phnum == 0 or phnum > 128:
        fail(f"{path}: invalid program-header table")
    table_bytes = phentsize * phnum
    if phoff < ehsize or phoff + table_bytes > len(data):
        fail(f"{path}: program-header table is out of bounds")

    loads: list[tuple[int, int, int]] = []
    total_memory = 0
    entry_is_executable = False
    for index in range(phnum):
        offset = phoff + index * phentsize
        p_type, flags, file_offset, virtual, _, file_size, memory_size, alignment = struct.unpack_from(
            "<IIQQQQQQ", data, offset
        )
        if p_type in (PT_DYNAMIC, PT_INTERP):
            fail(f"{path}: dynamic loader metadata is not permitted")
        if p_type != PT_LOAD:
            continue
        if flags & ~(PF_R | PF_W | PF_X):
            fail(f"{path}: unsupported segment flags")
        if (flags & (PF_W | PF_X)) == (PF_W | PF_X):
            fail(f"{path}: writable-executable segment")
        if memory_size < file_size or file_offset + file_size > len(data):
            fail(f"{path}: segment file range is invalid")
        if virtual < USER_MINIMUM or virtual > USER_MAXIMUM or virtual + memory_size < virtual:
            fail(f"{path}: segment virtual range is invalid")
        end = virtual + memory_size
        if end > USER_MAXIMUM + 1:
            fail(f"{path}: segment exceeds Fusion OS user range")
        if alignment > 1:
            if alignment > MAXIMUM_IMAGE_BYTES or alignment & (alignment - 1):
                fail(f"{path}: invalid segment alignment")
            if (virtual & (alignment - 1)) != (file_offset & (alignment - 1)):
                fail(f"{path}: segment offset/address alignment mismatch")
        for prior_start, prior_end, _ in loads:
            if virtual < prior_end and prior_start < end:
                fail(f"{path}: overlapping PT_LOAD segments")
        loads.append((virtual, end, flags))
        total_memory += memory_size
        if total_memory > MAXIMUM_IMAGE_BYTES:
            fail(f"{path}: image memory ceiling exceeded")
        if flags & PF_X and virtual <= entry < end:
            entry_is_executable = True

    if not loads or not entry_is_executable:
        fail(f"{path}: no executable entry segment")
    print(f"Validated Fusion OS ELF: {path.name}")


def main() -> None:
    if len(sys.argv) < 2:
        fail("usage: Validate-DefenderElf.py <image.elf> [...]")
    for argument in sys.argv[1:]:
        validate(pathlib.Path(argument))


if __name__ == "__main__":
    main()
