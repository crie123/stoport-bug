import struct
import sys

def read_u32(buf, off): return struct.unpack_from("<I", buf, off)[0]
def read_u64(buf, off): return struct.unpack_from("<Q", buf, off)[0]

# Common NT exception codes mapping
EXCEPTION_CODE_MAP = {
    0xC0000005: "ACCESS_VIOLATION",
    0xC0000008: "INVALID_HANDLE",
    0xC0000094: "INTEGER_DIVIDE_BY_ZERO",
    0xC00000FD: "STACK_OVERFLOW",
    0xC000027B: "APPLICATION_ERROR",
    0xC0000135: "DLL_NOT_FOUND",
    0xC0000139: "ENTRYPOINT_NOT_FOUND",
    0xC0000205: "CONNECTION_RESET",
    0x0000003B: "KMODE_EXCEPTION_NOT_HANDLED",  # example from user
}


def parse_minidump(path):
    with open(path, "rb") as f:
        data = f.read()

    # --- Header ---
    signature = data[:4]
    if signature not in [b"MDMP", b"PAGE"]:
        print("Не похоже на minidump, сигнатура:", signature)
        return

    num_streams = read_u32(data, 8)
    stream_dir_rva = read_u32(data, 12)
    print(f"[+] Streams: {num_streams}, Directory RVA={stream_dir_rva:#x}")

    exception_info = None
    modules = []
    streams = []

    # Additional small readers
    def read_u16(buf, off):
        try:
            return struct.unpack_from("<H", buf, off)[0]
        except Exception:
            return 0

    def read_u8(buf, off):
        try:
            return struct.unpack_from("B", buf, off)[0]
        except Exception:
            return 0

    # simple hexdump of first N bytes
    def hexdump(buf, n=64):
        b = buf[:n]
        return " ".join(f"{x:02x}" for x in b)

    # extract printable ASCII strings
    def extract_ascii_strings(buf, minlen=4):
        res = []
        cur = bytearray()
        for b in buf:
            if 32 <= b < 127:
                cur.append(b)
            else:
                if len(cur) >= minlen:
                    try:
                        res.append(cur.decode('ascii'))
                    except Exception:
                        res.append(str(cur))
                cur = bytearray()
        if len(cur) >= minlen:
            try:
                res.append(cur.decode('ascii'))
            except Exception:
                res.append(str(cur))
        return res

    # extract utf-16le zero-terminated strings
    def extract_utf16le_strings(buf, minlen=4):
        res = []
        i = 0
        L = len(buf)
        while i + 2 <= L:
            # find a potential start where next bytes are printable if interpreted as utf-16le
            j = i
            chars = []
            while j + 2 <= L:
                low = buf[j]
                high = buf[j+1]
                if low == 0 and high == 0:
                    break
                # basic printable range check for unicode BMP (letters, digits, punctuation)
                codepoint = high << 8 | low
                if 32 <= codepoint < 0x10000:
                    chars.append(codepoint)
                else:
                    # break on non-printable sequence
                    break
                j += 2
            if len(chars) >= minlen:
                try:
                    s = bytes().join((c.to_bytes(2, 'little') for c in chars)).decode('utf-16le')
                    res.append(s)
                except Exception:
                    pass
                i = j + 2
            else:
                i += 2
        return res

    # scan for plausible 64-bit addresses
    def scan_addresses(buf, limit=20):
        found = []
        L = len(buf)
        for off in range(0, max(0, L-8), 1):
            try:
                val = struct.unpack_from('<Q', buf, off)[0]
            except Exception:
                continue
            # heuristics: not tiny, below canonical user-mode high, and aligned-ish
            if val and val > 0x10000 and val < 0x00007fffffffffff:
                if val not in found:
                    found.append(val)
                if len(found) >= limit:
                    break
        return found

    # --- Streams directory ---
    for i in range(num_streams):
        entry_off = stream_dir_rva + i*12
        if entry_off+12 > len(data):
            break
        # MINIDUMP_DIRECTORY: StreamType (4), Rva (4), DataSize (4)
        stype  = read_u32(data, entry_off)
        rva    = read_u32(data, entry_off+4)
        size   = read_u32(data, entry_off+8)
        streams.append((i, stype, size, rva))

    # Print streams directory (helps debugging when earlier output said streams exist but no known streams found)
    for idx, stype, size, rva in streams:
        print(f"  Stream {idx}: type={stype}, size={size}, rva={rva:#x}")

    for idx, stype, size, rva in streams:
        if rva+size > len(data):
            # invalid stream pointer
            print(f"  [!] Stream {idx} has invalid rva/size, skipping")
            continue
        block = data[rva:rva+size]

        print('\n' + '='*60)
        print(f"Stream {idx} type={stype} size={size} rva={rva:#x}")
        print("  First bytes:", hexdump(block, 64))

        # Attempt specialized parsing when possible
        # ExceptionStream = 6
        if stype == 6:
            code = None
            address = None

            for off in (0, 4, 8, 12, 16, 20, 24):
                if off+4 <= len(block):
                    val = struct.unpack_from("<I", block, off)[0]
                    if val in EXCEPTION_CODE_MAP or val >= 0x80000000 or val in (0x0000003B, 0x0000001E):
                        code = val
                        a_off = off + 8
                        if a_off+8 <= len(block):
                            address = struct.unpack_from("<Q", block, a_off)[0]
                        break
            if code is None and len(block) >= 12:
                code = struct.unpack_from("<I", block, 8)[0]
            if address is None:
                if len(block) >= 32:
                    address = struct.unpack_from("<Q", block, 24)[0]
                else:
                    for off in range(0, max(0, len(block)-8), 4):
                        try:
                            val = struct.unpack_from("<Q", block, off)[0]
                        except Exception:
                            continue
                        if val and val > 0x10000:
                            address = val
                            break
            if code is not None:
                print("[!] Exception stream:")
                print("    code:", f"{code:#x}", EXCEPTION_CODE_MAP.get(code, ""))
                if address:
                    print("    address:", f"{address:#x}")
            else:
                print("[!] Exception stream present but code not detected")

        # ModuleListStream = 4
        if stype == 4:
            try:
                num_mods = read_u32(data, rva)
            except Exception:
                num_mods = 0
            print(f"  ModuleListStream: num_mods={num_mods}")
            base_off = rva+4
            for j in range(num_mods):
                moff = base_off + j*108
                if moff+32 > len(data):
                    break
                try:
                    base = read_u64(data, moff)
                except Exception:
                    continue
                name_rva = 0
                try:
                    name_rva = read_u32(data, moff+20)
                except Exception:
                    pass
                s = ''
                if name_rva and name_rva+4 <= len(data):
                    name_len = read_u32(data, name_rva)
                    if name_len > 0 and name_rva+4+name_len <= len(data):
                        raw = data[name_rva+4:name_rva+4+name_len]
                        try:
                            s = raw.decode('utf-16le', errors='ignore').strip('\x00')
                        except Exception:
                            s = ''
                    else:
                        raw = data[name_rva+4:name_rva+4+256]
                        try:
                            s = raw.split(b"\x00\x00", 1)[0].decode('utf-16le', errors='ignore')
                        except Exception:
                            s = ''
                print(f"    Module {j}: base={base:#x} name={s}")

        # ThreadListStream (common id 3) - best-effort: first dword = number of threads
        if stype == 3:
            try:
                num_threads = read_u32(block, 0)
                print(f"  ThreadListStream: num_threads={num_threads}")
                # MINIDUMP_THREAD typically 48 bytes on x64, but we'll probe
                moff = 4
                for t in range(min(num_threads, 200)):
                    if moff+4 > len(block):
                        break
                    tid = read_u32(block, moff)
                    stack_start = read_u64(block, moff+8) if moff+8 <= len(block) else 0
                    stack_size = read_u64(block, moff+16) if moff+16 <= len(block) else 0
                    print(f"    Thread {t}: tid={tid} stack_start={stack_start:#x} stack_size={stack_size:#x}")
                    moff += 48
            except Exception:
                print("  ThreadListStream present but failed to parse")

        # MemoryListStream = 5
        if stype == 5:
            try:
                num = read_u32(block, 0)
                print(f"  MemoryListStream: regions={num}")
                off = 4
                for m in range(min(num, 200)):
                    if off+24 > len(block):
                        break
                    start = read_u64(block, off)
                    size_m = read_u64(block, off+8)
                    rva_loc = read_u32(block, off+16)
                    print(f"    Region {m}: start={start:#x} size={size_m} rva={rva_loc:#x}")
                    off += 24
            except Exception:
                print("  MemoryListStream present but failed to parse")

        # Generic analysis for all streams: strings and addresses
        ascii = extract_ascii_strings(block, minlen=6)
        utf16 = extract_utf16le_strings(block, minlen=4)
        addrs = scan_addresses(block, limit=12)

        if ascii:
            print(f"  ASCII strings (first {min(10,len(ascii))}):")
            for s in ascii[:10]:
                print("    ", s)
        if utf16:
            print(f"  UTF-16LE strings (first {min(10,len(utf16))}):")
            for s in utf16[:10]:
                print("    ", s)
        if addrs:
            print("  Possible addresses:")
            for a in addrs[:12]:
                print("    ", f"{a:#x}")

    # --- Output ---
    if exception_info:
        code = exception_info.get('code')
        name = exception_info.get('name')
        addr = exception_info.get('address')
        if name:
            print(f"[!] Exception: {code} — {name}")
        else:
            print(f"[!] Exception: {code}")
        if addr:
            print(f"    Address: {addr}")
    else:
        print("[-] ExceptionStream не найден или не распознан")

    # modules list from earlier heuristics may be empty; keep existing message behavior
    if modules:
        print(f"[+] Найдено модулей: {len(modules)}")
        for m in modules[:200]:
            print("   ", m)
    else:
        print("[-] ModuleListStream не найден или пуст")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Использование: python parse_minidump.py file.dmp")
    else:
        parse_minidump(sys.argv[1])
