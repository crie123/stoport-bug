import sys, struct

def hexdump(b):
    return " ".join(f"{x:02x}" for x in b)

if len(sys.argv) < 2:
    print('Usage: python scan_dump.py file.dmp')
    sys.exit(1)

path = sys.argv[1]
with open(path, 'rb') as f:
    data = f.read()
L = len(data)
print('file size:', L)

# try to read header fields if present
if L >= 16:
    sig = data[:4]
    num_streams = struct.unpack_from('<I', data, 8)[0]
    stream_dir_rva = struct.unpack_from('<I', data, 12)[0]
    print('signature:', sig, 'streams:', num_streams, 'stream_dir_rva:', hex(stream_dir_rva))

# dump bytes at stream_dir_rva
r = stream_dir_rva
if r < L:
    print('\nbytes at stream_dir_rva (offset', hex(r), '):')
    print(hexdump(data[r:r+256]))
else:
    print('\nstream_dir_rva is outside file')

# search for ascii/utf16 KMODE
k = b'KMODE'
if k in data:
    off = data.find(k)
    print('\nFound ASCII KMODE at', hex(off))
else:
    print('\nNo ASCII KMODE')

kutf = 'KMODE'.encode('utf-16le')
if kutf in data:
    off = data.find(kutf)
    print('Found UTF-16LE KMODE at', hex(off))
else:
    print('No UTF-16LE KMODE')

# search for known exception dwords
patterns = {
    'KMODE_BUGCHECK_1E': struct.pack('<I', 0x1E),
    'EX_3B': struct.pack('<I', 0x3B),
    'C0000005': struct.pack('<I', 0xC0000005),
}
for name, pat in patterns.items():
    offs = []
    start = 0
    while True:
        i = data.find(pat, start)
        if i == -1:
            break
        offs.append(i)
        start = i + 1
        if len(offs) >= 5:
            break
    print(f"\n{name}: found {len(offs)} occurrences, first offsets:", [hex(x) for x in offs[:5]])

# search for exception string 'KMODE_EXCEPTION_NOT_HANDLED' utf-8 and utf16
s = b'KMODE_EXCEPTION_NOT_HANDLED'
if s in data:
    print('\nFound string KMODE_EXCEPTION_NOT_HANDLED at', hex(data.find(s)))
else:
    print('\nNo ASCII KMODE_EXCEPTION_NOT_HANDLED')

s16 = 'KMODE_EXCEPTION_NOT_HANDLED'.encode('utf-16le')
if s16 in data:
    print('Found UTF-16LE KMODE_EXCEPTION_NOT_HANDLED at', hex(data.find(s16)))

# quick scan for printable ascii runs (>=8)
runs = []
cur = bytearray()
for i, b in enumerate(data):
    if 32 <= b < 127:
        cur.append(b)
    else:
        if len(cur) >= 8:
            runs.append((i - len(cur), bytes(cur).decode('ascii', errors='ignore')))
        cur = bytearray()
if len(cur) >= 8:
    runs.append((L - len(cur), bytes(cur).decode('ascii', errors='ignore')))
print('\nFound', len(runs), 'ascii runs >=8 chars, sample:')
for off, s in runs[:10]:
    print(hex(off), s)

# scan for plausible 64-bit addresses (heuristic)
addrs = set()
for off in range(0, max(0, L-8), 1):
    try:
        v = struct.unpack_from('<Q', data, off)[0]
    except Exception:
        continue
    if v and v > 0x10000 and v < 0x00007fffffffffff:
        addrs.add(v)
        if len(addrs) >= 20:
            break
print('\nSample plausible addresses (count', len(addrs), '):')
for a in list(addrs)[:20]:
    print(hex(a))

print('\nDone')
