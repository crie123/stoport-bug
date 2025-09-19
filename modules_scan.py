import sys

if len(sys.argv) < 2:
    print('Usage: python modules_scan.py file.dmp')
    sys.exit(1)

path = sys.argv[1]
with open(path, 'rb') as f:
    data = f.read()

patterns = [b'.sys', b'.dll', b'.exe', b'.sys\x00', b'.dll\x00']

found = []
for pat in patterns:
    start = 0
    while True:
        i = data.find(pat, start)
        if i == -1:
            break
        # extend backwards up to 128 bytes to capture filename
        s = data[max(0, i-128):i+len(pat)+128]
        found.append((i, pat, s))
        start = i + 1

print('found', len(found), 'matches')
for off, pat, ctx in found[:200]:
    # try to extract utf-16le string containing the pattern
    u16 = None
    try:
        # find 0x00 0x00 terminator near pattern
        start = max(0, off-64)
        end = min(len(data), off+len(pat)+64)
        u = data[start:end]
        if b'\x00\x00' in u:
            u16 = u.split(b'\x00\x00',1)[0].decode('utf-16le', errors='ignore')
    except:
        u16 = None
    ascii = None
    try:
        ascii = ctx.decode('ascii', errors='ignore')
    except:
        ascii = None
    print('\noffset', hex(off), 'pattern', pat)
    if u16:
        print('  utf-16 candidate:', u16)
    if ascii:
        print('  ascii context (truncated):', ascii[:200])

print('\ndone')
