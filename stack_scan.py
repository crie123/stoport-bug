import sys, struct

if len(sys.argv) < 3:
    print('Usage: python stack_scan.py file.dmp offset [length]')
    sys.exit(1)

path = sys.argv[1]
off = int(sys.argv[2], 0)
length = int(sys.argv[3], 0) if len(sys.argv) > 3 else 4096

with open(path, 'rb') as f:
    f.seek(0, 2)
    L = f.tell()
    if off < 0 or off >= L:
        print('offset out of range')
        sys.exit(1)
    f.seek(off)
    data = f.read(min(length, L-off))

print('scanning', hex(off), 'len', len(data))

addrs = []
for i in range(0, len(data)-7, 8):
    v = struct.unpack_from('<Q', data, i)[0]
    # heuristic: kernel addresses in many dumps start with 0xffff or 0xfffffffff..., include user-mode and module pointers too
    if v == 0:
        continue
    if (v & 0xffff000000000000) == 0xffff000000000000 or (v > 0x100000 and v < 0x00007fffffffffff):
        addrs.append((i, v))

print('found', len(addrs), 'candidate addresses')
# Group into runs where consecutive qwords are addresses
runs = []
current = []
prev_i = None
for i, v in addrs:
    if prev_i is None or i == prev_i + 8:
        current.append((i, v))
    else:
        if current:
            runs.append(current)
        current = [(i, v)]
    prev_i = i
if current:
    runs.append(current)

# Print top runs by length
runs.sort(key=lambda r: -len(r))
for r in runs[:20]:
    print('\nrun at file+{:+#x} length={} qwords'.format(r[0][0], len(r)))
    for i, v in r[:200]:
        print(f'  +{i:04x} => {v:#018x}')

print('\nDone')
