import sys, struct

if len(sys.argv) < 3:
    print('Usage: python find_addr.py file.dmp 0xfffff8060d80bd4b')
    sys.exit(1)

path = sys.argv[1]
addr_str = sys.argv[2]
if addr_str.startswith('0x'):
    addr = int(addr_str, 16)
else:
    addr = int(addr_str)

b = struct.pack('<Q', addr)
with open(path, 'rb') as f:
    data = f.read()
L = len(data)

offs = []
start = 0
while True:
    i = data.find(b, start)
    if i == -1:
        break
    offs.append(i)
    start = i + 1

print(f'Found {len(offs)} occurrences of {addr_str}')
for i in offs:
    print('\n--- occurrence at file offset', hex(i), '---')
    start = max(0, i-256)
    end = min(L, i+256)
    ctx = data[start:end]
    # printable ascii
    s = ''.join(chr(c) if 32<=c<127 else '.' for c in ctx[:128])
    print('ascii head:', s[:200])
    # list qwords in context that look like kernel/user addresses
    print('\nqwords in context that look like addresses:')
    for off in range(0, len(ctx)-7, 8):
        val = struct.unpack_from('<Q', ctx, off)[0]
        if val and (val > 0x10000 and val < 0x00007fffffffffff or val & 0xffff000000000000 == 0xffff000000000000):
            print(f' +{off:03} => {val:#018x}')
    # show nearby dwords
    print('\ndwords around match:')
    rel = i - start
    for off in range(max(0, rel-32), min(len(ctx)-3, rel+32), 4):
        v = struct.unpack_from('<I', ctx, off)[0]
        mark = '<<' if off==rel else '  '
        print(f'{mark} +{off:03} -> {v:#010x}')

print('\nDone')
