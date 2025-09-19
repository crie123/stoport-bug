import sys, struct

def hexdump(b):
    return ' '.join(f'{x:02x}' for x in b)

def extract_ascii(buf,minlen=4):
    res=[]
    cur=bytearray()
    for c in buf:
        if 32<=c<127:
            cur.append(c)
        else:
            if len(cur)>=minlen:
                res.append(cur.decode('ascii',errors='ignore'))
            cur=bytearray()
    if len(cur)>=minlen:
        res.append(cur.decode('ascii',errors='ignore'))
    return res

def extract_utf16le(buf,minlen=4):
    res=[]
    i=0
    L=len(buf)
    while i+2<=L:
        j=i
        chars=[]
        while j+2<=L:
            low=buf[j]; high=buf[j+1]
            if low==0 and high==0: break
            cp = high<<8 | low
            if 32<=cp<0x10000:
                chars.append(cp)
            else:
                break
            j+=2
        if len(chars)>=minlen:
            try:
                res.append(bytes().join((c.to_bytes(2,'little') for c in chars)).decode('utf-16le'))
            except:
                pass
            i=j+2
        else:
            i+=2
    return res

if len(sys.argv) < 2:
    print('Usage: python compute_rva.py file.dmp')
    sys.exit(1)

path = sys.argv[1]
with open(path,'rb') as f:
    data = f.read()
L = len(data)

addrs = [
    0xffffaf8752a0c8a8,
    0xffffaf8752a0c0a8,
    0xffffaf8752a0c5e0,
    0xffffaf8752a0c0e0,
    0xffffb187b9a9ea60,
    0xfffff8060d80bd4b
]

# plausible bases to try
bases = {
    'storport_guess': 0xffffaf8752a00000,
    'storport_alt':   0xffffaf8752a00000,
    'drv_b9_base':    0xffffb187b9000000,
    'drv_c0_base':    0xffffb187c0000000,
    'drv_b187_full':  0xffffb18700000000,
    'kernel_guess1':  0xfffff8060d000000,
    'kernel_guess2':  0xfffff80600000000
}

print('file size', L)
print('\nComputing RVAs vs plausible bases:')
for a in addrs:
    print('\naddr', hex(a))
    for name, base in bases.items():
        r = a - base
        if r >= 0 and r < 0x10000000:
            print(f'  {name}: base={hex(base)} rva={hex(r)}')
        else:
            print(f'  {name}: base={hex(base)} rva_out_of_range (rva={hex(r)})')

# find occurrences in file and dump context
print('\nSearching file for occurrences and dumping context:')
for a in addrs:
    b = struct.pack('<Q', a)
    start = 0
    occ = []
    while True:
        i = data.find(b, start)
        if i == -1:
            break
        occ.append(i)
        start = i+1
    print('\n' + '='*40)
    print('addr', hex(a), 'found', len(occ), 'occurrences')
    for off in occ:
        print('\n occurrence at file offset', hex(off))
        s = data[max(0, off-128):min(L, off+128)]
        print(' ASCII nearby:', extract_ascii(s,6)[:5])
        print(' UTF-16 nearby:', extract_utf16le(s,4)[:5])
        # show several qwords around
        rel = off - max(0, off-128)
        print(' qwords nearby:')
        for o in range(max(0, rel-64), min(len(s)-7, rel+64), 8):
            v = struct.unpack_from('<Q', s, o)[0]
            if v and (v > 0x10000 and v < 0x00007fffffffffff or (v & 0xffff000000000000) == 0xffff000000000000):
                print(f'   +{o:03} -> {v:#018x}')

print('\nDone')
