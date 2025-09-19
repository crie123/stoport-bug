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

if len(sys.argv)<2:
    print('Usage: python inspect_offsets.py file.dmp [offset1 offset2 ...]')
    sys.exit(1)

path=sys.argv[1]
with open(path,'rb') as f:
    data=f.read()
L=len(data)
print('file size',L)

if len(sys.argv)>2:
    offs=[int(x,0) for x in sys.argv[2:]]
else:
    # defaults from previous scan
    offs=[0x38,0x3c8,0x9cb9,0xe2b0,0x10b8a]

for o in offs:
    if o<0 or o>=L:
        print(f'\nOffset {o:#x} out of range')
        continue
    print('\n'+'='*60)
    print(f'Offset {o:#x}')
    start=max(0,o-128)
    end=min(L,o+128)
    ctx=data[start:end]
    print('hex dump around offset:')
    print(hexdump(ctx))

    rel=o-start
    print('\nDwords near offset:')
    for i in range(max(0,rel-32), min(len(ctx)-3, rel+32),4):
        try:
            v=struct.unpack_from('<I',ctx,i)[0]
        except:
            continue
        if i==rel:
            mark='<<'
        else:
            mark='  '
        print(f'{mark} +{i:03} -> {v:#010x}')

    print('\nQwords near offset:')
    for i in range(max(0,rel-64), min(len(ctx)-7, rel+64),8):
        try:
            v=struct.unpack_from('<Q',ctx,i)[0]
        except:
            continue
        print(f'   +{i:03} -> {v:#018x}')

    print('\nASCII strings nearby:')
    for s in extract_ascii(ctx,6)[:10]:
        print('   ',s)
    print('\nUTF-16LE strings nearby:')
    for s in extract_utf16le(ctx,4)[:10]:
        print('   ',s)

    # scan for plausible 64-bit addresses in the context
    print('\nPlausible addresses in context:')
    found=0
    for i in range(0, len(ctx)-8):
        v=struct.unpack_from('<Q', ctx, i)[0]
        if v and v>0x10000 and v<0x00007fffffffffff:
            print(f'   +{i:03} => {v:#018x}')
            found+=1
            if found>=10: break

print('\nDone')
