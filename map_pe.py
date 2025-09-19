import sys, struct

if len(sys.argv) < 2:
    print('Usage: python map_pe.py file.dmp')
    sys.exit(1)

path = sys.argv[1]
with open(path, 'rb') as f:
    data = f.read()
L = len(data)

def u16(b,off): return struct.unpack_from('<H', b, off)[0]

i = 0
found = []
while True:
    i = data.find(b'MZ', i)
    if i == -1:
        break
    if i+64 > L:
        i += 2
        continue
    try:
        e_lfanew = struct.unpack_from('<I', data, i+0x3c)[0]
    except Exception:
        i += 2
        continue
    pe_off = i + e_lfanew
    if pe_off+6 > L or data[pe_off:pe_off+4] != b'PE\x00\x00':
        i += 2
        continue
    machine = struct.unpack_from('<H', data, pe_off+4)[0]
    opt_off = pe_off + 4 + 20
    magic = struct.unpack_from('<H', data, opt_off)[0]
    is_pe32_plus = (magic == 0x20b)
    try:
        if is_pe32_plus:
            image_base = struct.unpack_from('<Q', data, opt_off+24)[0]
            size_of_image = struct.unpack_from('<I', data, opt_off+56)[0]
        else:
            image_base = struct.unpack_from('<I', data, opt_off+28)[0]
            size_of_image = struct.unpack_from('<I', data, opt_off+56)[0]
    except Exception:
        i += 2
        continue
    # find nearby ascii/utf16 filename
    name = ''
    # search for .sys/.dll/.exe within 256 bytes after header
    tail = data[i:i+512]
    for ext in [b'.sys', b'.dll', b'.exe']:
        pos = tail.find(ext)
        if pos != -1:
            # try ascii backward
            start = max(0, pos-64)
            s = tail[start:pos+len(ext)+1]
            try:
                s_ascii = s.decode('ascii', errors='ignore')
                # extract token with slash or letters
                import re
                m = re.search(r'([A-Za-z0-9_\-]{1,128}\\)?([A-Za-z0-9_\-]{1,128}%s)'%ext.decode(), s_ascii)
                if m:
                    name = m.group(0)
                else:
                    name = s_ascii.strip('\x00')
            except:
                name = ''
            break
    found.append((i, pe_off, is_pe32_plus, image_base, size_of_image, name))
    i = i + 2

print('Found', len(found), 'PE candidates')
for off, pe, is64, base, size, name in found:
    tag = 'PE32+' if is64 else 'PE32'
    nm = name if name else '<no name found>'
    print(f'file+{off:#x} PE@{pe:#x} {tag} image_base={base:#x} size_of_image={size:#x} name={nm}')