#!/usr/bin/env python3
# Generates the synthetic kptools fixtures in mayhem/fixtures (python3 -I gen_fixtures.py <outdir>).
# kptest.kpm is built separately: clang -target aarch64-linux-gnu -c -O0 kptest_kpm.c -o kptest.kpm
import gzip, struct, os, sys
out = sys.argv[1]
os.makedirs(out, exist_ok=True)
def w(name, data):
    open(os.path.join(out, name), 'wb').write(data)
# deterministic gzip
def gz(b): return gzip.compress(b, mtime=0)
config = b"CONFIG_KPTEST=y\nCONFIG_LOCALVERSION=\"-kptest\"\n# CONFIG_KPNONE is not set\n"
# synthetic arm64 Image
k = bytearray(65536)
struct.pack_into('<I', k, 0, 0x14000200)          # b #0x800
struct.pack_into('<QQQ', k, 8, 0x80000, len(k), 0xa) # text_offset, image_size, flags (LE, 4K)
k[0x38:0x3c] = b'ARM\x64'
banner = b"Linux version 5.10.0-kptest (mayhem@fuzz) (clang version 19) #1 SMP PREEMPT Mon Nov 30 00:00:00 UTC 2026\n\0"
k[0x2000:0x2000+len(banner)] = banner
blob = b"IKCFG_ST" + gz(config) + b"IKCFG_ED"
k[0x4000:0x4000+len(blob)] = blob
kernel = bytes(k)
w('Image', kernel)
w('config.txt', config)
# boot.img v0, page 2048, gzip kernel
gk = gz(kernel)
hdr = bytearray(2048)
hdr[0:8] = b'ANDROID!'
# Stand-in ramdisk; ends in a non-zero byte (repack trims trailing zeros of the data after the kernel).
ramdisk = b"kptest-ramdisk\n" * 4
struct.pack_into('<IIIIIIII', hdr, 8, len(gk), 0x10008000, len(ramdisk), 0x11000000, 0, 0x10f00000, 0x10000100, 2048)
struct.pack_into('<II', hdr, 40, 0, 0)
hdr[48:48+6] = b'kptest'
hdr[64:64+16] = b'console=ttyS0\0\0\0'
pad = (-len(gk)) % 2048
rpad = (-len(ramdisk)) % 2048
w('boot.img', bytes(hdr) + gk + b'\0'*pad + ramdisk + b'\0'*rpad)
# x86 bzImage: setup (2 sectors) + gzip(ELF64 with one PT_LOAD)
payload = bytes(range(256)) * 16
ehdr = bytearray(64)
ehdr[0:4] = b'\x7fELF'; ehdr[4]=2; ehdr[5]=1; ehdr[6]=1
struct.pack_into('<HHIQQQIHHHHHH', ehdr, 16, 2, 62, 1, 0xffffffff81000000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
ph = struct.pack('<IIQQQQQQ', 1, 7, 0x1000, 0xffffffff81000000, 0x1000000, len(payload), len(payload), 0x1000)
elf = bytes(ehdr) + ph + b'\0'*(0x1000-64-56) + payload
gelf = gz(elf)
setup = bytearray(1024)
setup[0x1f1] = 1
struct.pack_into('<H', setup, 0x1fe, 0xaa55)
setup[0x202:0x206] = b'HdrS'
struct.pack_into('<H', setup, 0x206, 0x020f)
struct.pack_into('<II', setup, 0x248, 0, len(gelf))
w('bzImage', bytes(setup) + gelf + b'\0'*64)
# Compact 4 KiB arm64 Image seed (banner at 0x400, ikconfig at 0x800): Mayhem truncates seeds to
# 8 KiB, which cut the 64 KiB Image before its banner and made every seed crash (no-banner UB).
s = bytearray(4096)
struct.pack_into('<I', s, 0, 0x14000200)
struct.pack_into('<QQQ', s, 8, 0x80000, len(s), 0xa)
s[0x38:0x3c] = b'ARM\x64'
s[0x400:0x400+len(banner)] = banner
s[0x800:0x800+len(blob)] = blob
w('Image-small', bytes(s))

# ---------------------------------------------------------------------------------------------
# Extra fuzzing seeds (seed-*). Each is kept under 8 KiB (Mayhem's seed truncation, see above) and
# reaches a parser the base fixtures above do not.
import bz2, lzma

def lz4_block(src):
    """Greedy LZ4 block compressor (format: lz4/doc/lz4_Block_format.md)."""
    out = bytearray(); n = len(src); anchor = 0; i = 0; table = {}
    def seq(lit, mlen, off):
        ll = len(lit); ml = None if mlen is None else mlen - 4
        tok = (min(ll, 15) << 4) | (0 if ml is None else min(ml, 15))
        out.append(tok)
        if ll >= 15:
            r = ll - 15
            while r >= 255: out.append(255); r -= 255
            out.append(r)
        out.extend(lit)
        if ml is None: return
        out.extend(struct.pack('<H', off))
        if ml >= 15:
            r = ml - 15
            while r >= 255: out.append(255); r -= 255
            out.append(r)
    limit = n - 12  # the last match must start at least 12 bytes before the end
    while i < limit:
        key = src[i:i+4]; cand = table.get(key); table[key] = i
        if cand is not None and i - cand <= 0xffff:
            m = 4
            while i + m < n - 5 and src[cand+m] == src[i+m]: m += 1
            seq(src[anchor:i], m, i - cand)
            i += m; anchor = i
        else:
            i += 1
    seq(src[anchor:], None, 0)
    return bytes(out)

def xxh32(data, seed=0):
    P1, P2, P3, P4, P5 = 2654435761, 2246822519, 3266489917, 668265263, 374761393
    M = 0xffffffff
    rot = lambda x, r: ((x << r) | (x >> (32 - r))) & M
    n = len(data); i = 0
    if n >= 16:
        v = [(seed + P1 + P2) & M, (seed + P2) & M, seed, (seed - P1) & M]
        while i + 16 <= n:
            for j in range(4):
                v[j] = (rot((v[j] + struct.unpack_from('<I', data, i)[0] * P2) & M, 13) * P1) & M; i += 4
        h = (rot(v[0], 1) + rot(v[1], 7) + rot(v[2], 12) + rot(v[3], 18)) & M
    else:
        h = (seed + P5) & M
    h = (h + n) & M
    while i + 4 <= n:
        h = (rot((h + struct.unpack_from('<I', data, i)[0] * P3) & M, 17) * P4) & M; i += 4
    while i < n:
        h = (rot((h + data[i] * P5) & M, 11) * P1) & M; i += 1
    h ^= h >> 15; h = (h * P2) & M; h ^= h >> 13; h = (h * P3) & M; h ^= h >> 16
    return h

def lz4_frame(src):
    desc = bytes([0x64, 0x40])  # version 01, block-independent, content checksum; 64 KiB blocks
    blk = lz4_block(src)
    return (b'\x04\x22\x4d\x18' + desc + bytes([(xxh32(desc) >> 8) & 0xff]) +
            struct.pack('<I', len(blk)) + blk + struct.pack('<I', 0) + struct.pack('<I', xxh32(src)))

def lz4_legacy(src):
    blk = lz4_block(src)
    return struct.pack('<I', 0x184c2102) + struct.pack('<I', len(blk)) + blk

def bootimg(kernel_blob, version=0, page=2048, dtb=b''):
    """Android boot image: v0-v2 put the kernel at page_size, v3/v4 at 4096 (header_version at 40)."""
    page = 4096 if version >= 3 else page
    kb = kernel_blob + dtb
    h = bytearray(page)
    h[0:8] = b'ANDROID!'
    if version >= 3:
        # v3/v4: kernel_size, ramdisk_size, os_version, header_size, reserved[4], header_version
        struct.pack_into('<IIII', h, 8, len(kb), len(ramdisk), 0, 1580 if version == 3 else 1584)
        struct.pack_into('<I', h, 40, version)
        h[44:44+13] = b'console=ttyS0'
    else:
        struct.pack_into('<IIIIIIII', h, 8, len(kb), 0x10008000, len(ramdisk), 0x11000000, 0, 0x10f00000,
                         0x10000100, page)
        struct.pack_into('<II', h, 40, version, 0)
        h[48:48+6] = b'kptest'
        h[64:64+13] = b'console=ttyS0'
    return bytes(h) + kb + b'\0' * ((-len(kb)) % page) + ramdisk + b'\0' * ((-len(ramdisk)) % page)

small = bytes(s)
w('seed-boot-lz4frame.img', bootimg(lz4_frame(small)))
w('seed-boot-lz4legacy.img', bootimg(lz4_legacy(small)))
w('seed-boot-xz.img', bootimg(lzma.compress(small, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)))
w('seed-boot-lzma.img', bootimg(lzma.compress(small, format=lzma.FORMAT_ALONE)))
w('seed-boot-bzip2.img', bootimg(bz2.compress(small, 9)))
w('seed-boot-raw.img', bootimg(small, page=1024))
# minimal flattened device tree appended to the kernel (repack's v0-v2 DTB detection)
fdt = bytearray(0x60)
struct.pack_into('>IIIIIIIIII', fdt, 0, 0xd00dfeed, 0x60, 0x38, 0x5c, 0x28, 17, 16, 0, 0, 0x24)
struct.pack_into('>III', fdt, 0x38, 1, 0, 2)
struct.pack_into('>I', fdt, 0x44, 9)
w('seed-boot-v2-dtb.img', bootimg(gz(small), version=2, dtb=bytes(fdt)))
w('seed-boot-v3.img', bootimg(gz(small), version=3))
w('seed-boot-v4-lz4.img', bootimg(lz4_frame(small), version=4))

# arm64 Image with a kallsyms token table and token index after the banner: -d gets past
# find_linux_banner / find_token_table / find_token_index into the markers/relocation scans.
# Tokens '0'..'9' and 'a'..'z' are that single character at its ASCII index (what find_token_table
# keys on); every other token is two bytes, since the scan wants a multi-byte token right after '9'.
toks = [bytes([i]) if chr(i).isdigit() or 0x61 <= i <= 0x7a else
        bytes([i if 0x21 <= i <= 0x7e else 0x5f, 0x41 + i % 26]) for i in range(256)]
table = b''.join(t + b'\0' for t in toks)
ks = bytearray(small)
tt = 0xa00  # 4-aligned, preceded by a NUL
ks[tt:tt+len(table)] = table
idx, o = [], 0
for t in toks:
    idx.append(o); o += len(t) + 1
ti = (tt + len(table) + 7) & ~7
ix = struct.pack('<256H', *idx)
ks[ti:ti+len(ix)] = ix
assert ks[0x800:0x800+len(blob)] == blob
w('seed-Image-kallsyms-tokens', bytes(ks))

# Compact *patched* Image: Image-small, then a KernelPatch preset (the first 0x600 bytes of a kpimg)
# whose kimg_size points back at it, then extra items: a KPM (kptest.kpm, args) and a shell script.
# This reaches -l's extra-item walk + get_kpm_info, and -u/-r's patched branches, in under 8 KiB.
def patched_image(kpimg, kpm):
    KPSZ = 0x600
    kimg = bytearray(small)
    backup = bytes(kimg[0:8])
    struct.pack_into('<I', kimg, 0, 0x14000000 | (0x1000 >> 2))  # b <preset>
    pre = bytearray(kpimg[:KPSZ])
    assert pre[:6] == b'KP1158'
    items = bytearray()
    def item(typ, name, event, args, con, prio=0):
        a = args + b'\0' * ((-len(args)) % 16); c = con + b'\0' * ((-len(con)) % 16)
        it = bytearray(128)
        it[0:4] = b'kpe\0'
        struct.pack_into('<iiii', it, 4, prio, len(a), len(c), typ)
        it[20:20+len(name)] = name; it[52:52+len(event)] = event
        struct.pack_into('<I', it, 84, 0x4B500001)
        return bytes(it) + a + c
    items += item(1, b'kptest', b'pre-kernel-init', b'mode=fuzz', kpm)
    items += item(2, b'hello', b'post-fs-data', b'', b'#!/bin/sh\necho hi\n', prio=1)
    struct.pack_into('<qqq', pre, 72, len(small), KPSZ, len(small))  # kimg_size, kpimg_size, kernel_size
    struct.pack_into('<q', pre, 120, len(items))                     # extra_size
    pre[224:232] = backup                                             # header_backup
    pre[232:232+64] = b'oldsuperkey'.ljust(64, b'\0')                 # superkey
    return bytes(kimg) + bytes(pre) + bytes(items)

fx = os.path.dirname(os.path.abspath(__file__))
kpimg_path, kpm_path = os.path.join(fx, 'kpimg'), os.path.join(fx, 'kptest.kpm')
if os.path.exists(kpimg_path) and os.path.exists(kpm_path):
    w('seed-Image-patched', patched_image(open(kpimg_path, 'rb').read(), open(kpm_path, 'rb').read()))

# x86 bzImage whose ELF has three program headers: two PT_LOAD segments and a PT_NOTE.
ph3 = (struct.pack('<IIQQQQQQ', 1, 5, 0x1000, 0xffffffff81000000, 0x1000000, 0x400, 0x400, 0x1000) +
       struct.pack('<IIQQQQQQ', 4, 4, 0x1400, 0, 0, 0x20, 0x20, 4) +
       struct.pack('<IIQQQQQQ', 1, 6, 0x2000, 0xffffffff81200000, 0x1200000, 0x200, 0x800, 0x1000))
e3 = bytearray(ehdr); struct.pack_into('<H', e3, 56, 3)
elf3 = bytearray(0x2200)
elf3[0:64] = e3; elf3[64:64+len(ph3)] = ph3
elf3[0x1000:0x1400] = (bytes(range(256)) * 4)
elf3[0x1400:0x1420] = b'\x04\0\0\0\x10\0\0\0\x03\0\0\0GNU\0' + b'\x11' * 16
elf3[0x2000:0x2200] = b'\x90' * 0x200
g3 = gz(bytes(elf3))
st3 = bytearray(setup)
struct.pack_into('<II', st3, 0x248, 0, len(g3))
w('seed-bzImage-multiload', bytes(st3) + g3 + b'\0' * 64)
