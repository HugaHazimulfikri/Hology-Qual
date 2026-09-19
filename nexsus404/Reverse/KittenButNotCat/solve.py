#!/usr/bin/env python3
"""
Solver "Kitten But Not Cat" - HOLOGY 9 Quals (Reverse)

APK com.hology.kitten memasang tiga flag: dua umpan di jalur yang gampang
ditemukan, satu asli yang cuma keluar kalau kredensialnya benar.

  1. LogcatService.onStartCommand  -> XOR 0x43  -> umpan
  2. libvault_sec.so getSecretKey  -> XOR 0x55  -> umpan
  3. libvault_core.so checkCredentials -> flag asli, diturunkan DARI password

Validasi di libvault_core.so:
  username: panjang 10, XOR berantai, prev awal 0x55
            tbl[i] == user[i] ^ prev  ; prev = user[i-1]
  password: panjang 7, tujuh persamaan berantai
            p0^0x77, p0+p1, p2-p1, p2^p3, p3+p4, p4^p5, p5-p6
  flag:     out[i] = enc[i] ^ i ^ pwd[i % 7]     (44 byte)
"""
import struct

CORE = 'libs/lib/x86_64/libvault_core.so'
SEC  = 'libs/lib/x86_64/libvault_sec.so'

def vaddr_to_off(v, seg_vaddr=0x8f40, seg_off=0xf40):
    """Segmen LOAD ketiga: vaddr 0x8f40 dipetakan ke offset berkas 0xf40."""
    return seg_off + (v - seg_vaddr)

core = open(CORE, 'rb').read()

# --- username: XOR berantai, nilai awal 0x55 ---
tbl = core[vaddr_to_off(0x8f6c):vaddr_to_off(0x8f6c) + 10]
prev, user = 0x55, ''
for t in tbl:
    c = t ^ prev
    user += chr(c)
    prev = c

# --- password: balik tujuh persamaan ---
T = [struct.unpack_from('<i', core, vaddr_to_off(0x8f80) + 4 * i)[0] for i in range(7)]
p = [0] * 7
p[0] = T[0] ^ 0x77
p[1] = T[1] - p[0]
p[2] = T[2] + p[1]
p[3] = T[3] ^ p[2]
p[4] = T[4] - p[3]
p[5] = T[5] ^ p[4]
p[6] = p[5] - T[6]
pwd = bytes(p)

assert (p[0] ^ 0x77 == T[0] and p[0] + p[1] == T[1] and p[2] - p[1] == T[2]
        and p[2] ^ p[3] == T[3] and p[3] + p[4] == T[4] and p[4] ^ p[5] == T[5]
        and p[5] - p[6] == T[6]), "password tidak lolos verifikasi maju"

# --- flag: diturunkan dari password ---
enc = core[vaddr_to_off(0x8f40):vaddr_to_off(0x8f40) + 0x2c]
flag = bytes(enc[i] ^ (i & 0xff) ^ pwd[i % 7] for i in range(0x2c))

# --- dua umpan, untuk pembanding ---
decoy_logcat = bytes(x ^ 0x43 for x in [
    11, 12, 15, 12, 4, 26, 122, 56, 37, 119, 8, 112, 28, 32, 119, 23, 28, 42,
    16, 28, 13, 115, 55, 28, 48, 119, 46, 112, 28, 20, 42, 116, 43, 28, 40,
    114, 23, 55, 112, 45, 28, 5, 15, 119, 36, 62])
sec = open(SEC, 'rb').read()
decoy_sec = bytes(b ^ 0x55 for b in sec[0xa10:0xa10 + 0x28])

print(f"username : {user}   (panjang {len(user)})")
print(f"password : {pwd.decode()}   (panjang {len(pwd)})")
print()
print(f"umpan 1 (LogcatService) : {decoy_logcat.decode()}")
print(f"umpan 2 (libvault_sec)  : {decoy_sec.decode()}")
print()
print(f"FLAG ASLI : {flag.decode()}")
