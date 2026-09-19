#!/usr/bin/env python3
"""
Solver "Kitten But Not Cat" (HOLOGY9) - KittenVault.apk, build x86_64.

Semua isi tabel dibaca langsung dari .so lewat pemetaan vaddr -> offset file
(dari program header PT_LOAD). Yang ditulis di sini cuma ALAMAT dan ALGORITMA
hasil reverse, bukan isi konstantanya.

Pemakaian:
  python3 solve_kitten.py --apk KittenVault.apk
  python3 solve_kitten.py --core libvault_core.so --sec libvault_sec.so
  python3 solve_kitten.py --core ... --sec ... --apk KittenVault.apk   # +umpan #1

Catatan: alamat di bawah khusus lib x86_64. Di ABI lain alamatnya beda.
"""
import argparse
import struct
import sys
import zipfile

# ---- alamat (vaddr) di libvault_core.so ------------------------------------
CORE_ENC_VA = 0x8F40    # 44 byte, tabel derive()
CORE_USER_VA = 0x8F6C   # 10 byte, tabel cek_username()
CORE_PASS_VA = 0x8F80   # 7 konstanta, cek_password()
# ---- alamat (vaddr) di libvault_sec.so -------------------------------------
SEC_DECOY_VA = 0x8A10   # 0x28 byte, umpan #2

USER_LEN, PASS_LEN, FLAG_LEN, SEC_LEN = 10, 7, 44, 0x28
USER_SEED = 0x55        # nilai awal "prev" di cek_username
SEC_XOR = 0x55          # XOR umpan #2 (libvault_sec)
LOGCAT_XOR = 0x43       # XOR umpan #1 (LogcatService, ada di dex, bukan di .so)
APK_LIB_DIR = "lib/x86_64/"

PREFIX, SUFFIX = b"HOLOGY9{", b"}"


class Elf:
    """ELF64 LE minimal: cuma butuh PT_LOAD untuk mapping vaddr -> offset."""

    def __init__(self, data, name):
        self.data, self.name = data, name
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            sys.exit(f"[!] {name}: bukan ELF64 little-endian")
        machine = struct.unpack_from("<H", data, 0x12)[0]
        if machine != 62:
            sys.exit(f"[!] {name}: e_machine={machine}, bukan x86_64 "
                     f"(alamat di script ini khusus x86_64)")
        phoff = struct.unpack_from("<Q", data, 0x20)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
        self.loads = []  # (vaddr, file_offset, filesz)
        for i in range(phnum):
            (p_type, _, p_off, p_va, _, p_filesz, _, _) = struct.unpack_from(
                "<IIQQQQQQ", data, phoff + i * phentsize)
            if p_type == 1:  # PT_LOAD
                self.loads.append((p_va, p_off, p_filesz))

    def read(self, va, n):
        for lva, loff, lsz in self.loads:
            if lva <= va and va + n <= lva + lsz:
                off = loff + (va - lva)
                chunk = self.data[off:off + n]
                if len(chunk) != n:
                    sys.exit(f"[!] {self.name}: file terpotong di vaddr {va:#x}")
                return chunk
        sys.exit(f"[!] {self.name}: vaddr {va:#x}+{n:#x} tidak ada di PT_LOAD mana pun "
                 f"(di luar filesz / .bss?)")


def printable(bs):
    return all(0x20 <= b < 0x7F for b in bs)


# ---- cek_username (0x7b0): (prev ^ user[i]) == tbl[i]; prev = user[i] -------
def solve_username(tbl):
    prev, out = USER_SEED, []
    for t in tbl:
        c = prev ^ t
        out.append(c)
        prev = c
    return bytes(out)


def verify_username(user, tbl):
    prev = USER_SEED
    for i, (c, t) in enumerate(zip(user, tbl)):
        assert (prev ^ c) == t, f"username[{i}]: {prev ^ c:#x} != {t:#x}"
        prev = c


# ---- cek_password (0x980): 7 persamaan, dibalik berurutan dari p0 -----------
EQUATIONS = [
    lambda p: p[0] ^ 0x77,
    lambda p: p[0] + p[1],
    lambda p: p[2] - p[1],
    lambda p: p[2] ^ p[3],
    lambda p: p[3] + p[4],
    lambda p: p[4] ^ p[5],
    lambda p: p[5] - p[6],
]


def invert_password(c):
    p = [0] * PASS_LEN
    p[0] = c[0] ^ 0x77
    p[1] = c[1] - p[0]
    p[2] = c[2] + p[1]
    p[3] = c[3] ^ p[2]
    p[4] = c[4] - p[3]
    p[5] = c[5] ^ p[4]
    p[6] = p[5] - c[6]
    return p


def solve_password(core):
    """Lebar elemen tabel konstanta tidak kelihatan dari analisis statis yang
    kamu tulis, jadi coba 1 byte lalu 4 byte (int32 LE). Yang dipakai adalah
    interpretasi yang menghasilkan password ASCII printable."""
    for width in (1, 4):
        consts = [int.from_bytes(core.read(CORE_PASS_VA + i * width, width), "little")
                  for i in range(PASS_LEN)]
        p = invert_password(consts)
        if all(0x20 <= x < 0x7F for x in p):
            return width, consts, bytes(p)
    sys.exit("[!] tabel cek_password tidak menghasilkan password ASCII printable "
             "(lebar 1 atau 4 byte). Cek lagi alamat 0x8f80 / bentuk persamaannya.")


# ---- derive (0xa80): out[i] = enc[i] ^ i ^ pwd[i % 7] -----------------------
def derive(enc, pwd):
    return bytes(enc[i] ^ i ^ pwd[i % len(pwd)] for i in range(len(enc)))


# ---- umpan ------------------------------------------------------------------
def decoy_from_sec(sec):
    return bytes(b ^ SEC_XOR for b in sec.read(SEC_DECOY_VA, SEC_LEN))


def decoy_from_dex(apk_path):
    """Umpan #1 ada di LogcatService (byte array di-XOR 0x43), yaitu di classes*.dex,
    bukan di .so. Array itu disimpan mentah di payload fill-array-data, jadi cukup
    cari ciphertext dari awalan 'HOLOGY9{' lalu bacanya sampai ketemu '}'."""
    needle = bytes(c ^ LOGCAT_XOR for c in PREFIX)
    end = SUFFIX[0] ^ LOGCAT_XOR
    with zipfile.ZipFile(apk_path) as z:
        for name in sorted(z.namelist()):
            if not (name.startswith("classes") and name.endswith(".dex")):
                continue
            d = z.read(name)
            i = d.find(needle)
            while i != -1:
                j = d.find(bytes([end]), i)
                if j != -1 and j - i < 256:
                    s = bytes(b ^ LOGCAT_XOR for b in d[i:j + 1])
                    if printable(s):
                        return s
                i = d.find(needle, i + 1)
    return None


def fmt(bs):
    return bs.decode("latin-1")


def flag_ok(bs):
    return bs.startswith(PREFIX) and bs.endswith(SUFFIX) and printable(bs)


def main():
    ap = argparse.ArgumentParser(description="Solver Kitten But Not Cat (x86_64)")
    ap.add_argument("--apk", help="KittenVault.apk (ambil lib x86_64 + cari umpan #1 di dex)")
    ap.add_argument("--core", help="path libvault_core.so (x86_64)")
    ap.add_argument("--sec", help="path libvault_sec.so (x86_64)")
    a = ap.parse_args()

    core_raw = open(a.core, "rb").read() if a.core else None
    sec_raw = open(a.sec, "rb").read() if a.sec else None
    if a.apk:
        with zipfile.ZipFile(a.apk) as z:
            try:
                if core_raw is None:
                    core_raw = z.read(APK_LIB_DIR + "libvault_core.so")
                if sec_raw is None:
                    sec_raw = z.read(APK_LIB_DIR + "libvault_sec.so")
            except KeyError as e:
                sys.exit(f"[!] tidak ada di apk: {e}")
    if core_raw is None or sec_raw is None:
        ap.error("kasih --apk, atau --core dan --sec")

    core, sec = Elf(core_raw, "libvault_core.so"), Elf(sec_raw, "libvault_sec.so")

    # username
    user_tbl = core.read(CORE_USER_VA, USER_LEN)
    user = solve_username(user_tbl)
    verify_username(user, user_tbl)
    assert printable(user), "username hasil balik tidak printable, cek tabel 0x8f6c"

    # password + verifikasi maju 7 persamaan
    width, consts, pwd = solve_password(core)
    p = list(pwd)
    for i, (eq, c) in enumerate(zip(EQUATIONS, consts)):
        got = eq(p)
        assert got == c, f"persamaan #{i}: maju={got:#x} != konstanta={c:#x}"

    # flag asli
    enc = core.read(CORE_ENC_VA, FLAG_LEN)
    flag = derive(enc, pwd)

    # umpan
    decoy2 = decoy_from_sec(sec)
    decoy1 = decoy_from_dex(a.apk) if a.apk else None

    print(f"[i] konstanta cek_password dibaca sebagai {width} byte/elemen")
    print(f"[i] 7 persamaan password: maju == konstanta, OK")
    print()
    print(f"username : {fmt(user)}")
    print(f"password : {fmt(pwd)}")
    if decoy1 is not None:
        print(f"umpan #1 : {fmt(decoy1)}   (LogcatService, dex, XOR {LOGCAT_XOR:#x})")
    elif a.apk:
        print("umpan #1 : (tidak ketemu di classes*.dex)")
    else:
        print("umpan #1 : (di dex LogcatService, bukan di .so; kasih --apk untuk ikut dicari)")
    print(f"umpan #2 : {fmt(decoy2)}   (libvault_sec.so, XOR {SEC_XOR:#x})")
    print(f"FLAG     : {fmt(flag)}")
    if not flag_ok(flag):
        print("[!] flag tidak berformat HOLOGY9{...} / tidak printable, "
              "kemungkinan derive() atau tabel 0x8f40 belum pas")


if __name__ == "__main__":
    main()
