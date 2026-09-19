# Write-up — Kitten But Not Cat

| | |
|---|---|
| **Event** | HOLOGY 9 Quals |
| **Kategori** | Reverse |
| **Author** | FAZer0 |
| **Poin** | 101 (dynamic scoring) |
| **Flag** | `HOLOGY9{r34L_c0R3_M3m0Ry_m4N1pUlaT1oN_2E9CE}` |

![Halaman soal Kitten But Not Cat](image%20copy%203.png)

> Perasaan loginnya udah bener tapi kok masih tetep eror ya, mending cari kucing deh.

---

## Ringkasan

Soal Android yang memasang **tiga flag**: dua umpan ditaruh persis di jalur yang paling pertama dicari orang, dan satu yang asli tidak tersimpan utuh di mana pun. Flag asli baru terbentuk saat runtime dari password yang benar, jadi `strings | grep HOLOGY` justru menggiring ke jawaban yang salah.

Kredensialnya dicek di native library dengan dua validator yang keduanya **invertible** — tidak ada modulo, tidak ada AND, tidak ada bit yang dibuang. Jadi tidak perlu brute force sama sekali.

## Berkas

```
Kitten_But_Not_Cat.tar.gz
└── KittenVault.zip
    └── KittenVault.apk      6.2 MB
```

## 1. Membongkar APK

```bash
tar xzf Kitten_But_Not_Cat.tar.gz
unzip -q KittenVault.zip -d vault
jadx -d src --no-res vault/KittenVault.apk
```

Paketnya `com.hology.kitten`, dan kelas aplikasinya cuma empat:

```
CryptoHelper.java      313 B
LogcatService.java     918 B
MainActivity.java     3812 B
RegisterActivity.java 2031 B
```

![Empat kelas aplikasi dan isi CryptoHelper.java](image.png)

## 2. Umpan pertama

`LogcatService.onStartCommand` menyimpan array byte yang di-XOR `0x43` lalu dibuang ke `Log.d`:

```java
byte[] bArr = {11, 12, 15, 12, 4, 26, 122, 56, ...};
StringBuilder sb = new StringBuilder("[DEBUG] Flag buffer dumped: ");
for (int i3 = 0; i3 < 46; i3++) {
    sb.append((char) (bArr[i3] ^ 67));
}
Log.d("VAULT_DEBUG", sb.toString());
```

Hasilnya:

```
HOLOGY9{f4K3_c4T_iS_N0t_s4m3_Wi7h_k1Tt3n_FL4g}
```

Isinya sendiri yang memberi tahu ini palsu — *"fake cat is not same with kitten flag"*. Letaknya sengaja di jalur `Log.d` supaya orang yang cuma menyalakan logcat langsung mendapatkannya.

`MainActivity` menunjukkan jalur yang sebenarnya:

```java
String s = cryptoHelper.checkCredentials(user, pass);
if (s != null && !s.startsWith("ERROR_")) {
    Log.d("VAULT_SUCCESS", "SUCCESS! Real Flag: " + s);
}
```

Dan `CryptoHelper` cuma perantara ke native:

```java
public native String checkCredentials(String str, String str2);
public native String getSecretKey();
static {
    System.loadLibrary("vault_sec");
    System.loadLibrary("vault_core");
}
```

## 3. Memilih ABI

APK menyertakan 8 berkas `.so` — dua library untuk empat arsitektur. Karena analisisnya statis, arsitektur host tidak membatasi, tapi `x86_64` dipilih agar bisa dilanjutkan ke analisis dinamis kalau perlu. Keempat ABI sudah dicek dan tabel ekspornya identik.

```bash
unzip -q vault/KittenVault.apk 'lib/x86_64/*' -d libs
nm -D --defined-only libs/lib/x86_64/libvault_core.so | grep Java_
# Java_com_hology_kitten_CryptoHelper_checkCredentials
```

## 4. Umpan kedua, dan jebakan alamat

`libvault_sec.so` cuma mengekspor `getSecretKey`. Isinya `malloc(0x28)` lalu loop XOR `0x55` dari data di `0x8a10`:

```
 738:  lea    0x82d1(%rip),%rcx        # 8a10
 740:  movzbl (%rax,%rcx,1),%edx
 74d:  xor    $0x55,%dl
 750:  mov    %dl,(%rbx,%rax,1)
```

Hasilnya umpan kedua:

```
HOLOGY9{f4Ke_fL4g_Fr0m_l1br4Ry_s3C_h3He}
```

**Di sini letak jebakan teknisnya.** Alamat `0x8a10` lebih besar daripada ukuran berkasnya sendiri, yang cuma 4.616 byte. Membacanya sebagai offset berkas langsung menghasilkan *out of range*. Penyebabnya terlihat di program header:

```
$ readelf -lW libvault_sec.so
LOAD  0x000000 0x0000000000000000 ... 0x000810 R E
LOAD  0x000810 0x0000000000004810 ... 0x000200 RW
LOAD  0x000a10 0x0000000000008a10 ... 0x000028 RW
```

![PT_LOAD ketiga: vaddr 0x8a10 dipetakan ke offset 0xa10, padahal berkasnya cuma 4.6 KB](image%20copy.png)

Segmen LOAD ketiga memetakan **vaddr `0x8a10` ke offset berkas `0xa10`**. Konstantanya tidak di `.rodata` seperti biasanya, melainkan di segmen RW terpisah di paling belakang. Pola yang sama berlaku di `libvault_core.so`: vaddr `0x8f40` ke offset `0xf40`.

## 5. Alur `checkCredentials`

Dari disassembly `libvault_core.so`:

```
b = cek_username(user)          // 0x7b0
a = cek_password(pass)          // 0x980
if (b && a) {
    buf = malloc(0x2d)
    derive(pass, buf, 0x2c)     // 0xa80, 44 byte
    return NewStringUTF(buf)
} else {
    // 29 byte dari 0x5a0 XOR 0x7d -> ERROR_UNAUTHORIZED_TRY_HARDER
}
```

Poin pentingnya: **flag diturunkan dari password**, bukan didekripsi dengan kunci tetap. Dua library itu juga tidak saling berhubungan — `libvault_sec.so` murni umpan, kunci 40 byte-nya tidak dipakai di mana pun.

### 5.1 Validator username — `0x7b0`

Panjang harus 10, lalu XOR berantai dengan nilai awal `0x55`:

```
 7d5:  cmp    $0xa,%eax          ; panjang == 10
 7de:  movl   $0x55,-0xc(%rsp)   ; prev = 0x55
 ...
 7f2:  xor    %eax,%ecx          ; prev ^ user[i]
 803:  cmp    %edx,%ecx          ; == tbl[i]   (tabel di 0x8f6c)
 80c:  mov    %eax,-0xc(%rsp)    ; prev = user[i]
```

Karena setiap langkah cuma XOR dan `prev` diketahui, langsung dibalik:

```
user[0] = tbl[0] ^ 0x55
user[i] = tbl[i] ^ user[i-1]
```

Hasilnya **`adminaseli`**, pas 10 huruf.

### 5.2 Validator password — `0x980`

Panjang harus 7, lalu tujuh persamaan berantai dibandingkan ke konstanta di `0x8f80`:

```
p[0] ^ 0x77
p[0] + p[1]
p[2] - p[1]
p[2] ^ p[3]
p[3] + p[4]
p[4] ^ p[5]
p[5] - p[6]
```

Ini bentuk yang berantai tapi **tetap invertible** — tidak ada modulo, tidak ada AND, tidak ada informasi yang hilang. Jadi tinggal diurut dari `p[0]`:

```
p[0] = T[0] ^ 0x77
p[1] = T[1] - p[0]
p[2] = T[2] + p[1]
p[3] = T[3] ^ p[2]
p[4] = T[4] - p[3]
p[5] = T[5] ^ p[4]
p[6] = p[5] - T[6]
```

Hasilnya **`k1tt3n5`** — nyambung dengan judul soalnya.

Satu detail yang tidak kelihatan dari disassembly saja: lebar elemen tabel konstanta itu 1 byte atau 4 byte. Solver menangani ini dengan mencoba keduanya dan memakai yang menghasilkan password ASCII printable. Yang terpakai ternyata **4 byte per elemen**.

### 5.3 Penurunan flag — `0xa80`

```
 aa3:  mul    %r8                  ; pengali ajaib -> i / 7
 ac4:  movzbl (%rcx,%rax,1),%eax   ; pwd[i % 7]
 acc:  movzbl (%rcx,%r9,1),%eax    ; enc[i]   (tabel di 0x8f40)
 ad1:  xor    %cl,%al              ; ^ i
 ad3:  xor    -0x5(%rsp),%al       ; ^ pwd[i % 7]
```

Sederhana:

```
out[i] = enc[i] ^ i ^ pwd[i % 7]
```

Password dipakai mentah sebagai keystream yang berulang tiap 7 byte. Tanpa password yang benar, tabel 44 byte itu cuma sampah — itulah sebabnya kedua umpan tadi bisa ditaruh polos.

## 6. Solver

[`solve_kitten.py`](solve_kitten.py), satu berkas, standard library saja. Seluruh isi tabel dibaca langsung dari `.so` lewat pemetaan `PT_LOAD`, jadi yang tertulis di skrip cuma **alamat dan algoritma**, bukan isi konstantanya.

```python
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
```

## 7. Hasil

```bash
python3 solve_kitten.py \
  --core libs/lib/x86_64/libvault_core.so \
  --sec  libs/lib/x86_64/libvault_sec.so \
  --apk  vault/KittenVault.apk
```

![Keluaran solver: username, password, dua umpan, dan flag asli](image%20copy%202.png)

```
[i] konstanta cek_password dibaca sebagai 4 byte/elemen
[i] 7 persamaan password: maju == konstanta, OK

username : adminaseli
password : k1tt3n5
umpan #1 : HOLOGY9{f4K3_c4T_iS_N0t_s4m3_Wi7h_k1Tt3n_FL4g}   (LogcatService, dex, XOR 0x43)
umpan #2 : HOLOGY9{f4Ke_fL4g_Fr0m_l1br4Ry_s3C_h3He}   (libvault_sec.so, XOR 0x55)
FLAG     : HOLOGY9{r34L_c0R3_M3m0Ry_m4N1pUlaT1oN_2E9CE}
```

## Flag

```
HOLOGY9{r34L_c0R3_M3m0Ry_m4N1pUlaT1oN_2E9CE}
```

Kredensial yang valid: username `adminaseli`, password `k1tt3n5`.

---

## Pelajaran

**Flag yang gampang ditemukan justru patut dicurigai.** Dua umpan di soal ini ditaruh tepat di dua tempat pertama yang orang periksa: keluaran logcat dan library dengan nama paling meyakinkan (`vault_sec`). Keduanya bahkan mengaku palsu di dalam teksnya sendiri, tapi baru terbaca setelah didekode.

**Alamat virtual bukan offset berkas.** Di `.so` kecil ini konstantanya ditaruh di segmen RW terpisah dengan vaddr jauh di atas ukuran berkas. Tanpa membaca `PT_LOAD`, semua pembacaan tabel akan gagal atau — lebih buruk — mengambil byte yang salah tanpa error.

**Berantai tidak sama dengan tidak bisa dibalik.** Ketujuh persamaan password saling bergantung, tapi seluruhnya XOR dan tambah-kurang. Yang benar-benar memaksa brute force adalah operasi yang membuang informasi seperti modulo atau AND. Membedakan keduanya lebih dulu menghemat banyak waktu.
