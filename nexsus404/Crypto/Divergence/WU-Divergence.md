# Write-up — Divergence

| | |
|---|---|
| **Event** | HOLOGY 9 Quals |
| **Kategori** | Crypto |
| **Author** | Eris |
| **Poin** | 500 (dynamic scoring, turun ke 154 saat dikerjakan) |
| **Flag** | `HOLOGY9{d1vergence_p1ckl3_rce}` |

![Halaman soal Divergence](image%20copy.png)

> Something diverged while loading a language model. Can you recover the missing material and finish the message?

---

## Ringkasan

Soal ini menaruh umpan berupa *pickle RCE* pada NLTK, lengkap dengan fungsi yang seolah-olah harus dipicu lewat deserialisasi. Padahal seluruh material kunci sudah bocor di dalam source, disamarkan sebagai deretan angka. Enkripsinya cuma XOR dengan keystream deterministik, jadi flag bisa dibalik tanpa menyentuh pickle sama sekali.

## Berkas yang diberikan

```
Divergence.tar.gz
├── Divergence.py
├── output.txt
└── model.pkl        (5 byte)
```

## Analisis

### 1. Umpan yang dipasang

`Divergence.py` menyebut `nltk = 3.9.4` dan di `main()` memanggil:

```python
TransitionParser("arc-standard").parse([], "model.pkl")
```

Itu jalur CVE-2024-39705 — `TransitionParser` memuat berkas `.pkl` mentah-mentah, sehingga file pickle yang dibuat penyerang bisa mengeksekusi kode. Umpannya diperkuat oleh sepasang fungsi yang terlihat seperti tujuan akhir:

```python
PICKLE_ARMED = False

def arm():
    global PICKLE_ARMED
    PICKLE_ARMED = True

def reveal_material():
    if not PICKLE_ARMED:
        raise RuntimeError("material is unavailable")
    print("DIVERGENCE_MATERIAL=" + base64.b64encode(VAULT_SEED).decode())
```

Terbaca seperti: bangun payload pickle, panggil `arm()`, lalu panggil `reveal_material()`.

### 2. Kenapa umpan itu gugur

`model.pkl` cuma lima byte:

```
$ xxd model.pkl
00000000: 8004 7d94 2e                             ..}..
```

Dibaca per-opcode:

| Byte | Opcode | Arti |
|---|---|---|
| `80 04` | `PROTO 4` | penanda protokol pickle versi 4 |
| `7d` | `EMPTY_DICT` | dictionary kosong |
| `94` | `MEMOIZE` | simpan ke memo |
| `2e` | `STOP` | selesai |

Tidak ada `GLOBAL`, tidak ada `REDUCE`, tidak ada *gadget* apa pun. Berkas ini tidak menyimpan state parser maupun payload. Jadi jalur pickle memang tidak ke mana-mana — dia dipasang untuk membuang waktu.

### 3. Kebocoran yang sebenarnya

Yang di-redact oleh author cuma dua: konstanta `FLAG` dan baris `material` di `output.txt`. Tapi konstanta yang menurunkan seluruh kunci justru dibiarkan utuh, hanya disamarkan supaya tidak terbaca sekilas:

```python
VAULT_SEED = bytes([100,105,118,101,114,103,101,110,99,101,45,115,116,97,116,105,99,45,118,97,117,108,116,45,118,49])
```

Dua puluh enam angka itu cuma kode ASCII biasa:

```
divergence-static-vault-v1
```

### 4. Skema enkripsinya

```python
def derive_key():
    return hashlib.sha256(VAULT_SEED).digest()

def make_output():
    nonce = b"DIVERGENCE"
    stream = hashlib.sha256(derive_key() + nonce).digest()
    ciphertext = bytes(a ^ b for a, b in zip(FLAG, (stream * 4)[:len(FLAG)]))
```

Tidak ada satu pun sumber entropi waktu-jalan. Seluruh alurnya deterministik:

```
key    = SHA256("divergence-static-vault-v1")
stream = SHA256(key || "DIVERGENCE")          -> 32 byte
ct     = FLAG XOR stream
```

Karena XOR bersifat involutif, `FLAG = ct XOR stream` dengan keystream yang sama persis.

### 5. Catatan soal pengulangan `stream * 4`

Pengulangan empat kali itu tidak menambah apa-apa. XOR bekerja per posisi byte, dan pengulangan hanya menyalin ulang 32 byte yang sama — bukan mode CTR dengan counter yang berubah. Jadi byte ke-`i` selalu memakai `stream[i mod 32]`. Lagi pula flag soal ini panjangnya 30 byte, di bawah 32, sehingga bagian ulangannya tidak pernah tersentuh sama sekali.

## Data dari `output.txt`

```
nonce      = RElWRVJHRU5DRQ==                            -> "DIVERGENCE"
ciphertext = Hi4ngIj6BFtxfB59F9p2SJXXRt02RyFP5ixtO580    -> 30 byte
```

## Solver

`solve.py`:

```python
#!/usr/bin/env python3
"""
SOLVER / ANALYSIS NOTE:
-----------------------
Jalur RCE/Pickle via `model.pkl` dan `nltk.TransitionParser` pada soal ini
merupakan *rabbit hole* (umpan).

Bukti teknis:
1. File `model.pkl` hanya berukuran 5 byte (\x80\x04}\x94.) yang mewakili empty
   dictionary `{}` pada pickle protocol 4. Tidak ada opcode eksekusi/gadget
   (seperti GLOBAL atau REDUCE) di dalamnya.
2. Seluruh alur enkripsi bersifat deterministik simetris:
   - Kunci diturunkan dari VAULT_SEED (ASCII dari array integer).
   - Keystream dihasilkan dari SHA-256(key + nonce).
   - Enkripsi hanya menggunakan operasi XOR antara plaintext dan keystream.

Oleh karena itu, dekripsi dapat dilakukan langsung dengan membangkitkan
keystream yang sama dan membalasnya via XOR tanpa perlu mengeksekusi
atau memuat berkas pickle.
"""

import base64
import hashlib
import sys
from pathlib import Path


def derive_key(seed_bytes: bytes) -> bytes:
    """Menurunkan kunci utama menggunakan SHA-256 dari seed."""
    return hashlib.sha256(seed_bytes).digest()


def generate_keystream(key: bytes, nonce: bytes) -> bytes:
    """Membangkitkan 32-byte keystream deterministik."""
    return hashlib.sha256(key + nonce).digest()


def decrypt_xor(ciphertext: bytes, keystream: bytes) -> bytes:
    """
    Melakukan dekripsi XOR stream cipher.
    Menggunakan modulasi indeks (%) agar fleksibel untuk panjang
    ciphertext berapa pun tanpa perlu mereplikasi pengulangan manual.
    """
    ks_len = len(keystream)
    return bytes(b ^ keystream[i % ks_len] for i, b in enumerate(ciphertext))


def parse_output_file(file_path: str) -> tuple[bytes, bytes]:
    """Memparse file output.txt untuk mengambil nonce dan ciphertext."""
    nonce_b64 = None
    ct_b64 = None

    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File tidak ditemukan: {file_path}")

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("nonce ="):
                nonce_b64 = line.split("=", 1)[1].strip()
            elif line.startswith("ciphertext ="):
                ct_b64 = line.split("=", 1)[1].strip()

    if not nonce_b64 or not ct_b64:
        raise ValueError("Gagal menemukan nonce atau ciphertext di dalam file.")

    return base64.b64decode(nonce_b64), base64.b64decode(ct_b64)


def main():
    # 1. Reconstruct VAULT_SEED dari desimal ASCII
    seed_array = [
        100, 105, 118, 101, 114, 103, 101, 110, 99, 101, 45,
        115, 116, 97, 116, 105, 99, 45, 118, 97, 117, 108, 116, 45, 118, 49
    ]
    vault_seed = bytes(seed_array)

    # 2. Penanganan argumen CLI / Nilai Bawaan (Default)
    if len(sys.argv) > 1:
        target_file = sys.argv[1]
        print(f"[*] Membaca data dari file: {target_file}")
        nonce_bytes, ciphertext_bytes = parse_output_file(target_file)
    else:
        print("[*] Menggunakan nilai bawaan (fallback)...")
        default_nonce_b64 = "RElWRVJHRU5DRQ=="
        default_ct_b64 = "Hi4ngIj6BFtxfB59F9p2SJXXRt02RyFP5ixtO580"

        nonce_bytes = base64.b64decode(default_nonce_b64)
        ciphertext_bytes = base64.b64decode(default_ct_b64)

    # 3. Turunkan Kunci dan Keystream
    key = derive_key(vault_seed)
    keystream = generate_keystream(key, nonce_bytes)

    # 4. Dekripsi Ciphertext
    plaintext_bytes = decrypt_xor(ciphertext_bytes, keystream)

    # 5. Tampilkan Hasil
    print(f"[*] Seed Value : {vault_seed.decode('utf-8', errors='ignore')}")
    print(f"[*] Nonce      : {nonce_bytes.decode('utf-8', errors='ignore')}")
    try:
        flag = plaintext_bytes.decode("utf-8")
        print(f"\n[+] FLAG: {flag}")
    except UnicodeDecodeError:
        print(f"\n[+] Decrypted Raw Bytes: {plaintext_bytes}")


if __name__ == "__main__":
    main()
```

## Eksekusi

```
$ python3 solve.py
[*] Menggunakan nilai bawaan (fallback)...
[*] Seed Value : divergence-static-vault-v1
[*] Nonce      : DIVERGENCE

[+] FLAG: HOLOGY9{d1vergence_p1ckl3_rce}
```

Solver juga menerima berkas output sebagai argumen:

```
$ python3 solve.py output.txt
```

![Hasil eksekusi solver](image.png)

## Flag

```
HOLOGY9{d1vergence_p1ckl3_rce}
```

Nama flag-nya sendiri mengonfirmasi bahwa `p1ckl3_rce` memang cuma tema, bukan jalur solusi.

## Pelajaran

Meredaksi variabel yang bernama `FLAG` tidak ada gunanya kalau semua material yang menurunkannya dibiarkan utuh di file yang sama. Menulis seed sebagai `bytes([100, 105, ...])` alih-alih string hanya menghalangi pembacaan sekilas dan pencarian `grep` — bukan analisis. Sebaliknya, CVE populer yang dipajang mencolok justru layak dicurigai sebagai umpan sampai ada bukti fisik yang mendukungnya.
