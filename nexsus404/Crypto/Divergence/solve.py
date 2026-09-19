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