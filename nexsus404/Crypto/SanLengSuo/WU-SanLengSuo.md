# Write-up — 三棱锁 (Sān léng suǒ / "Kunci Tiga Sisi")

| | |
|---|---|
| **Event** | HOLOGY 9 Quals |
| **Kategori** | Crypto |
| **Author** | Jersyy |
| **Poin** | 500 (dynamic scoring) |
| **Flag** | `HOLOGY9{6a13f7376abb4f93cbf42fd8e2f1dd9c}` |

![Halaman soal 三棱锁](image%20copy.png)

> handmade RSA is cool!

---

## Ringkasan

Soal membangun prima RSA lewat norma bilangan bulat **Eisenstein**. Konstruksinya menanam backdoor *Complex Multiplication*: ada satu kurva eliptik berbentuk `y² = x³ + b` yang jumlah titiknya di 𝔽ₚ persis sama dengan sebuah bilangan **4096-powersmooth**. Akibatnya modulus bisa difaktorkan dengan ECM terbatas dalam hitungan detik. Judulnya sendiri sudah bocor: *tiga sisi* menunjuk ke akar ketiga dari satu.

## Berkas yang diberikan

```
三棱锁.tar.gz
├── challenge.py
└── output.txt
```

## Analisis

### 1. Membongkar penyamaran nama

Seluruh identifier di `challenge.py` diganti kata-kata dapur. Pemetaannya:

| Nama di soal | Nilai / makna sebenarnya |
|---|---|
| `NOODLES` = 4096 | batas smoothness |
| `LUGGAGE` = 384 | ukuran prima dalam bit |
| `BUTTON` = 65537 | eksponen publik `e` |
| `weigh(a, b)` | fungsi norma |
| `stir(u, v)` | perkalian |
| `market(limit)` | kumpulan "atom" |
| `cook(...)` | pembangun elemen smooth |
| `jade`, `paper` | prima `p` dan `q` |
| `teapot` | modulus `n` |
| `fortune` | ciphertext |

### 2. Mengenali strukturnya

```python
def weigh(node):
    left_arm, right_arm = node
    return left_arm * left_arm - left_arm * right_arm + right_arm * right_arm

def stir(first_node, second_node):
    a, b = first_node
    c, d = second_node
    return (a * c - b * d, a * d + b * c - b * d)
```

`weigh(a, b) = a² − ab + b²` adalah bentuk norma pada **bilangan bulat Eisenstein** ℤ[ω], dengan ω akar primitif ketiga dari satu sehingga `ω² = −ω − 1`. Dengan relasi itu:

```
(a + bω)(c + dω) = ac + (ad + bc)ω + bd·ω²
                 = (ac − bd) + (ad + bc − bd)ω
```

yang persis sama dengan `stir`. Verifikasi cepat bahwa `stir` memang perkalian dan `weigh` memang norma:

```python
for _ in range(5):
    u = (randint(-50, 50), randint(-50, 50))
    v = (randint(-50, 50), randint(-50, 50))
    assert weigh(stir(u, v)) == weigh(u) * weigh(v)      # lolos
```

Sifat multiplikatif `N(uv) = N(u)·N(v)` terpenuhi, jadi dugaannya benar.

### 3. Bagaimana prima dibangun

`market(4096)` mengumpulkan semua pasangan `(a, b)` yang normanya bilangan prima dan tidak lebih dari 4096 — inilah "atom", yaitu prima-prima Eisenstein kecil.

`cook` lalu mengalikan atom-atom acak sampai normanya mencapai 384 bit, dengan jatah tiap prima dibatasi pangkat tertinggi yang masih ≤ 4096:

```python
power = size
budgets[size] = 0
while power <= limit:
    budgets[size] += 1
    power *= size
```

Hasilnya sebuah elemen `z ∈ ℤ[ω]` dengan **N(z) bersifat 4096-powersmooth**.

Prima RSA pertama lalu diambil dari:

```python
jade = weigh((crystal[0] - 1, crystal[1]))       # = N(z − 1)
```

Jadi **p = N(z − 1)**, sementara yang smooth justru **N(z)**. Prima kedua cuma prima acak 384 bit biasa.

### 4. Jebakan: Pollard's p − 1 tidak jalan

Godaan pertamanya adalah menyimpulkan `p − 1` smooth. Itu keliru. Jabarkan normanya:

```
p = N(z − 1) = (z − 1)(z̄ − 1) = z·z̄ − (z + z̄) + 1 = N(z) − Tr(z) + 1
```

sehingga

```
p − 1 = N(z) − Tr(z)
```

`N(z)` memang smooth, tapi `Tr(z)` adalah bilangan sekitar 192 bit yang sama sekali tidak dikendalikan konstruksi atom. **Smoothness tidak awet terhadap pengurangan** — selisih bilangan smooth dengan bilangan sebesar itu hampir pasti punya faktor prima besar. Terbukti setelah faktorisasi diketahui:

```
p − 1 : faktor kecil [2, 2, 3, 3, 3] -> sisa 381 bit, bukan prima
p + 1 : faktor kecil [2, 11, 1567]   -> sisa 373 bit, bukan prima
```

Pollard p−1 maupun Williams p+1 dengan batas 4096 tidak akan pernah berhasil.

### 5. Celah yang sebenarnya: Complex Multiplication

Yang dicari adalah grup yang ordernya benar-benar `N(z)`, bukan `p − 1`. Kuncinya satu langkah aljabar:

Misalkan **π = 1 − z**. Maka:

```
N(π)     = N(1 − z) = N(z − 1) = p        <- norma-nya tepat p
N(π − 1) = N(−z)    = N(z)     = smooth   <- selisihnya dengan 1 bernorma smooth
```

Untuk `p ≡ 1 (mod 3)`, kurva `E : y² = x³ + b` atas 𝔽ₚ punya `j`-invariant 0 dan perkalian kompleks oleh ℤ[ω]. Grup automorfismanya berorde 6, sehingga ada **6 sextic twist**, dan jumlah titik tiap twist diberikan oleh norma `(1 − u·π)` untuk unit `u ∈ μ₆`. Untuk Frobenius `π = 1 − z`:

```
#E(𝔽ₚ) = N(π − 1) = N(z)
```

Artinya salah satu dari enam twist itu ordernya **persis** bilangan 4096-powersmooth tadi.

### 6. Konsekuensinya

ECM fase 1 dengan `B = 4096` pasti menemukan `p`, asalkan kurvanya dibatasi pada keluarga `y² = x³ + b`. Skalarnya:

```
M = ∏  q ^ floor(log_q 4096)     untuk setiap prima q ≤ 4096
```

Pangkatnya harus `floor(log_q 4096)` — bukan sampai `2³⁸⁴` — karena itu persis jatah pemakaian yang diberlakukan `cook`. Dengan batas ini `M` cuma 5925 bit. Karena `M` habis membagi `#E(𝔽ₚ) = N(z)`, maka `M·P = O` di 𝔽ₚ tapi tidak di 𝔽_q, sehingga inversi modular gagal dan `gcd` membocorkan `p`.

Karena `b` acak mendarat seragam di antara 6 kelas twist, **peluang berhasil tiap percobaan adalah 1/6**. Rata-rata cukup sekitar 6 kurva.

Satu detail implementasi: jangan menebak `b` lalu mencari titik di kurvanya (butuh akar kuadrat modular). Ambil `x₀, y₀` acak dulu, lalu hitung `b = y₀² − x₀³ mod N` — titiknya otomatis valid.

## Data dari `output.txt`

```
noodles = 0x1000      (4096)
luggage = 0x180       (384)
button  = 0x10001     (65537)
teapot  = 0x60ac271b...51ff8d7      (modulus, 768 bit)
fortune = 0x457e8177...4b58ef39     (ciphertext)
```

## Solver

`solve.py`:

```python
#!/usr/bin/env python3
"""
SOLVER: 三棱锁 (San Leng Suo / Three-Sided Lock)
================================================================================
KENAPA KURVA DENGAN j = 0 (y^2 = x^3 + b) YANG DIPILIH?
--------------------------------------------------------------------------------
1. Konstruksi prima p pada soal ini menggunakan norma Eisenstein: p = N(z - 1).
2. Kurva eliptik E: y^2 = x^3 + b memiliki Automorphism Group berorde 6 (Complex
   Multiplication oleh Z[omega], yaitu ring bilangan bulat Eisenstein).
3. Untuk p = 1 mod 3, Kurva E over F_p memiliki j-invariant j = 0. Jumlah titik
   pada 6 sextic twist-nya diberikan oleh N(1 - u*pi) untuk unit u in mu_6.
4. Karena pi = 1 - z (sehingga N(pi) = p), salah satu sextic twist memiliki order
   grup #E(F_p) = N(1 - pi) = N(z).
5. Nilai N(z) dibangun dari perkalian prima-prima Eisenstein kecil (atom) dengan
   norma <= 4096, sehingga N(z) bersifat 4096-powersmooth.

KENAPA BATAS 4096 SUDAH CUKUP?
--------------------------------------------------------------------------------
Fungsi `cook` mengalikan atom-atom Eisenstein sedemikian rupa sehingga pemakaian
tiap prima q <= 4096 dibatasi paling banyak q^k <= 4096, yaitu k = floor(log_q(4096)).
Oleh karena itu, faktor-faktor prima dari N(z) seluruhnya <= 4096 dengan pangkat
maksimum floor(log_q(4096)). Skalar M = prod(q^floor(log_q(4096))) membagi habis
order grup #E(F_p), sehingga M * P = O (titik netral) pada F_p.
================================================================================
"""

import sys
import re
import random
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA

# ==============================================================================
# DATA DEFAULT DARI OUTPUT.TXT
# ==============================================================================
DEFAULT_N_HEX = (
    "0x60ac271b35de020bd7a510e1978e501b342b53d8e2a2187c4ffb9fcaaf56e23ac02a9c593fa"
    "5cf2c6ed9da8424ad5b61de36a6fd412390318f9efc1bca21f2c025a389d207828bc571039efe"
    "732dc15aa34277c2a2e58c9bf06034e82351ff8d7"
)
DEFAULT_E_HEX = "0x10001"
DEFAULT_CT_HEX = (
    "0x457e8177254252a10180cc8d56b170b64cc0886d16c10353ebf6196d203e3a0f4b6e8776a0c"
    "cd684c64ffd4642535125a1573a5a0b6a79e37b6da2dae996b0a51fcc64a867b83dd957e8911"
    "1d3db007bcaff04ca9acd25af18eb266c54b58ef39"
)

# ==============================================================================
# UTILITAS MATEMATIKA (PARSING PRIMA & PRECOMPUTE M)
# ==============================================================================
def sieve_primes(limit):
    """Saringan Eratosthenes sederhana untuk membangun daftar prima <= limit."""
    is_prime = [True] * (limit + 1)
    is_prime[0] = is_prime[1] = False
    for i in range(2, int(limit**0.5) + 1):
        if is_prime[i]:
            for j in range(i * i, limit + 1, i):
                is_prime[j] = False
    return [p for p in range(limit + 1) if is_prime[p]]

def compute_M(limit=4096):
    """
    Menghitung M = prod(q ^ floor(log_q(limit))) untuk setiap prima q <= limit.
    """
    primes = sieve_primes(limit)
    M = 1
    for q in primes:
        k_pow = q
        while k_pow * q <= limit:
            k_pow *= q
        M *= k_pow
    return M

def gcd(a, b):
    while b:
        a, b = b, a % b
    return a

# ==============================================================================
# ARITMETIKA KURVA ELIPTIK DENGAN MODULAR INVERSE FAILURE CATCHING
# ==============================================================================
class FoundFactorException(Exception):
    def __init__(self, factor):
        self.factor = factor

def inv_mod(x, N):
    """
    Menghitung inversi modular x mod N.
    Jika gcd(x, N) > 1, melempar FoundFactorException dengan faktor terdeteksi.
    """
    x = x % N
    if x == 0:
        raise FoundFactorException(N)
    try:
        return pow(x, -1, N)
    except ValueError:
        g = gcd(x, N)
        if 1 < g < N:
            raise FoundFactorException(g)
        raise

def point_add(P1, P2, a, N):
    """Penjumlahan dua titik P1 dan P2 pada kurva y^2 = x^3 + a*x + b mod N."""
    if P1 is None:
        return P2
    if P2 is None:
        return P1

    x1, y1 = P1
    x2, y2 = P2

    if x1 == x2 and (y1 + y2) % N == 0:
        return None  # Point at infinity

    if x1 == x2 and y1 == y2:
        # Gradien m = (3*x1^2 + a) / (2*y1) mod N
        num = (3 * x1 * x1 + a) % N
        den = (2 * y1) % N
        m = (num * inv_mod(den, N)) % N
    else:
        # Gradien m = (y2 - y1) / (x2 - x1) mod N
        num = (y2 - y1) % N
        den = (x2 - x1) % N
        m = (num * inv_mod(den, N)) % N

    x3 = (m * m - x1 - x2) % N
    y3 = (m * (x1 - x3) - y1) % N
    return (x3, y3)

def point_mul(k, P, a, N):
    """Penggandaan titik k * P menggunakan algoritma Double-and-Add."""
    R = None
    Q = P
    while k > 0:
        if k & 1:
            R = point_add(R, Q, a, N)
        Q = point_add(Q, Q, a, N)
        k >>= 1
    return R

# ==============================================================================
# PARSER OUTPUT.TXT
# ==============================================================================
def parse_output_file(filepath):
    with open(filepath, "r") as f:
        content = f.read()

    n_match = re.search(r"(?:modulus|N)\s*=\s*(0x[0-9a-fA-F]+|[0-9]+)", content)
    e_match = re.search(r"(?:exponent|e)\s*=\s*(0x[0-9a-fA-F]+|[0-9]+)", content)
    ct_match = re.search(r"(?:ciphertext|ct|c)\s*=\s*(0x[0-9a-fA-F]+|[0-9]+)", content)

    if not (n_match and e_match and ct_match):
        raise ValueError("Gagal memparse N, e, atau ciphertext dari file output.")

    def to_int(val_str):
        return int(val_str, 16) if val_str.startswith("0x") else int(val_str)

    return to_int(n_match.group(1)), to_int(e_match.group(1)), to_int(ct_match.group(1))

# ==============================================================================
# MAIN EXECUTOR
# ==============================================================================
def main():
    if len(sys.argv) > 1:
        print(f"[*] Membaca data dari file: {sys.argv[1]}")
        N, e, ct_int = parse_output_file(sys.argv[1])
    else:
        print("[*] Menggunakan data bawaan (default parameters)...")
        N = int(DEFAULT_N_HEX, 16)
        e = int(DEFAULT_E_HEX, 16)
        ct_int = int(DEFAULT_CT_HEX, 16)

    print("[*] Precomputing skalar M (batas powersmooth = 4096)...")
    M = compute_M(4096)
    print(f"[+] Nilai M berhasil dihitung ({M.bit_length()} bit).")

    print("[*] Memulai ECM khusus pada kurva y^2 = x^3 + b over Z_N...")

    a = 0
    attempt = 0
    p = None

    random.seed(0x3E31)

    while True:
        attempt += 1
        x0 = random.randint(2, N - 1)
        y0 = random.randint(2, N - 1)
        b = (y0 * y0 - x0 * x0 * x0) % N
        P = (x0, y0)

        try:
            _ = point_mul(M, P, a, N)
        except FoundFactorException as ex:
            p = ex.factor
            print(f"[+] FAKTOR DITEMUKAN pada percobaan kurva ke-{attempt}!")
            break

    q = N // p
    assert p * q == N, "Faktorisasi gagal, p * q != N"

    print(f"    p = {p}")
    print(f"    q = {q}")

    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)

    key = RSA.construct((N, e, d, p, q))
    cipher = PKCS1_OAEP.new(key)

    ct_bytes = ct_int.to_bytes((ct_int.bit_length() + 7) // 8, byteorder="big")

    try:
        flag = cipher.decrypt(ct_bytes)
        print("\n==================================================")
        print(f"FLAG: {flag.decode('utf-8', errors='ignore')}")
        print("==================================================")
    except Exception as err:
        print(f"[-] Dekripsi OAEP gagal: {err}")

if __name__ == "__main__":
    main()
```

## Eksekusi

```
$ python3 solve.py
[*] Menggunakan data bawaan (default parameters)...
[*] Precomputing skalar M (batas powersmooth = 4096)...
[+] Nilai M berhasil dihitung (5925 bit).
[*] Memulai ECM khusus pada kurva y^2 = x^3 + b over Z_N...
[+] FAKTOR DITEMUKAN pada percobaan kurva ke-5!
    p = 4213470683980350819712549123806995038584889988349919766664359324881550251249558313724284800241569365868920399092139
    q = 2226278711500171639846453759164882702603255988084278229401157571714018656478009063384946445038913292761087556885884

==================================================
FLAG: HOLOGY9{6a13f7376abb4f93cbf42fd8e2f1dd9c}
==================================================
```

Faktor ketemu di kurva ke-5, konsisten dengan ekspektasi 1/6 per percobaan. Total runtime sekitar 4 detik.

![Hasil eksekusi solver](image.png)

*(Percobaan pertama pada screenshot gagal karena `SyntaxError` — konstanta seed sempat tertulis `0x3S31`, dan `S` bukan digit heksadesimal. Setelah diperbaiki menjadi `0x3E31`, solver langsung jalan.)*

## Flag

```
HOLOGY9{6a13f7376abb4f93cbf42fd8e2f1dd9c}
```

## Pelajaran

Konstruksi prima yang "buatan tangan" hampir selalu menanam struktur yang tidak dimiliki prima acak. Di sini penyamarannya berlapis: nama fungsi diacak, aljabarnya dipindah ke ring yang jarang dipakai, dan smoothness-nya ditaruh pada besaran yang **bukan** `p − 1` sehingga serangan refleks gagal. Yang membuka jalan cuma satu langkah aljabar — menyadari bahwa `π = 1 − z` memindahkan smoothness dari `N(z)` ke order grup sebuah kurva CM.
