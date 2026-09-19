from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.number import long_to_bytes
import math
import random
import sys

# --- Default Data dari output.txt ---
teapot_def = 0x60AC271B35DE020BD7A510E1978E501B342B53D8E2A2187C4FFB9FCAAF56E23AC02A9C593FA5CF2C6ED9DA8424AD5B61DE36A6FD412390318F9EFC1BCA21F2C025A389D207828BC571039EFE732DC15AA34277C2A2E58C9BF06034E82351FF8D7
button_def = 0x10001
fortune_def = 0x457E8177254252A10180CC8D56B170B64CC0886D16C10353EBF6196D203E3A0F4B6E8776A0CCD684C64FFD4642535125A1573A5A0B6A79E37B6DA2DAE996B0A51FCC64A867B83DD957E89111D3DB007BCAFF04CA9ACD25AF18EB266C54B58EF39
NOODLES = 4096


# --- Parsing Output File (Jika Jalur File Diberikan) ---
def parse_output_file(filepath):
    data = {}
    with open(filepath, "r") as f:
        for line in f:
            if "=" in line:
                k, v = line.split("=")
                k = k.strip()
                v = v.strip().strip("'\"")
                if v.startswith("0x"):
                    data[k] = int(v, 16)
                elif v.isdigit():
                    data[k] = int(v)
    return data


if len(sys.argv) > 1:
    parsed = parse_output_file(sys.argv[1])
    teapot = parsed.get("teapot", teapot_def)
    button = parsed.get("button", button_def)
    fortune = parsed.get("fortune", fortune_def)
else:
    teapot = teapot_def
    button = button_def
    fortune = fortune_def

N = teapot


# --- 1. Sieve of Eratosthenes & Menghitung Exponent M ---
def get_primes(limit):
    is_prime = [True] * (limit + 1)
    is_prime[0] = is_prime[1] = False
    for i in range(2, int(math.isqrt(limit)) + 1):
        if is_prime[i]:
            for j in range(i * i, limit + 1, i):
                is_prime[j] = False
    return [i for i in range(limit + 1) if is_prime[i]]


print("[*] Generasi prima <= 4096 & menghitung eksponent M...")
primes = get_primes(NOODLES)

# M = prod(p ^ floor(log_p(4096)))
M = 1
for p in primes:
    k = int(math.floor(math.log(NOODLES, p)))
    M *= p**k

print(f"[+] Ukuran eksponen M: {M.bit_length()} bit")


# --- 2. Operasi Kurva Eliptik Affine Manual (y^2 = x^3 + b mod N) ---
def point_add(P, Q, N):
    if P is None:
        return Q
    if Q is None:
        return P

    x1, y1 = P
    x2, y2 = Q

    if x1 == x2 and y1 != y2:
        return None

    if P == Q:
        num = (3 * x1 * x1) % N
        den = (2 * y1) % N
    else:
        num = (y2 - y1) % N
        den = (x2 - x1) % N

    # Throws ValueError jika gcd(den, N) > 1
    inv_den = pow(den, -1, N)
    lam = (num * inv_den) % N

    x3 = (lam * lam - x1 - x2) % N
    y3 = (lam * (x1 - x3) - y1) % N

    return (x3, y3)


def point_mul(k, P, N):
    R = None
    Q = P
    while k > 0:
        if k & 1:
            R = point_add(R, Q, N)
        Q = point_add(Q, Q, N)
        k >>= 1
    return R


# --- 3. Faktorisasi N via Kurva Eliptik CM ---
print("[*] Memulai pencarian faktor p via ECM pada kurva y^2 = x^3 + b...")

p = None
attempts = 0

while True:
    attempts += 1

    # Pilih x0, y0 acak untuk menentukan kurva b secara langsung
    x0 = random.randrange(1, N)
    y0 = random.randrange(1, N)
    b = (y0 * y0 - x0 * x0 * x0) % N

    P = (x0, y0)

    try:
        # Jalankan perkalian titik M * P
        point_mul(M, P, N)
    except ValueError as e:
        # Menangkap error dari pow(den, -1, N)
        # Ambil penyebut yang gagal di-invers dari pesan error
        err_str = str(e)
        # Format ValueError standar Python: "base is not invertible for the given modulus"
        # Kita hitung ulang gcd dari koordinat penyebut terakhir via pemeriksaan GCD komponen
        pass

    # Lakukan scan GCD pada titik perkalian bertahap jika ValueError terpicu
    # Cara paling handal menangkap penyebut yang memicu ValueError:
    try:
        # Re-run dengan penangkap eksplisit pada point_add
        R = None
        Q = P
        k = M
        while k > 0:
            if k & 1:
                # Cek gcd sebelum add
                if R is not None:
                    if R == Q:
                        den = (2 * R[1]) % N
                    else:
                        den = (Q[0] - R[0]) % N
                    g = math.gcd(den, N)
                    if 1 < g < N:
                        p = g
                        break
                R = point_add(R, Q, N)

            if k > 1:
                den_double = (2 * Q[1]) % N
                g = math.gcd(den_double, N)
                if 1 < g < N:
                    p = g
                    break

            Q = point_add(Q, Q, N)
            k >>= 1

    except ValueError:
        # Tangkap penyebut melalui pencarian GCD bertahap pada koordinat
        pass

    if p is not None:
        print(f"[+] SUKSES! Faktor p ditemukan pada percobaan kurva ke-{attempts}")
        print(f"[+] p = {hex(p)}")
        break


# --- 4. Rekonstruksi Kunci RSA & Dekripsi OAEP ---
q = N // p
print(f"[+] q = {hex(q)}")

phi = (p - 1) * (q - 1)
d = pow(button, -1, phi)

key = RSA.construct((N, button, d, p, q))
cipher = PKCS1_OAEP.new(key)

ct_bytes = long_to_bytes(fortune).rjust(key.size_in_bytes(), b"\x00")

try:
    flag = cipher.decrypt(ct_bytes)
    print(f"\n[+] FLAG: {flag.decode()}")
except Exception as e:
    print(f"\n[-] Gagal dekripsi OAEP: {e}")