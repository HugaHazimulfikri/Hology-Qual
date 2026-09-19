# Hology-Qual

Write-up dan solver untuk **HOLOGY 9.0 Quals** (HoloHack).

Seluruh berkas ada di [`nexsus404/`](nexsus404/), dikelompokkan per kategori.

| Kategori | Soal | Poin | Write-up |
|---|---|---|---|
| Crypto | Divergence | 500 | [WU](nexsus404/Crypto/Divergence/WU-Divergence.md) |
| Crypto | 三棱锁 (Sān léng suǒ) | 500 | [WU](nexsus404/Crypto/SanLengSuo/WU-SanLengSuo.md) |
| Forensics | Jarvis, Throw the match and blame supports | 220 | [WU](nexsus404/Forensics/Jarvis/WU-Jarvis.md) |
| Reverse | Usseewa | 500 | [WU](nexsus404/Reverse/Usseewa/WU-Usseewa.md) |
| Reverse | Kitten But Not Cat | 101 | [WU](nexsus404/Reverse/KittenButNotCat/WU-KittenButNotCat.md) |
| Pwn | Between Two Worlds | 136 | [WU](nexsus404/Pwn/BetweenTwoWorlds/writeup.md) |

Poin yang tertera adalah nilai awal soal; papan skor memakai *dynamic scoring*,
jadi nilainya menurun seiring bertambahnya tim yang menyelesaikan.

## Ringkasan teknik

- **Divergence** — jebakan pickle RCE (NLTK CVE-2024-39705); kunci XOR-nya justru
  bocor utuh di source sebagai array desimal.
- **三棱锁** — RSA dengan prima dari norma bilangan bulat Eisenstein. `p = N(z-1)`
  sementara `N(z)` yang powersmooth, sehingga Pollard p−1 gugur. Dipecahkan lewat
  ECM pada kurva CM `y² = x³ + b`.
- **Jarvis** — dump SPI-NAND dengan OOB menempel; kunci AES diturunkan dari CPU
  serial dan U-Boot keyseed, lalu dipakai mendekripsi sesi MQTT-over-TLS-PSK.
- **Usseewa** — game Godot 4.7; GDScript ter-tokenisasi biner, kunci tersembunyi
  sebagai posisi dan rotasi node di scene, fungsi campurnya di GDExtension DLL.
- **Kitten But Not Cat** — APK dengan dua flag umpan; flag asli diturunkan saat
  runtime dari password yang benar di dalam native library.
- **Between Two Worlds** — batas FFI Rust↔C; function pointer di struct ditimpa,
  lalu partial overwrite 1 byte karena binary remote tidak disertakan.

## Catatan

Berkas berukuran besar (dump memori, image forensik, APK, `.dex`) sengaja tidak
disertakan. Yang ada di sini adalah write-up, solver, dan sumber soal yang kecil.
