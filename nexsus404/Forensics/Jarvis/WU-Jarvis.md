# Write-up — Jarvis, Throw the match and blame supports

| | |
|---|---|
| **Event** | HOLOGY 9 Quals |
| **Kategori** | Forensics |
| **Author** | ghoti |
| **Poin** | 220 saat dikerjakan (dynamic scoring, turun ke 116) |
| **Flag** | `HOLOGY9{j4rvi5_d31373_7h3_b0dyc4m_f007493_AtSYwAZ25A1z0a8E}` |

> Customer's house got broken into last week. Legal is now VERY interested in whether the intruder used a certain thing that a certain someone warned about a certain amount of times.

Password arsip: `hololive_apanya_hology_bang`

---

## Ringkasan

Soal ini dump SPI-NAND dari sebuah smart lock. Rantainya berlapis empat: lepas OOB dari dump mentah, carve partisi dengan peta yang ternyata menyesatkan, turunkan kunci AES dari dua artefak yang terpisah di flash, lalu pakai hasilnya untuk mendekripsi sesi MQTT-over-TLS yang tersimpan sebagai pcap. Flag ada di payload MQTT terakhir.

## Berkas yang diberikan

```
attachment.zip
└── target/
    ├── flash.bin      16.5 MB
    └── README.txt     264 B
```

`README.txt` memberi geometri halamannya:

```
Recovered flash dump - SmartLatch SL-200 SPI-NAND (MX35LF1GE4AB)
Extracted with:  nanddump --oob -f flash.bin /dev/mtd0
Page geometry:   2048 bytes data + 64 bytes OOB
Total pages:     8192
```

---

## 1. Melepas OOB

`file flash.bin` melaporkan `DOS/MBR boot sector ... ID=0xee ... GPT`. Itu mustahil — ini dump NAND mentah dari smart lock, bukan disk. Dan `xxd` menunjukkan 0x00 sampai offset 0x90.

Kuncinya di aritmetika: `8192 x (2048 + 64) = 17.301.504`, persis ukuran `flash.bin`. Jadi OOB-nya masih menempel, 64 byte sampah menyelip tiap 2 KB, dan itu merusak semua struktur di dalamnya.

Tidak ada tool CLI standar untuk melepasnya — `nanddump` hanya untuk perangkat asli. Jadi tulis sendiri:

```python
with open('flash.bin','rb') as f_in, open('clean_flash.bin','wb') as f_out:
    while chunk := f_in.read(2048 + 64):
        f_out.write(chunk[:2048])
```

Hasilnya `clean_flash.bin` tepat 16.777.216 byte (8192 x 2048).

## 2. binwalk gagal, cari magic manual

Setelah OOB lepas, `file` masih melaporkan GPT palsu yang sama, dan `binwalk` cuma mengeluarkan satu baris:

```
DECIMAL   HEXADECIMAL   DESCRIPTION
0         0x0           EFI Global Partition Table, total size: 16252416
```

Tidak ada filesystem sama sekali. Ternyata `binwalk` memang melewatkannya. Pencarian magic manual yang berhasil:

```bash
grep -abo 'hsqs' clean_flash.bin      # 2097152  -> 0x200000  squashfs
grep -abo 'keyseed=' clean_flash.bin  # 1573073  -> 0x1800d1  uboot-env
```

**Ini pelajaran pertama soal ini: jangan percaya `binwalk` sebagai satu-satunya alat survei.**

## 3. U-Boot environment dan rootfs

![U-Boot env, carve squashfs, dan isi rootfs](image.png)

```bash
dd if=clean_flash.bin bs=4096 skip=384 count=16 status=none | strings
```

```
bootcmd=nand read ${loadaddr} 0x200000 0x400000; bootm ${loadaddr}
bootdelay=1
baudrate=115200
ethaddr=02:11:22:33:44:55
mtdparts=nand0:512k(bootloader),128k(uboot-env),4m(rootfs),512k(nvram),-(userdata)
keyseed=60317a5569431e83ac39f4e01302d888
```

Dua hal penting di sini. Pertama, `keyseed` — salah satu dari dua bahan kunci. Kedua, `bootcmd` membaca kernel dari `0x200000`, yang mengonfirmasi lokasi rootfs dan membuktikan peta partisi versi polos tidak berlaku.

Carve dan ekstrak rootfs-nya:

```bash
dd if=clean_flash.bin of=rootfs.squashfs bs=1M skip=2 status=none
unsquashfs -d rootfs rootfs.squashfs
find rootfs -type f
```

Cuma empat berkas:

```
rootfs/etc/config/device.conf
rootfs/etc/hostname
rootfs/etc/passwd
rootfs/etc/init.d/S30nvram
```

## 4. Resep kunci ada di script init

`rootfs/etc/init.d/S30nvram` membocorkan seluruh skemanya lewat komentar:

```sh
# HUK = SHA256( CPU_ID_ascii || KEYSEED_ascii )
#   CPU_ID   - juga dicatat kernel saat boot ("CPU: serial <hex>" di dmesg)
#   KEYSEED  - dari U-Boot environment
#
# NVRAM (mtd3) layout:
#   offset 0x00 .. 0x10  - 16-byte AES-CBC IV
#   offset 0x10 .. EOF   - AES-256-CBC ciphertext
#                          (trailing 0x00 padding adalah partition slack)
```

![Komentar S30nvram, carve NVRAM, dan CPU serial](image%20copy.png)

## 5. Menurunkan offset NVRAM yang benar

`mtdparts` bilang urutannya bootloader 512k, uboot-env 128k, rootfs 4m, nvram 512k, sisanya userdata. Kalau dihitung polos dari nol, rootfs mestinya mulai di `0xa0000`. Kenyataannya env di `0x180000` dan squashfs di `0x200000`.

Jadi layout fisiknya bergeser. Yang dipakai adalah **panjang** dari `mtdparts`, dengan titik jangkar `0x200000` dari `bootcmd`:

| Partisi | Offset asli |
|---|---|
| rootfs | `0x200000` – `0x600000` (4m) |
| nvram | `0x600000` – `0x680000` (512k) |
| userdata | `0x680000` – akhir |

```bash
dd if=clean_flash.bin of=nvram.bin bs=1024 skip=6144 count=512 status=none
xxd nvram.bin | head -20
```

IV-nya `9054362265ecac157a970b9b874baf16`, ciphertext acak dari `0x10`, lalu mendadak `0x00` semua mulai `0x110`. Jadi ciphertext-nya cuma 256 byte — kelipatan 16, pas untuk blok AES — dan sisanya slack yang harus dibuang.

CPU serial diambil dari boot log yang tertinggal di flash:

```bash
strings clean_flash.bin | grep -i "CPU: serial"
# [    0.014500] CPU: serial A4B7C9D2E1F03485
```

## 6. Dekripsi NVRAM

![Turunkan HUK, dekripsi NVRAM, carve userdata](image%20copy%202.png)

Satu jebakan halus: SHA-256 peka huruf besar-kecil. Boot log menulis serial dalam huruf besar, sedangkan script mengambilnya dari `/proc/cpuinfo`. Kalau salah kapital, HUK-nya beda total. Tidak perlu menebak — **PKCS#7 padding yang jadi penentunya**: kapital salah akan membuat `openssl` langsung mengeluh `bad decrypt`.

```fish
dd if=nvram.bin of=body.enc bs=1 skip=16 count=256 status=none
set HUK (echo -n "A4B7C9D2E1F0348560317a5569431e83ac39f4e01302d888" | sha256sum | cut -d' ' -f1)
set IV 9054362265ecac157a970b9b874baf16
openssl enc -aes-256-cbc -d -K $HUK -iv $IV -in body.enc
```

Huruf besar yang benar, dan hasilnya:

```ini
[device]
serial=SN00A4B7C9D2E1F03485
factory_date=2025-11-14

[mqtt]
broker=mqtt.example.internal:8883
psk_id=device-A4B7C9D2E1F03485
psk_hex=e7063438c50cbf65c774c780f33c23abda01bc2c98efb3f9d6ffea45e0499636
tls_version=tlsv1.2
cipher=PSK-AES128-CBC-SHA
```

Bukan flag, melainkan kredensial MQTT — kunci untuk tahap terakhir.

## 7. Partisi userdata

```bash
dd if=clean_flash.bin of=userdata.bin bs=1024 skip=6656 status=none
xxd -s 1080 -l 8 userdata.bin      # 0x438 -> 53ef, magic superblock ext
strings userdata.bin | head -20
```

![Magic ext dan daftar berkas di userdata](image%20copy%203.png)

Terlihat nama `bootlog.txt` dan `capture.pcap`, plus isi boot log lengkap yang mengonfirmasi ulang CPU serial.

## 8. Mengeluarkan berkas tanpa mount

Berkasnya tidak ada di root direktori, jadi harus ditelusuri dulu. `debugfs` bisa membaca image ext tanpa `sudo`:

![Navigasi debugfs dan ekstraksi pcap](image%20copy%205.png)

```bash
debugfs -R "ls -l /" userdata.bin          # lost+found, var, root
debugfs -R "ls -l /root" userdata.bin      # capture.pcap  (inode 16)
debugfs -R "ls -l /var/log" userdata.bin   # bootlog.txt   (inode 15)
debugfs -R "dump /root/capture.pcap capture.pcap" userdata.bin
```

## 9. Dekripsi TLS-PSK

`capture.pcap` isinya 19 frame, 12 di antaranya TLS. Dengan `psk_hex` dari NVRAM:

```bash
tshark -r capture.pcap \
  -o "tls.psk:e7063438c50cbf65c774c780f33c23abda01bc2c98efb3f9d6ffea45e0499636" \
  -q -z io,phs
```

Hierarki protokolnya langsung bertambah satu lapis:

```
tls      frames:12 bytes:10557
  mqtt   frames:5  bytes:1983
```

Ini berhasil karena ciphernya `PSK-AES128-CBC-SHA` — **tanpa forward secrecy**, jadi PSK saja sudah cukup membuka seluruh sesi. Kalau soalnya memakai `ECDHE-PSK`, cara ini tidak akan jalan sama sekali.

Ambil payload-nya. Perhatikan jangan menyertakan `mqtt.topic`, karena teksnya akan membuat `xxd -r -p` tersedak:

```bash
tshark -r capture.pcap -o "tls.psk:e7063438..." -Y mqtt -T fields -e mqtt.msg > msg.hex
tr -d ':\n' < msg.hex | xxd -r -p > msg.txt
grep -oE 'HOLOGY9\{[^}]+\}' msg.txt
```

![Dekripsi MQTT dan flag](image%20copy%204.png)

## 10. Flag

Payload `telemetry/upload` berisi JSON 8,5 KB dengan 80 pembacaan sensor `door_state` dan `lock_state`. Semuanya pengisi. Flag-nya ada di field terakhir:

```json
"meta": {
  "diagnostic_flag": "HOLOGY9{j4rvi5_d31373_7h3_b0dyc4m_f007493_AtSYwAZ25A1z0a8E}",
  "provisioned": true,
  "last_sync": 1710226400
}
```

```
HOLOGY9{j4rvi5_d31373_7h3_b0dyc4m_f007493_AtSYwAZ25A1z0a8E}
```

## Pelajaran

Tiga hal yang membuat soal ini bukan rutinitas.

**`binwalk` bisa buta.** Magic `hsqs` jelas ada di `0x200000` tapi tidak dilaporkan sama sekali. Survei manual dengan `grep -abo` yang menyelamatkan.

**Peta partisi di boot log menyesatkan.** Offset yang tercatat di `dmesg` tidak cocok dengan dump. Yang dipakai adalah panjang dari `mtdparts` di U-Boot env, dengan `bootcmd` sebagai titik jangkar.

**Kunci tidak pernah disimpan utuh.** Dua bahannya sengaja dipisah ke dua partisi berbeda — `keyseed` di uboot-env, CPU serial di boot log dalam userdata — dan digabung saat boot. Secara desain ini memang praktik yang benar untuk perangkat asli. Yang membuatnya bisa dibongkar adalah kedua bahan itu sama-sama tertinggal di flash yang sama.
