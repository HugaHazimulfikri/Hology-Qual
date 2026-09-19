# Write-up — Usseewa

| | |
|---|---|
| **Event** | HOLOGY 9 Quals |
| **Kategori** | Reverse |
| **Author** | Ariq Ardian |
| **Poin** | 129 (dynamic scoring) |
| **Flag** | `HOLOGY9{i_dont_have_idea_to_generate_flagg_so_this_the_flag}` |

> A simple flag checker. Good luck.

---

## Ringkasan

Soal ini game **Godot 4.7** yang logika pengecekannya dipecah jadi tiga lapis: skrip GDScript yang sudah ditokenisasi biner (`.gdc`), data kunci yang disembunyikan sebagai **posisi dan rotasi node di dalam scene**, dan fungsi pencampur yang ditulis di **GDExtension DLL** native. Tidak ada satu pun dari ketiganya yang bisa dibaca langsung, jadi ketiganya harus dibongkar sendiri. Begitu ketiganya ketemu, fungsi mix-nya ternyata bisa dibalik secara aljabar — tanpa brute force sama sekali.

## Berkas yang diberikan

```
Usseewa.tar.gz
├── TheEndingFixed.exe    134 B   <- pointer Git LFS, bukan exe asli
├── TheEndingFixed.pck    15 KB   <- paket resource Godot
└── libmemory_mixer.windows.template_release.x86_64.dll   1.4 MB
```

`TheEndingFixed.exe` isinya cuma teks:

```
version https://git-lfs.github.com/spec/v1
oid sha256:04baf75cc1d69dd93eb709533ecab4fd7770bb8a530645717017a06a9d9809fc
size 109071360
```

Jadi binernya tidak ikut. Tidak masalah — semua yang dibutuhkan ada di `.pck` dan DLL.

---

## 1. Membongkar paket Godot

```bash
xxd TheEndingFixed.pck | head -3
# 00000000: 4744 5043 ...   -> "GDPC"
```

Header GDPC menunjuk tabel direktori di `0x38f0`. Formatnya: jumlah file, lalu per file `len + path + offset(u64) + size(u64) + md5(16) + flags(u32)`.

```python
off = 0x38f0
cnt = struct.unpack_from('<I', d, off)[0]; off += 4
for i in range(cnt):
    ln = struct.unpack_from('<I', d, off)[0]; off += 4
    path = d[off:off+ln].rstrip(b'\0').decode(); off += ln
    fo, fs = struct.unpack_from('<QQ', d, off); off += 16 + 16 + 4
```

Isinya sembilan berkas. Dua yang penting:

```
scripts/main.gdc                 1688 byte
.godot/exported/.../main.scn    11400 byte
```

## 2. Mendekompresi GDScript

`main.gdc` bukan teks. Headernya `GDSC` + versi token 101 + ukuran mentah, lalu **payload zstd**:

```bash
grep -abo 'GDSC' TheEndingFixed.pck    # 0x2ef0
```

```python
ver   = struct.unpack_from('<I', d, i+4)[0]      # 101
usize = struct.unpack_from('<I', d, i+8)[0]      # 5460
raw   = zstandard.ZstdDecompressor().decompress(d[i+12:], max_output_size=usize*4)
```

## 3. Mendekode aliran token

Buffer hasil dekompresi berformat `GDScriptTokenizerBuffer`:

```
u32 identifier_count | u32 constant_count | u32 line_count | u32 token_count
identifier[]   -> u32 panjang, lalu N buah u32, tiap byte di-XOR 0xb6
constant[]     -> Variant terenkode biner
...tabel baris & kolom...
token[]        -> 8 byte per token
```

Identifier di-XOR `0xb6`, itu satu-satunya obfuskasi:

```python
for j in range(ln):
    tmp = bytes(x ^ 0xb6 for x in b[p:p+4]); p += 4
    chars.append(struct.unpack('<I', tmp)[0])
```

Token-nya ternyata pas 8 byte: `384 x 8 = 3072` dan `5460 - 3072 = 2388`, persis batas akhir tabel baris. Tiap token berupa `(index << 8) | (type | 0x80)`.

Pemetaan tipe dicocokkan dari jangkar yang jelas: `0xbb` muncul sebelum `Control` di baris pertama, jadi `0xbb - 0x80 = 59 = EXTENDS`; `0x82 - 0x80 = 2 = IDENTIFIER`; `0xc6 - 0x80 = 70 = VAR`. Satu hal yang perlu disadari: enum Godot 4.7 punya **satu token tambahan** dibanding 4.3 (`PERIOD_PERIOD_PERIOD`), jadi semua tipe setelah `PERIOD_PERIOD` bergeser satu. Tanpa koreksi ini, `COLON` terbaca `DOLLAR` dan `FORWARD_ARROW` terbaca `UNDERSCORE`.

Hasil dekompilasinya:

```gdscript
func _check() -> void:
    var raw: PackedByteArray = $Input.text.to_utf8_buffer()
    var n: int = int(get_meta('count'))
    if raw.size() != n:
        $Status.text = 'That ending never existed.'
        return
    var world: Node = $World
    var start_name: String = str(get_meta('start'))
    var cur: Node = world.get_node(NodePath(start_name))
    var prev: int = 66
    var bad: int = 0
    var seen: int = 0
    var ended: bool = false
    while seen < n:
        var shard: int = int(cur.get_meta('shard'))
        var px: int = int(round(cur.position.x))
        var py: int = int(round(cur.position.y))
        var deg: int = int(round(rad_to_deg(cur.rotation)))
        var key: int = (px ^ py ^ deg ^ shard) & 255
        var slot: int = int(cur.get_meta('ticket')) ^ shard ^ 90
        if slot < 0 or slot >= n:
            $Status.text = 'Memory corruption.'
            return
        var got: int = int(mixer.mix(int(raw[slot]), key, seen, prev)) & 255
        bad |= got ^ int(cur.get_meta('target'))
        prev = got
        seen += 1
        var nxt: String = str(cur.get_meta('next'))
        if nxt == 'END':
            ended = true
            break
        cur = world.get_node(NodePath(nxt))
    if bad == 0 and seen == n and ended:
        $Status.text = 'The tree remembers this ending.'
```

Dua hal langsung terlihat. **Kuncinya berasal dari geometri node** — `px`, `py`, dan `deg` adalah posisi dan rotasi node di scene. Dan **urutan karakter diacak** lewat `slot`, jadi langkah ke-`i` belum tentu mengecek karakter ke-`i`.

## 4. Membaca data dari scene

`.scn` itu resource biner Godot (`RSRC`). Strukturnya: header, tabel string, tabel resource eksternal/internal, lalu properti berupa Variant.

Tiga jebakan waktu menulis parsernya:

String di tabel **tidak di-padding** ke kelipatan 4, tapi `PackedByteArray` di-padding. Nama properti dibaca lewat `_get_string()` yang memakai **bit tertinggi** sebagai penanda string inline, bukan indeks. Dan offset resource internal **relatif terhadap posisi magic `RSRC`**, bukan awal berkas.

Node-nya tersimpan sebagai array integer datar di `_bundled`, dengan pola per node:

```
parent, owner, type, name, instance, prop_count, (name_idx, variant_idx) * prop_count, group_count, groups...
```

Pengecekan konsistensi: 66 node menghabiskan tepat 1250 integer, pas.

Hasilnya, `Main` menyimpan `metadata/start = Memory_e59e6ba0` dan `metadata/count = 60`, lalu 60 node `Memory_*` masing-masing dengan `position`, `rotation`, serta metadata `shard`, `ticket`, `target`, dan `next` yang merangkainya jadi satu rantai berakhir di `END`.

```
 0 Memory_e59e6ba0 px=  587 py=  325 deg= -148 shard=  9 ticket= 90 target= 55
 1 Memory_db5b3c54 px=  159 py=  347 deg= -122 shard= 62 ticket=115 target= 51
 2 Memory_6824fa6b px=  129 py=  208 deg=   29 shard=235 ticket=147 target=  6
 ...
```

## 5. Membongkar `mix` di DLL

DLL-nya hanya mengekspor `memory_mixer_library_init`, jadi nama metode harus dicari di tabel string:

```bash
python3 -c "import re; d=open('libmemory_mixer...dll','rb').read(); print([hex(m.start()) for m in re.finditer(rb'\x00mix\x00', d)])"
# 0x11d801
```

Di sekitarnya ada `v`, `mix`, `k`, `prev`, `round` — itu `D_METHOD("mix", "v", "k", "prev", "round")`. Ubah offset berkas ke VMA lewat header section, lalu cari yang mereferensikannya:

```bash
objdump -d --no-show-raw-insn libmemory_mixer...dll > dis.txt
grep -n "28ba9f202" dis.txt        # string "mix"
```

Situs pendaftarannya ada di `0x28b9816cb`, dan tepat sesudahnya:

```
28b9816da:  lea -0x131(%rip),%rax   # 0x28b9815b0
```

Itu alamat fungsinya. Isinya cuma 25 instruksi:

```
movabs $0x4924924924924925,%rax   ; pengali ajaib untuk bagi 7
imul   %r9                        ; -> A / 7
xor    %r8d,%r10d                 ; r10 = v ^ k
...
sub    %rax,%rcx                  ; rcx = A % 7
add    $0x1,%ecx                  ; rcx = (A % 7) + 1
shl    $0x4,%edx                  ; edx = A * 16
add    0x28(%rsp),%dl             ; dl += arg ke-4
lea    0x2d(%rdx,%r9,1),%edx      ; edx += A + 45
rol    %cl,%r10b                  ; rotasi kiri 8-bit
add    %r10d,%edx
lea    0x71(%rax,%rcx,1),%eax     ; eax = 29*A + 13*k + 113
xor    %edx,%eax
movzbl %al,%eax
```

Jadi:

```python
def mix(v, k, A, B):
    x = rol8((v ^ k) & 0xff, (A % 7) + 1)
    d = (A*16 + B + A + 45 + x) & 0xff
    a = (29*A + 13*k + 113) & 0xff
    return (a ^ d) & 0xff
```

**Ini bagian yang paling mudah salah.** Nama parameter di DLL adalah `(v, k, prev, round)`, tapi GDScript memanggilnya `mixer.mix(raw[slot], key, seen, prev)`. Artinya parameter bernama `prev` sebenarnya menerima **nomor langkah**, dan parameter bernama `round` menerima **nilai prev yang berjalan**. Percobaan pertama saya memakai urutan sesuai nama dan hasilnya tidak ada satu pun kandidat yang konsisten — penamaannya memang menyesatkan.

## 6. Membalik, bukan brute force

Perhatikan `a = (29*A + 13*k + 113) & 0xff` **tidak bergantung pada `v`** sama sekali. Jadi seluruh fungsi bisa dibalik langsung:

```python
def unmix(target, k, A, B):
    a = (29*A + 13*k + 113) & 0xff
    d = target ^ a
    x = (d - (A*16 + B + A + 45)) & 0xff
    return ror8(x, (A % 7) + 1) ^ (k & 0xff)
```

Karena `bad |= got ^ target` harus nol di setiap langkah, maka `got == target`, sehingga `prev` untuk langkah berikutnya selalu sama dengan `target` langkah sebelumnya — dimulai dari `prev = 66`. Rantainya jadi sepenuhnya deterministik tanpa menebak apa pun.

```python
prev = 66
for seen, node in enumerate(chain):
    key  = (node['px'] ^ node['py'] ^ node['deg'] ^ node['shard']) & 255
    slot = node['ticket'] ^ node['shard'] ^ 90
    flag[slot] = unmix(node['target'], key, seen, prev)
    prev = node['target']
```

Satu detail kecil: `round()` GDScript membulatkan setengah **menjauhi nol**, sedangkan `round()` Python memakai pembulatan bankir. Rotasi node bernilai negatif, jadi bedanya berpengaruh:

```python
def gd_round(x):
    return math.floor(x + 0.5) if x >= 0 else math.ceil(x - 0.5)
```

## 7. Hasil

```
$ python3 solve.py
FLAG: HOLOGY9{i_dont_have_idea_to_generate_flagg_so_this_the_flag}
```

Diverifikasi maju dengan mensimulasikan ulang seluruh pengecekan:

```
panjang flag: 60 | count di scene: 60 -> COCOK
bad=0  seen=60  -> The tree remembers this ending.
```

```
HOLOGY9{i_dont_have_idea_to_generate_flagg_so_this_the_flag}
```

## Berkas solver

| Berkas | Fungsi |
|---|---|
| `parse_scn.py` | parser resource biner Godot (`RSRC`) |
| `decode_scene.py` | membongkar `_bundled` jadi pohon node |
| `detok.py` | mendekode token `.gdc` kembali jadi GDScript |
| `solve.py` | membalik `mix()` dan menyusun flag |

## Pelajaran

Yang bikin soal ini menarik bukan kriptografinya — `mix()` malah linear dan bisa dibalik dalam empat baris. Yang mahal adalah **biaya untuk sampai ke sana**: tiga format berbeda yang semuanya harus diurai manual, dan tidak satu pun punya tooling siap pakai di mesin biasa.

Dua hal yang paling sering menjebak di sini. Pertama, **nama parameter di DLL berbohong** — urutan yang sebenarnya hanya terlihat dari situs pemanggil di GDScript, dan mengikuti nama akan membuat semua percobaan gagal tanpa petunjuk kenapa. Kedua, **versi engine mengubah format** — enum token Godot 4.7 bergeser satu posisi dibanding 4.3, dan kalau memakai tabel lama hasil dekompilasinya tetap terlihat masuk akal, cuma tanda bacanya salah.
