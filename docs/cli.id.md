# Referensi baris perintah antguard

[English](cli.md) | Bahasa Indonesia

> AntTechGuardian masih pra-alfa. Halaman ini menjelaskan perilaku yang
> sudah tersedia: flag global, konfigurasi, exit code, bahasa,
> warna, auto-complete shell, penemuan file project dengan `antguard scan`,
> dan database kerentanan lokal (`antguard db`). Pencocokan kerentanan
> belum tersedia, dan hanya ekosistem di
> [format yang didukung](#format-yang-didukung) yang di-parse.

## Perintah

| Perintah | Fungsi |
| --- | --- |
| `antguard scan [path]` | Menemukan manifest dan lockfile project lalu melaporkan cakupannya, fail-closed. Lihat [antguard scan](#antguard-scan). |
| `antguard version` | Menampilkan versi, commit, tanggal build, versi Go, dan platform. Bentuk teks selalu diakhiri baris atribusi `by:sumberdev · https://sumberdev.com`, termasuk dengan `--quiet`. `--output json` mencetak objek JSON yang stabil, termasuk objek `attribution` (`organization`, `url`, `text`). `antguard --version` sama dengan bentuk teks. Lihat [atribusi](attribution.id.md). |
| `antguard db update --source osv-direct --ecosystem <nama>...` | Mengunduh advisory OSV ke database kerentanan lokal. Lihat [database kerentanan](#database-kerentanan). |
| `antguard db status` | Menampilkan lokasi, ukuran, jumlah advisory, kesegaran sumber, dan lisensi data dari database lokal. Offline. |
| `antguard completion bash\|zsh\|fish\|powershell` | Mencetak skrip auto-complete shell. `--no-descriptions` menghilangkan deskripsi. |
| `antguard help [perintah]` | Menampilkan bantuan perintah apa pun (sama dengan `--help`). |

Menjalankan `antguard` tanpa perintah mencetak cara penggunaan ke stderr
dan keluar dengan kode `2`.

## antguard scan

```bash
antguard scan [path] [--output text|json] [--allow-partial]
```

Menjelajahi direktori project (default: direktori saat ini), menemukan
manifest dan lockfile-nya, lalu menyerahkannya ke adapter ekosistem.

> Pencocokan kerentanan belum diimplementasikan. `scan` mem-parse
> [format yang didukung](#format-yang-didukung) dan melaporkan manifest
> atau lockfile lain yang dikenalinya sebagai `unsupported`, sehingga
> project seperti itu keluar dengan kode `3`. Scan yang selesai tidak
> pernah berarti hasil keamanan bersih.

### Format yang didukung

- Go modules: `go.mod` dan `go.sum`, lihat [Go modules](#go-modules).
- npm: `package-lock.json`, `npm-shrinkwrap.json` (lockfile versi 1, 2, dan 3), `package.json`. Workspace dan paket lokal yang di-link dianggap kode sendiri (first-party); dependency-nya menjadi dependency langsung. Scope dev, optional, dan peer, alias (`npm:`), dependency git, tarball, dan bundled ditangani, dan setiap paket menyimpan nilai `resolved` dan `integrity`-nya. `package.json` yang bersebelahan dengan lockfile (package manager apa pun) atau berada di dalam workspace tidak menambah apa-apa. Tanpa lockfile, dependency langsungnya dilaporkan dengan range yang dideklarasikan sebagai versi dan ditandai belum ter-resolve (confidence rendah); versi tidak pernah ditebak. Lockfile versi 1 membaca `package.json` di sebelahnya untuk dependency langsung.

**Cakupan.** Setiap file kandidat mendapat satu status:

| Status | Arti | Alasan exit |
| --- | --- | --- |
| `scanned` | Adapter berhasil mem-parse file. | tidak ada |
| `unsupported` | File adalah manifest atau lockfile yang dikenal (mis. `yarn.lock`, `go.work`, `requirements.txt`, `Cargo.lock`, `.github/workflows/*.yml`, `Dockerfile`) yang belum didukung adapter mana pun, atau symbolic link dengan nama seperti itu. | `COVERAGE_UNSUPPORTED` |
| `parse_error` | Adapter gagal, melewati batas waktu, panic, atau file lebih besar dari 64 MiB. | `PARSE_ERROR` |

Batas penjelajahan yang tercapai (lebih dari 64 tingkat direktori, lebih
dari satu juta entri, direktori yang tidak bisa dibaca) juga dihitung
sebagai celah, dengan alasan `SCAN_ERROR`. File yang tidak ditangani
adapter dan bukan manifest yang dikenal diabaikan.

### Go modules

`go.mod` adalah daftar build. Setiap `require` adalah satu paket;
requirement tanpa komentar `// indirect` adalah dependency langsung (direct),
yang memakai komentar itu adalah transitive. go.mod tidak mencatat relasi
antar-modul, jadi paket Go transitive tidak punya jalur dependency.

- Direktif `replace` diterapkan: modul yang diganti dengan versi modul lain
  dilaporkan sebagai penggantinya, karena kode itulah yang di-build. Modul
  yang diganti dengan direktori lokal adalah kode milik project sendiri
  tanpa versi dan tidak dilaporkan; `go.mod` miliknya ikut dipindai jika
  berada di dalam target scan.
- Requirement pada versi yang di-`exclude`, versi yang bukan versi modul
  kanonis (`v1.2` adalah query bagi perintah go), dan replace yang saling
  bertentangan adalah parse error (exit `3`): menyelesaikannya butuh
  jaringan.
- Sejak go 1.17, go.mod mencantumkan setiap modul yang di-build. Untuk
  go.mod yang mendeklarasikan versi go lebih lama, atau tidak sama sekali,
  modul yang hanya dibutuhkan oleh dependency diambil dari `go.sum`: setiap
  modul dengan hash isi yang tidak di-require go.mod dilaporkan sebagai
  transitive, pada versi tertinggi yang punya hash. Ini bisa mencakup modul
  yang hanya dibutuhkan oleh test milik dependency. go.mod seperti itu yang
  punya requirement tetapi tanpa go.sum di sebelahnya adalah parse error.
- Selain itu `go.sum` tidak menyumbang paket, karena juga memuat versi modul
  yang tidak di-build. File ini tetap divalidasi, dan `go.sum` tanpa
  `go.mod` di sebelahnya adalah parse error.
- `go.work` belum didukung.

**Fail-closed.** Setiap celah menghasilkan exit code `3`. `--allow-partial`
menerima celah itu untuk keadaan darurat: exit code menjadi `0`, tetapi
celahnya tetap dicantumkan, ringkasan teks menampilkan peringatan, dan
laporan JSON memuat `"allow_partial": true` dan `"complete": false`.

**Direktori kosong** (atau tanpa manifest maupun lockfile) keluar dengan
kode `0` dan ringkasannya menyatakan bahwa tidak ada yang di-scan.

**Keamanan.** Direktori yang di-scan dianggap tidak tepercaya:

- Semua pembacaan lewat handle yang terkurung di direktori target,
  sehingga path `../` dan symbolic link absolut tidak bisa mencapai file
  lain.
- Symbolic link tidak pernah diikuti, juga jika menunjuk ke dalam target.
  Link dicantumkan di `skipped` dengan alasan `symlink`.
- Named pipe, socket, dan device tidak pernah dibuka (`not_regular`).
- `.git`, `.hg`, `.svn`, dan `node_modules` tidak dijelajahi
  (`ignored_dir`): lockfile, bukan salinan terpasang, yang menjadi acuan.
- Kode project dan package manager tidak pernah dijalankan.
- Nama file dicetak dalam tanda kutip jika berisi karakter kontrol.

**Output.** Ringkasan teks memuat jumlah file dan paket, cakupan, dan
setiap celah (20 pertama; semuanya dengan `--verbose`), lalu diakhiri baris
atribusi kecuali dengan `--quiet`. `--output json` mencetak objek JSON:

| Field | Isi |
| --- | --- |
| `tool` | `name` dan `version` antguard. |
| `target` | Path seperti yang diberikan di baris perintah. |
| `summary` | Jumlah: `files`, `scanned`, `unsupported`, `parse_errors`, `gaps` (termasuk yang diterima dengan `--allow-partial`), `packages`, `direct`, `transitive`. |
| `coverage` | `complete`, `allow_partial`, dan `files[]` (`path` relatif terhadap target, `ecosystem`, `status`, `detail`), urut menurut path. |
| `skipped[]` | Path yang tidak dijelajahi atau dibaca: `path`, `reason` (`symlink`, `ignored_dir`, `not_regular`, `depth_limit`, `entry_limit`, `unreadable`), `incomplete`, `detail`. |
| `exit` | `code` dan `reasons[]` (`code`, `exit_code`, `message` berisi nama file). |
| `attribution` | `organization`, `url`, `text`; selalu ada. |

Laporan JSON masih pra-alfa: field masih bisa bertambah sebelum skema
dipublikasikan. Path selalu relatif terhadap target.

Target yang tidak ada, target berupa file, lebih dari satu path, atau
nilai `--output` yang tidak valid adalah kesalahan penggunaan (exit `2`).

## Flag global

| Flag | Arti |
| --- | --- |
| `--config <file>` | File konfigurasi. Bawaan: `.antguard.yaml` di direktori saat ini, jika ada. |
| `--lang en\|id` | Bahasa antarmuka. |
| `--ci` | Mode CI: output non-interaktif tanpa warna. |
| `--no-color` | Matikan warna ANSI. |
| `-q, --quiet` | Log hanya error. |
| `-v, --verbose` | Log pesan informasi. |
| `--debug` | Log pesan debug. |

`--quiet`, `--verbose`, dan `--debug` tidak bisa dipakai bersamaan. Log
ditulis ke stderr dalam bentuk `key=value` untuk diagnosa dan tidak
diterjemahkan.

## Konfigurasi

Pengaturan dibaca dari sumber berikut. Sumber yang lebih bawah menimpa
sumber di atasnya:

1. Nilai bawaan.
2. File konfigurasi: `--config`, jika tidak ada `ANTGUARD_CONFIG`, jika
   tidak ada `.antguard.yaml` di direktori saat ini (bila file itu ada).
   File yang disebut secara eksplisit wajib ada. File lebih dari 1 MiB
   ditolak.
3. Variabel lingkungan konvensional: `CI` (`true`/`1` mengaktifkan mode CI)
   dan `NO_COLOR` (nilai apa pun yang tidak kosong mematikan warna).
4. Variabel lingkungan `ANTGUARD_*`.
5. Flag baris perintah yang diberikan secara eksplisit.

| Key di `.antguard.yaml` | Variabel lingkungan | Flag | Bawaan |
| --- | --- | --- | --- |
| `lang` | `ANTGUARD_LANG` | `--lang` | dari locale sistem |
| `ci` | `ANTGUARD_CI` (dan `CI`) | `--ci` | `false` |
| `no_color` | `ANTGUARD_NO_COLOR` (dan `NO_COLOR`) | `--no-color` | `false` |
| `log_level` (`error`, `warn`, `info`, `debug`) | `ANTGUARD_LOG_LEVEL` | `-q`, `-v`, `--debug` | `warn` |

Contoh: jika lingkungan berisi `CI=true`, `ANTGUARD_CI=false` atau
`--ci=false` mematikan mode CI lagi.

Key yang tidak tercantum di atas saat ini diabaikan, sehingga file bisa
sudah memuat pengaturan untuk fitur yang masih dibangun. File atau nilai
yang tidak valid menghasilkan exit code `2` dengan alasan `CONFIG_INVALID`.

## Exit code

Exit code stabil dan aman dipakai di skrip maupun CI:

| Kode | Arti |
| --- | --- |
| `0` | Berhasil: proses selesai dan tidak ada policy yang gagal. |
| `1` | Policy gagal. |
| `2` | Error penggunaan: flag, argumen, perintah, atau konfigurasi tidak valid. |
| `3` | Tidak lengkap: error scan, cakupan tidak didukung, database tidak ada, basi, atau tidak terverifikasi, pembaruan database gagal, policy tidak valid, proses dibatalkan, atau error internal. |

Jika beberapa kondisi terjadi bersamaan, kode berprioritas tertinggi yang
dipakai: `2` > `3` > `1` > `0`. Kegagalan policy tidak pernah menyembunyikan
cakupan yang tidak lengkap. Laporan mesin mencantumkan setiap kondisi di
`exit.reasons[]`, masing-masing dengan `code` yang stabil:

| Alasan | Exit code | Arti |
| --- | --- | --- |
| `POLICY_FAIL` | 1 | Sebuah aturan policy gagal. |
| `USAGE_ERROR` | 2 | Flag, argumen, atau perintah tidak valid. |
| `CONFIG_INVALID` | 2 | File atau nilai konfigurasi tidak valid. |
| `COVERAGE_UNSUPPORTED` | 3 | File atau ekosistem dalam cakupan tidak didukung dan tidak diakui. |
| `PARSE_ERROR` | 3 | File yang didukung gagal di-parse. |
| `SCAN_ERROR` | 3 | Scan gagal karena sebab lain. |
| `DB_MISSING` | 3 | Database kerentanan tidak tersedia. |
| `DB_STALE` | 3 | Database kerentanan melewati batas kesegaran. |
| `DB_UNVERIFIED` | 3 | Database kerentanan tidak dapat diverifikasi. |
| `DB_UPDATE_FAILED` | 3 | Database kerentanan gagal diperbarui dari sumbernya (sumber tidak terjangkau, error HTTP, atau data tidak valid). Database sebelumnya tidak diubah. |
| `POLICY_INVALID` | 3 | Policy tidak dapat dimuat atau tidak valid. |
| `INTERRUPTED` | 3 | Proses dibatalkan (misalnya dengan Ctrl+C). |
| `INTERNAL_ERROR` | 3 | Terjadi error internal yang tidak terduga. |

Alasan yang tidak dikenal diperlakukan sebagai `3`, sehingga kondisi tak
terduga tidak pernah berubah menjadi sukses.

### Membatalkan proses (Ctrl+C)

Ctrl+C (SIGINT) atau SIGTERM pertama membatalkan perintah yang berjalan;
perintah berhenti dengan rapi dan keluar dengan kode `3` (alasan
`INTERRUPTED`): proses yang dibatalkan tidak lengkap dan tidak pernah
melaporkan sukses. Ctrl+C kedua langsung menghentikan proses dengan
perilaku bawaan sistem operasi (di shell Unix biasanya status `130`).

## Database kerentanan

Scan akan dicocokkan dengan database SQLite lokal, secara default
`vulndb.sqlite` di direktori cache antguard (`~/.cache/antguard` di Linux,
`~/Library/Caches/antguard` di macOS, `%LocalAppData%\antguard` di
Windows). `--db-path <file>` memilih file lain.

### `antguard db update`

```
antguard db update --source osv-direct --ecosystem Go --ecosystem crates.io
```

| Flag | Arti |
| --- | --- |
| `--source osv-direct` | Wajib. Membaca ekspor resmi [OSV.dev](https://google.github.io/osv.dev/data/#data-dumps) per ekosistem secara langsung. Saat ini satu-satunya sumber; distribusi database bertanda tangan direncanakan. |
| `--ecosystem <nama>` | Wajib, bisa diulang. Nama ekosistem OSV seperti di [ecosystems.txt](https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt), misalnya `Go`, `npm`, `PyPI`, `Maven`, `crates.io`, `RubyGems`, `NuGet`, `Packagist`. Huruf besar/kecil diabaikan. Nama yang tidak dikenal adalah error penggunaan (exit `2`). |
| `--db-path <file>` | File database yang diperbarui. Dibuat jika belum ada. |
| `--fresh` | Bangun database baru alih-alih memperbarui salinan database yang ada. Pakai untuk mengganti database yang tidak bisa dibaca. |
| `-o, --output text\|json` | Format output. |

Yang dilakukan:

- Mengunduh `<ekosistem>/all.zip` untuk setiap ekosistem (host, data yang
  dikirim, dan batasnya ada di [network.md](network.md)). Ekspor yang tidak
  berubah sejak pembaruan terakhir (ETag sama) tidak diunduh ulang.
- Mengubah setiap record ke model advisory kanonik: alias, paket terdampak
  beserta range, event, dan versi, vektor severity per sumber, record yang
  ditarik (withdrawn), record paket berbahaya (`MAL-*`, atau record dengan
  alias `MAL-*`), referensi, dan CWE. Record OSV asli disimpan apa adanya.
  Tidak ada yang dikarang: tanggal yang tidak ada tetap tidak diketahui, dan
  skor severity tetap "tidak tersedia" karena OSV mempublikasikan vektor,
  bukan skor.
- Melewati (dan menghitung) record yang tidak mengikuti skema OSV, bukan
  menyimpannya sebagian.
- Mencatat URL sumber, waktu pengambilan, dan lisensi data untuk setiap
  advisory, serta waktu pengambilan dan waktu modifikasi di sumber untuk
  setiap ekosistem.
- Bekerja pada salinan database dan mengganti file secara atomik hanya
  setelah impor selesai dan salinan lolos pemeriksaan integritas. Pembaruan
  yang gagal atau dibatalkan tidak mengubah database sebelumnya dan keluar
  dengan kode `3` (`DB_UPDATE_FAILED` atau `INTERRUPTED`).

Data yang diperoleh dengan cara ini hanya dilindungi HTTPS dan checksum yang
dipublikasikan sumbernya; tidak ada perlindungan tanda tangan, rollback,
atau freeze, dan output menyebutkannya.

Record yang sudah ada di database tetap tersimpan jika hilang dari ekspor
berikutnya (OSV menandai advisory yang ditarik sebagai withdrawn, bukan
menghapusnya). Pakai `--fresh` untuk membangun ulang database dari ekspor
terbaru.

### `antguard db status`

Menampilkan path database, versi skema, waktu pembaruan terakhir, jumlah
advisory, ukuran file, kesegaran setiap sumber (`osv-direct/<ekosistem>`),
dan lisensi data setiap sumber beserta atribusinya. `-o json` mencetak isi
yang sama sebagai objek JSON stabil dengan objek `attribution`. Database
yang tidak ada keluar dengan kode `3` (`DB_MISSING`); database yang rusak
dengan `3` (`DB_UNVERIFIED`).

### Lisensi data

OSV.dev tidak melisensikan datanya sebagai satu kesatuan; setiap database
sumber tetap memakai lisensinya sendiri (misalnya GitHub Advisory Database:
CC-BY-4.0, RustSec: CC0-1.0, OpenSSF Malicious Packages: Apache-2.0).
antguard mencatat lisensi per advisory dari lisensi yang dinyatakan record
itu sendiri, atau dari lisensi sumber yang tercantum di
[halaman data OSV](https://google.github.io/osv.dev/data/), dicocokkan lewat
prefiks ID. Sumber yang lisensinya di sana bukan satu lisensi SPDX dicatat
sebagai `NOASSERTION`. `antguard db status` menampilkan setiap lisensi
beserta atribusi yang wajib ditampilkan.

## Bahasa

Antarmuka tersedia dalam bahasa Inggris (`en`) dan Indonesia (`id`).
Bahasa dipilih dengan urutan:

1. `--lang`
2. `ANTGUARD_LANG`
3. `lang` di file konfigurasi
4. locale sistem: nilai tidak kosong pertama dari `LC_ALL`, `LC_MESSAGES`,
   `LANG` (misalnya `id_ID.UTF-8` memilih bahasa Indonesia)
5. bahasa Inggris

Nilai tidak didukung yang diberikan secara eksplisit (`--lang fr`) adalah
error penggunaan; locale sistem yang tidak didukung otomatis kembali ke
bahasa Inggris. Di Windows, gunakan `--lang` atau `ANTGUARD_LANG`, karena
bahasa tampilan Windows tidak dibaca.

Output JSON tidak berubah mengikuti bahasa: nama field dan kode alasan
selalu sama.

## Warna dan terminal

Warna hanya dipakai jika output adalah terminal. Warna dimatikan saat output
di-pipe atau dialihkan, saat `NO_COLOR` diset, saat `TERM=dumb`, dengan
`--no-color`, dan dalam mode CI.

## Auto-complete shell

```bash
# bash
source <(antguard completion bash)
# zsh
source <(antguard completion zsh)
# fish
antguard completion fish | source
# PowerShell
antguard completion powershell | Out-String | Invoke-Expression
```

Tambahkan baris tersebut ke profil shell agar auto-complete aktif di setiap
sesi. Deskripsi auto-complete mengikuti bahasa antarmuka.
