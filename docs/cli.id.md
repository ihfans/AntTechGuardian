# Referensi baris perintah antguard

[English](cli.md) | Bahasa Indonesia

> AntTechGuardian masih pra-alfa. Halaman ini menjelaskan perilaku yang
> sudah tersedia: flag global, konfigurasi, exit code, bahasa,
> warna, dan auto-complete shell. Perintah scan belum tersedia.

## Perintah

| Perintah | Fungsi |
| --- | --- |
| `antguard version` | Menampilkan versi, commit, tanggal build, versi Go, dan platform. Bentuk teks selalu diakhiri baris atribusi `by:sumberdev · https://sumberdev.com`, termasuk dengan `--quiet`. `--output json` mencetak objek JSON yang stabil, termasuk objek `attribution` (`organization`, `url`, `text`). `antguard --version` sama dengan bentuk teks. Lihat [atribusi](attribution.id.md). |
| `antguard completion bash\|zsh\|fish\|powershell` | Mencetak skrip auto-complete shell. `--no-descriptions` menghilangkan deskripsi. |
| `antguard help [perintah]` | Menampilkan bantuan perintah apa pun (sama dengan `--help`). |

Menjalankan `antguard` tanpa perintah mencetak cara penggunaan ke stderr
dan keluar dengan kode `2`.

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
| `3` | Tidak lengkap: error scan, cakupan tidak didukung, database tidak ada, basi, atau tidak terverifikasi, policy tidak valid, proses dibatalkan, atau error internal. |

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
