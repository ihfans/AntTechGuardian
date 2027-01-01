<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Kode exit: apa yang harus dilakukan

[English](exit-codes.md) | Bahasa Indonesia

| Kode | Singkatnya | Tindakan |
| --- | --- | --- |
| `0` | Scan selesai dan policy menerima hasilnya | Tidak ada yang mendesak. Baca peringatannya |
| `1` | Scan selesai dan policy gagal | Perbaiki temuan yang bertanda `MENGGAGALKAN scan` |
| `2` | Perintah atau konfigurasinya salah; tidak ada yang di-scan | Perbaiki yang disebut pesan error |
| `3` | **Tidak ada jawaban yang lengkap** | Cari alasannya di bawah. Lihat juga temuannya: bisa saja ada |

Jika beberapa berlaku sekaligus, urutannya `2`, `3`, `1`, `0`. **Jadi `3` bisa menutupi policy yang gagal.** Baris terakhir laporan menyebut keduanya, dan laporan JSON mencantumkan semua alasan di `exit.reasons`.

Kode ini berlaku untuk `antguard scan`. `explain` dan `why` menjawab pertanyaan: keduanya mengembalikan `0` juga ketika project terdampak. Semua kode alasan ada di [referensi](cli.id.md#exit-code).

## 0: lolos

Tidak ada aturan policy yang gagal. Ini tidak sama dengan "tidak ada temuan" atau "aman":

- Temuan berisiko sedang dan rendah adalah peringatan dan kodenya tetap `0`.
- Hal yang bertanda `TIDAK DIPERIKSA`, seperti umur paket npm, tidak mengubah kode.
- **Direktori tanpa manifest atau lockfile juga memberi `0`**, dengan baris "tidak ada manifest atau lockfile yang ditemukan, jadi tidak ada yang di-scan". Di CI, pastikan direktori yang di-scan benar.
- Image container didaftar, tetapi tidak dibandingkan dengan advisory.

## 1: policy gagal

Setiap temuan yang menentukan punya baris `policy: MENGGAGALKAN scan` beserta aturannya.

| Aturan | Tindakan |
| --- | --- |
| `block-malware` | Berhenti. Ikuti [menangani paket berbahaya](incident-response.id.md) sebelum melakukan upgrade |
| `kev-block`, `kev-ransomware` | Upgrade ini lebih dulu: kerentanannya dipakai dalam serangan nyata |
| `severity-threshold` | Upgrade seperti yang disarankan, atau perbaiki workflow atau lockfile yang disebut temuan. Ambangnya bisa [diatur](configuration.id.md#mengubah-kapan-scan-gagal) |
| `severity-unknown` | Baca advisory-nya dengan `antguard explain <id>`; belum ada yang memberi rating |
| `release-cooldown` | Tunggu sampai versinya cukup lama, pakai versi yang lebih lama, atau tambahkan [pengecualian](policy.id.md#pengaturan) setelah memeriksa rilisnya |

Satu kerentanan tertentu belum bisa diabaikan lewat pengaturan. Lakukan upgrade, atau ganti paketnya.

## 2: perintahnya salah

Penyebab umum: flag salah ketik, target yang tidak ada atau berupa file, nilai tidak valid di `.antguard.yaml`, acknowledgement yang kedaluwarsa lebih dari 90 hari dari sekarang, atau `db update` di mode air-gapped. Pesannya menyebut penyebabnya. Tidak ada yang ditulis ke standard output, juga dengan `--output json`.

## 3: tidak ada jawaban yang lengkap

`3` **bukan** berarti project rentan. Artinya `antguard` tidak bisa melihat semuanya atau tidak bisa memutuskan semuanya, dan menolak menyebut itu lolos.

| Isi laporan | Alasan di JSON | Tindakan |
| --- | --- | --- |
| Database `tidak ada`, atau `tidak ada data untuk PyPI` | `DB_MISSING` | Jalankan perintah `antguard db update` yang dicetak laporan |
| Database `BASI: ...` | `DB_STALE` | Jalankan lagi `antguard db update` untuk setiap sumber yang disebut. Ini error hanya di CI dan mode air-gapped; di luar itu hanya peringatan |
| Database rusak | `DB_UNVERIFIED` | Bangun ulang: `antguard db update --source osv-direct --ecosystem <nama> --fresh`, lalu impor lagi sumber lainnya |
| `tak didukung` di "Celah cakupan" | `COVERAGE_UNSUPPORTED` | [Terima file itu](configuration.id.md#menerima-file-yang-tidak-bisa-dibaca-antguard) setelah memastikan file itu memang tidak perlu diperiksa |
| `gagal parse` di "Celah cakupan" | `PARSE_ERROR` | Perbaiki atau buat ulang filenya. Jika sengaja rusak, seperti fixture test, [kecualikan](configuration.id.md#mengecualikan-path). Untuk `setup.py`, commit lockfile atau file requirements di sampingnya |
| "Advisory yang tidak bisa dievaluasi" | `MATCH_INCOMPLETE` | Lihat [di bawah](#advisory-yang-tidak-bisa-diputuskan) |
| Error: policy tidak valid | `POLICY_INVALID` | Perbaiki bagian `policy`. Tidak ada yang di-scan |
| Error: database kerentanan gagal diperbarui | `DB_UPDATE_FAILED` | Periksa jaringan atau proxy lalu coba lagi. Database sebelumnya tidak berubah |
| Error: bundel ... tidak diimpor | `DB_UNVERIFIED` | Filenya rusak, diubah, atau berasal dari antguard yang lebih baru. Bandingkan SHA-256-nya dan ekspor ulang: lihat [bundel offline](cli.id.md#bundel-offline). Database sebelumnya tidak berubah |
| Error: bundel tidak diimpor, karena database sekarang lebih baru | `DB_UPDATE_FAILED` | Ekspor bundel yang lebih baru dengan semua sumber, atau terima kehilangannya dengan `--allow-older` |
| Error: dibatalkan | `INTERRUPTED` | Jalankan lagi |

`--allow-partial` menerima file yang tidak didukung untuk satu kali scan. Flag itu tidak menerima file yang gagal di-parse, database yang tidak ada, atau advisory yang tidak bisa diputuskan.

### Seberapa sering ini terjadi

Sering. Di [benchmark 2026-12-31](benchmarks/fresh-repositories.md), 10 dari 24 repository publik berakhir dengan `3`, 7 dengan `1`, dan 7 dengan `0`. Di [benchmark pertama](benchmarks/phase1.md), yang project-nya lebih besar, 20 dari 25. Satu repository bisa punya beberapa alasan; ini angka benchmark yang lebih baru:

- **File yang tidak didukung: 7 repository.** Yang paling sering malah bukan dependency: `.vscode/extensions.json` dan `.pre-commit-config.yaml`. Yang lain memang celah nyata, misalnya lockfile Ruby.
- **Advisory yang tidak bisa diputuskan: 3 repository,** semuanya punya paket Python. Di satu di antaranya hanya itu alasannya.
- **File yang gagal di-parse: 2 repository.** Salah satunya lockfile pnpm yang mencatat runtime Node.js, yang belum bisa dibaca `antguard`.

24 repository itu sedikit, jadi jangan membacanya sebagai angka untuk project Anda. Tetapi perhitungkan `3` saat menambahkan `antguard` ke CI: [Memakai antguard di CI](ci.id.md#jika-setiap-scan-berakhir-dengan-3) menunjukkan caranya tanpa menutupi masalah lain.

### Advisory yang tidak bisa diputuskan

```text
Advisory yang tidak bisa dievaluasi untuk versi terpasang (kode exit 3):
  GHSA-6vhp-hp77-6w52  trac 1.6 (PyPI)
      GHSA-6vhp-hp77-6w52: range[0]: invalid-event-version: invalid PEP 440 version: "0.9-stable"
  OSV-2021-1809  ujson 5.11.0 (PyPI)
      OSV-2021-1809: range[0]: git-range-unsupported: GIT ranges need the repository commit graph
```

`antguard` tidak menebak bila sebuah advisory tidak menyebut dengan jelas versi mana yang terdampak. Ada tiga penyebab umum:

- **Advisory memuat versi yang tidak valid** di ekosistemnya, seperti contoh pertama. Sebagian tetap bisa dibaca: `19.03.9` adalah 19.3.9, di Go, npm, dan crates.io `13.0` adalah awal seri 13.0, dan di PyPI `2.6.0-NA` adalah 2.6.0. Yang lain hanya menunjukkan versi mana yang lebih lama: dengan perbaikan `0.9-stable`, 0.8 terdampak dan 1.6 tidak bisa diputuskan. Bila sebuah versi bisa dibaca dengan lebih dari satu cara, `antguard` hanya memutuskan jika semuanya memberi jawaban yang sama ([detail](adr/0070-bounds-that-are-not-versions.md)).
- **Advisory menyebut beberapa versi terdampak terakhir tetapi hanya satu versi awal.** Versi yang disebut itu terdampak. Untuk versi di antaranya, advisory tidak memberi jawaban.
- **Advisory hanya menyebut rentang commit git,** seperti contoh kedua. `antguard` tidak mengevaluasi commit. Bila advisory juga menyebut rilis yang terdampak, rilis itulah yang menentukan, dan laporan hanya menyebutkan rentang git-nya ([detail](cli.id.md#antguard-scan)).

Penyebabnya ada di advisory, jadi upgrade sering tidak menghilangkan pesan ini. Di kedua benchmark ada 16 dan 23 kasus seperti ini, dan untuk semuanya `api.osv.dev` menyatakan versinya tidak terdampak. Jadi masalah nyata kecil kemungkinannya, tetapi itu bukan bukti untuk kasus Anda. Untuk memeriksanya sendiri, buka `https://osv.dev/vulnerability/<id>` dan bandingkan versi Anda dengan rentang rilis yang dipublikasikan.

Tidak ada pengaturan yang menerima advisory yang tidak bisa diputuskan. Scan tetap berakhir dengan `3` sampai advisory itu diperbaiki atau paketnya tidak dipakai lagi.

## Di dalam skrip

```bash
antguard scan
case $? in
  0) echo "lolos" ;;
  1) echo "policy gagal" ;;
  2) echo "perintah atau konfigurasi salah" ;;
  *) echo "tidak ada jawaban yang lengkap" ;;
esac
```

Perlakukan setiap kode selain `0` sebagai kegagalan, kecuali Anda memutuskan lain. Saat membaca laporan JSON, periksa dulu apakah laporannya ada: proses yang berhenti lebih awal hanya mencetak error ke standard error.
