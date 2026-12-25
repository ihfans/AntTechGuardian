<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Memakai antguard di CI

[English](ci.md) | Bahasa Indonesia

Setiap sistem CI bisa menjalankan `antguard` dengan tiga perintah: pasang, perbarui database, scan. Belum ada GitHub Action, image container, atau unduhan siap pakai, jadi job-nya mem-build `antguard` dari source dengan Go. Coba dulu [scan pertama](getting-started.id.md) di mesin sendiri sebelum menambahkannya ke CI; dengan begitu Anda tahu kode exit yang akan muncul.

## Ketiga perintah

```bash
go install github.com/ihfans/AntTechGuardian/cmd/antguard@b66c37a28beaf635943f59a81ca96e10164aae20
antguard db update --source osv-direct --ecosystem npm --ecosystem "GitHub Actions"
antguard scan
```

Ganti ekosistemnya dengan [ekosistem project Anda](getting-started.id.md#2-mengunduh-advisory). Job gagal bila ada perintah yang mengembalikan selain `0`.

`CI=true`, yang diatur GitHub Actions, GitLab CI, dan kebanyakan sistem lain, mengaktifkan mode CI: tanpa warna, dan database yang berumur lebih dari 24 jam menggagalkan scan, bukan hanya memberi peringatan. Jika sistem Anda tidak mengaturnya, beri `--ci`.

## GitHub Actions

Simpan sebagai `.github/workflows/antguard.yml`:

```yaml
name: antguard

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "17 5 * * *" # advisory baru muncul tanpa perubahan di kode Anda

permissions: {}

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version: stable
          cache: false
      - name: Install antguard
        run: go install github.com/ihfans/AntTechGuardian/cmd/antguard@b66c37a28beaf635943f59a81ca96e10164aae20
      - name: Update the advisories
        run: |
          antguard db update --source osv-direct --ecosystem npm --ecosystem "GitHub Actions"
          antguard db update --source cisa-kev
      - name: Scan
        run: antguard scan
```

- Job ini tidak butuh secret maupun izin tulis, jadi juga berjalan untuk pull request dari fork.
- Action dan `antguard` di-pin ke commit. `antguard` sendiri melaporkan [action yang tidak di-pin](cli.id.md#hardening-ci).
- Biarkan `GitHub Actions` di daftar: file ini membuat project Anda memakai action, dan tanpa advisory-nya scan berakhir dengan `3`.

## Jika setiap scan berakhir dengan 3

Ini umum terjadi ([sebabnya](exit-codes.id.md#seberapa-sering-ini-terjadi)). Pemeriksaan yang selalu merah akan segera diabaikan, lalu ikut menutupi masalah yang nyata. Tangani alasannya dengan urutan ini:

1. **Database tidak ada atau basi:** perbaiki langkah update.
2. **File tidak didukung atau rusak:** [terima atau kecualikan](configuration.id.md#menerima-file-yang-tidak-bisa-dibaca-antguard) satu per satu, dengan alasan dan tanggal kedaluwarsa. Dengan begitu celah baru tetap ketahuan.
3. **Advisory yang tidak bisa diputuskan:** tidak ada pengaturan yang menerimanya. [Periksa satu per satu](exit-codes.id.md#advisory-yang-tidak-bisa-diputuskan); pemeriksaan tetap merah sampai advisory itu diperbaiki atau paketnya tidak dipakai lagi.

Jangan menulis `antguard scan || true`. Itu mengabaikan semua alasan, termasuk paket berbahaya.

## Kecepatan dan ukuran unduhan

Tanpa cache, setiap proses mengunduh ekspornya lagi: 215 MiB untuk npm, kurang dari 40 MiB untuk masing-masing yang lain (Desember 2026). Untuk menghindarinya, simpan direktori databasenya di antara proses dengan cache sistem CI: `~/.cache/antguard` di Linux, atau pilih file dengan `--db-path` untuk kedua perintah. Tetap jalankan `db update` setiap kali, untuk setiap sumber yang diimpor. Perintah itu melewati ekspor yang tidak berubah, dan scan gagal bila datanya berumur lebih dari 24 jam. Database npm berukuran hampir 1 GiB, jadi cache tidak selalu lebih cepat daripada mengunduh.

## Melindungi konfigurasi

Pull request bisa mengubah `.antguard.yaml` dan dengan itu melonggarkan pemeriksaannya sendiri. Pastikan perubahan pada file itu dan pada workflow ditinjau, misalnya dengan CODEOWNERS. Laporan menampilkan setiap exclude, acknowledgement, dan pengecualian.

## Tanpa akses internet

Perbarui database di mesin yang terhubung lalu salin filenya: lihat [mode air-gapped](cli.id.md#mode-air-gapped).
