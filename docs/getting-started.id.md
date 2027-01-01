<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Mulai memakai antguard

[English](getting-started.md) | Bahasa Indonesia

Halaman ini membawa Anda dari nol sampai scan pertama atas project sendiri. `antguard` membaca lockfile dan manifest project, membandingkan paket di dalamnya dengan kerentanan dan paket berbahaya yang sudah diketahui, lalu memberi tahu apa yang perlu di-upgrade. `antguard` tidak pernah menjalankan kode project dan tidak pernah memasang apa pun.

> **Pra-alfa.** Belum ada rilis: tidak ada unduhan, paket, image container, atau GitHub Action. `antguard` di-build dari source. Perintah dan output masih bisa berubah.

## 1. Memasang

Yang dibutuhkan: [Go](https://go.dev/dl/) 1.26 atau lebih baru. Compiler C tidak diperlukan.

**Dengan `go install`**, di-pin ke satu commit:

```bash
go install github.com/ihfans/AntTechGuardian/cmd/antguard@b66c37a28beaf635943f59a81ca96e10164aae20
antguard version
```

Go menaruh programnya di `$(go env GOPATH)/bin`; tambahkan direktori itu ke `PATH` jika `antguard` tidak ditemukan. Pakai commit yang lebih baru dari [`main`](https://github.com/ihfans/AntTechGuardian/commits/main) jika ada. Huruf besar dan kecil di path itu harus tepat.

**Dari hasil clone**, yang juga dibutuhkan untuk contoh di bawah:

```bash
git clone https://github.com/ihfans/AntTechGuardian.git
cd AntTechGuardian
make build                # menulis ./bin/antguard
./bin/antguard version
```

Tanpa `make`, misalnya di Windows: `go build -o bin/ ./cmd/antguard`.

Untuk menghapus `antguard`, hapus programnya dan [direktori cache-nya](cli.id.md#database-kerentanan), tempat database disimpan.

## 2. Mengunduh advisory

Scan membandingkan paket dengan database di mesin Anda. Unduh data untuk setiap ekosistem yang dipakai project:

| Project berisi | Impor dengan `--ecosystem` |
| --- | --- |
| `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock` | `npm` |
| `requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock`, dan lainnya | `PyPI` |
| `go.mod` | `Go` |
| `Cargo.lock` | `crates.io` |
| workflow di `.github/workflows` | `"GitHub Actions"` |

Untuk project npm di GitHub:

```bash
antguard db update --source osv-direct --ecosystem npm --ecosystem "GitHub Actions"
antguard db update --source cisa-kev      # kerentanan mana yang dieksploitasi dalam serangan nyata
```

`npm` jauh paling besar: unduhan 215 MiB dan hampir 1 GiB di disk per Desember 2026, sekitar satu menit di laptop. Update bekerja pada salinan, jadi sesaat butuh ruang dua kali lipat. Ekosistem lain di bawah 40 MiB. Jika ada yang terlupa, scan menyebutkannya dan mencetak perintahnya.

Secara bawaan hanya `db update` yang memakai jaringan, dan perintah itu tidak mengirim informasi tentang project Anda ([perilaku jaringan](network.id.md)). Ulangi setiap hari: advisory baru, terutama tentang paket berbahaya, kurang berguna jika datang terlambat.

## 3. Scan

```bash
cd path/ke/project
antguard scan
```

Untuk melihat contoh temuan dulu, scan contoh dari hasil clone. Isinya satu paket lama:

```console
$ ./bin/antguard scan testdata/regression/cases/npm/minimist-vulnerable/project --lang id
AntTechGuardian: Laporan Keamanan

Target         : testdata/regression/cases/npm/minimist-vulnerable/project
File           : 2 ditemukan (2 di-scan, 0 tidak didukung, 0 gagal di-parse)
Paket          : 1 (direct 1, transitive 0)
Cakupan        : lengkap
Database       : 2026-12-25 08:56 UTC (segar; tertua dari 2 sumber, 3h33m lalu)
Pencocokan     : 1 paket dicocokkan dengan 3 advisory: 1 temuan, 0 tak bisa diputuskan
Hash paket     : 1 hash dibandingkan dengan file paket berbahaya di 7259 advisory: 0 cocok
Cooldown rilis : umur minimum 3d: 0 terlalu baru, 0 dikecualikan, 0 lebih lama menurut indeks, 1 TIDAK DIPERIKSA

Temuan (1):
  [✖ KRITIS] GHSA-xvch-5gv4-984h  minimist 1.2.5 (npm)
      di package-lock.json:14 (direct)
      alias: CVE-2021-44906
      diperbaiki di: 1.2.6, 0.2.4
      Rating CVSS: kritis; aturan risiko (risk-model/v0): base-cvss
      policy: MENGGAGALKAN scan (severity-threshold)

Upgrade (paket dengan temuan: 1):
  minimist 1.2.5 -> 1.2.6 (npm) package-lock.json:14 [umur rilis TIDAK DIPERIKSA]
      menyelesaikan advisory (1): GHSA-xvch-5gv4-984h
      jalankan: npm install minimist@1.2.6 --ignore-scripts
  ...

✔ Scan selesai: semua file yang ditemukan berhasil di-parse.
✖ Temuan: 1 (1 menggagalkan policy, 0 peringatan, 0 diterima lewat pengecualian). Ini bukan hasil yang bersih.
✖ Policy: GAGAL (severity-threshold)

by:sumberdev · https://sumberdev.com
Error: policy gagal (kode exit 1): severity-threshold; lihat temuan yang tercantum
```

Tanda `...` menggantikan bagian yang tidak ditampilkan di sini.

## 4. Membaca hasil

Baca baris penutup lebih dulu. Baris itu menjawab tiga pertanyaan terpisah:

1. **Apakah scan melihat semuanya?** "Scan selesai" atau "Scan tidak lengkap".
2. **Apakah ada temuan?** Jumlah temuan, termasuk yang hanya peringatan.
3. **Apakah policy menerimanya?** Paket berbahaya, kerentanan yang diketahui dieksploitasi, versi yang umurnya kurang dari 3 hari, temuan berisiko tinggi atau kritis, dan temuan tanpa rating menggagalkan scan. Sisanya peringatan. Lihat [policy](policy.id.md).

`TIDAK DIPERIKSA` berarti persis seperti itu: bukan masalah, tetapi juga bukan lolos. Di contoh ini umur versinya tidak diketahui, karena npm tidak menyediakan daftar tanggal publikasi.

Kode exit merangkumnya: `0` lolos, `1` policy gagal, `2` perintah atau konfigurasi salah, `3` jawabannya tidak lengkap.

> **Bersiaplah melihat kode exit `3` di project nyata.** Artinya bukan "rentan". Artinya ada yang tidak bisa dibaca atau diputuskan, dan laporan menyebutkan apa. Di benchmark kami, [20 dari 25](benchmarks/phase1.md) dan [10 dari 24](benchmarks/fresh-repositories.md) repository publik berakhir dengan `3`. Penyebab yang paling sering adalah file yang tidak didukung `antguard`. [Kode exit](exit-codes.id.md) menjelaskan tindakan untuk setiap alasan.

## 5. Menindaklanjuti temuan

Cari tahu mengapa paket itu ada dan apa kata advisory-nya:

```bash
antguard why minimist               # dependency mana yang membawanya
antguard explain CVE-2021-44906     # bukti, versi perbaikan, risiko
```

Lalu jalankan perintah upgrade yang disarankan, uji project, dan scan lagi. Jika suatu paket dilaporkan **berbahaya**, upgrade saja tidak cukup: ikuti [menangani paket berbahaya](incident-response.id.md).

"Tidak ada advisory yang diketahui cocok" bukan bukti bahwa suatu paket aman. Yang dibandingkan hanya advisory yang sudah dipublikasikan, dan `antguard` tidak memeriksa apakah kode Anda memakai bagian yang rentan.

## Langkah berikutnya

- [Memakai antguard di CI](ci.id.md)
- [Kode exit](exit-codes.id.md): tindakan untuk `1`, `2`, dan `3`
- [Konfigurasi](configuration.id.md): menerima file yang tidak bisa dibaca, mengubah ambang, memakai registry privat
- [Cooldown rilis](release-cooldown.id.md): memeriksa juga apakah ada paket Python, Go, dan Rust yang baru berumur beberapa jam
- [Referensi baris perintah](cli.id.md): semua perintah, flag, format file, dan field JSON

Antarmuka tersedia dalam Bahasa Indonesia: `antguard scan --lang id`.
