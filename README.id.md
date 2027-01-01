<div align="center">
  <h1>
    <img src="assets/logo/AntTechGuardian-512.webp" alt="Logo AntTechGuardian" width="180"><br>
    AntTechGuardian
  </h1>
  <p><strong>Discover. Understand. Secure.</strong></p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="Lisensi: AGPL-3.0"></a>
    <a href="go.mod"><img src="https://img.shields.io/badge/go-1.26%2B-00ADD8.svg?logo=go&amp;logoColor=white" alt="Go 1.26+"></a>
    <img src="https://img.shields.io/badge/status-pre--alpha-orange.svg" alt="Status: pre-alpha">
    <a href="https://sumberdev.com"><img src="https://img.shields.io/badge/by-sumberdev-0A7B83.svg" alt="by:sumberdev"></a>
  </p>
</div>

<p align="center">

[English](README.md) | Bahasa Indonesia

</p>

AntTechGuardian adalah tool **open source Indonesia** untuk **keamanan supply chain software**: **pemindai kerentanan** (vulnerability scanner) dan software composition analysis (SCA) untuk dependency open source, dengan temuan yang bisa dijelaskan. Tujuannya mencocokkan dependency dengan advisory **CVE** dan OSV, memprioritaskan temuan memakai konteks **CISA KEV** dan EPSS, **deteksi paket berbahaya** (malicious package), hardening keamanan GitHub Actions dan pipeline CI/CD, serta membuat dan membaca **SBOM** dan VEX. Semuanya berjalan lokal (local-first): satu binary Go (`antguard`), tanpa telemetri dan tanpa akun.

> **Status: pre-alpha.** Belum ada rilis, jadi `antguard` di-build dari source. Fitur di bagian "Yang sudah berfungsi" bisa dipakai, tetapi perintah dan output masih bisa berubah, dan banyak scan project nyata belum berakhir dengan jawaban yang lengkap ([benchmark](docs/benchmarks/fresh-repositories.md)). Jangan jadikan satu-satunya dasar keputusan keamanan.

<p>
  <img src="assets/AntTechGuardian-guardian.webp" alt="Penjaga AntTechGuardian: semut robotik berzirah biru dan perak" width="24%">
  <img src="assets/AntTechGuardian-scan.svg" alt="Animasi: scan menampilkan pohon dependency, menelusuri jalur ke paket berbahaya, lalu mengamankannya" width="74%">
</p>

## Mulai cepat

Butuh [Go](https://go.dev/dl/) 1.26 atau lebih baru. Untuk project npm di GitHub:

```bash
go install github.com/ihfans/AntTechGuardian/cmd/antguard@b66c37a28beaf635943f59a81ca96e10164aae20
antguard db update --source osv-direct --ecosystem npm --ecosystem "GitHub Actions"   # 215 MiB
cd path/ke/project
antguard scan
```

Kode exit `0` berarti lolos, `1` policy gagal, `2` perintah salah, dan `3` tidak ada jawaban yang lengkap, yang umum terjadi dan bukan berarti "rentan". [Mulai memakai antguard](docs/getting-started.id.md) menjelaskan langkahnya, ekosistem lain, dan cara membaca hasilnya.

## Yang sudah berfungsi

- `antguard version` (teks atau `--output json`), `antguard completion`, dan `antguard help`.
- `antguard scan` untuk npm: `package-lock.json` dan `npm-shrinkwrap.json` (lockfile versi 1-3, workspace) serta, tanpa lockfile, dependency langsung di `package.json` (versi persis diperiksa, range belum ter-resolve dengan confidence rendah).
- pnpm: `pnpm-lock.yaml` (lockfileVersion 5.4, 6.0, dan 9.0), termasuk workspace, varian peer dependency, alias, dan dependency git atau tarball.
- Bun: `bun.lock` (lockfileVersion 0 sampai 3), termasuk workspace, salinan bersarang, alias, dan dependency git, GitHub, atau tarball; lockfile biner `bun.lockb` dilaporkan tidak didukung.
- Yarn: `yarn.lock` dalam format Yarn 1 dan format Yarn 2 sampai 4 (`__metadata.version` 4 sampai 10), termasuk workspace, `resolutions`, catalog, alias, patch, dan dependency git atau tarball; file `package.json` milik project menentukan dependency langsung beserta scope dev, optional, dan peer-nya.
- Python: `requirements*.txt` dan nama umum lain untuk file requirements pip seperti `requirements/prod.txt`, `requirements.in`, dan `deps/prod.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml`, paket PyPI di `pixi.lock`, dependency di file Hatch, Pixi, Rye, dan tox, serta `pyproject.toml` dan `setup.cfg` tanpa lockfile, dengan informasi langsung/transitif dan dev/prod; requirement yang tidak di-pin dilaporkan dengan confidence rendah, versinya tidak pernah ditebak.
- Image container: base image dan referensi image lain di `Dockerfile`, `Containerfile`, dan file Compose (registry, repository, tag dan digest, build multi-stage, default `ARG`); referensi yang bergantung pada build argument atau environment variable dilaporkan sebagai unresolved. Isi image belum dipindai.
- GitHub Actions: action dan reusable workflow yang dipakai `.github/workflows` dan file `action.yml` composite, beserta baris dan jenis ref-nya (SHA commit penuh, atau nama yang bisa dipindahkan), serta image untuk job, service, dan action Docker. Action dengan versi lengkap (`v45.0.7`) dicocokkan dengan advisory-nya; yang di-pin ke commit atau ke nama yang bisa dipindah dicantumkan sebagai tidak diperiksa bila ada advisory untuknya.
- Rust: `Cargo.lock` (versi 1-4) dan `Cargo.toml`, dengan workspace, informasi langsung/transitif dan dev/prod; `Cargo.toml` tanpa lockfile dilaporkan sebagai requirement unresolved, versinya tidak pernah ditebak.
- Konfigurasi berlapis (`.antguard.yaml`, variabel lingkungan `ANTGUARD_*`, flag), exit code stabil 0/1/2/3, dan antarmuka bahasa Inggris serta Bahasa Indonesia (`--lang`).
- `antguard scan` mem-parse Go modules (`go.mod`, `go.sum`).
- Integritas lockfile: `antguard scan` melaporkan paket yang oleh lockfile diambil dari host tidak dikenal, dari git, lewat HTTP biasa, tanpa hash, atau dari URL milik paket lain, dan mencantumkan apa yang tidak dicatat oleh suatu format.
- Dependency confusion: `antguard scan` melaporkan paket yang dideklarasikan internal di `.antguard.yaml` tetapi diambil dari, atau ikut dicari di, registry publik (npm, PyPI, crates.io).
- Hardening CI: `antguard scan` memeriksa workflow GitHub Actions untuk action yang tidak di-pin, kode pull request yang dijalankan dengan akses ke secret, permission token yang tidak diatur, dan injeksi skrip (aturan `AG-CI-001` sampai `AG-CI-005`), serta mencantumkan apa yang tidak bisa dilihat dari file saja.
- Pencocokan kerentanan: `antguard scan` mencocokkan setiap paket yang versinya diketahui dengan advisory OSV di database lokal (isi dengan `antguard db update --source osv-direct --ecosystem <nama>`, opsional juga `--source ghsa` untuk salinan milik GitHub sendiri), menggabungkan record untuk kerentanan yang sama lewat aliasnya, dan menjelaskan setiap temuan beserta buktinya. Database yang tidak ada atau basi dan advisory yang tidak bisa dievaluasi bersifat fail-closed (kode exit 3).
- `antguard explain <id>` menjelaskan kaitan suatu advisory (CVE, GHSA, PYSEC, GO, RUSTSEC, atau MAL) atau temuan dengan project: bukti, dependency path, versi perbaikan, konteks risiko, dan confidence, serta alasannya bila tidak ada yang cocok. `antguard why <paket>` menampilkan bagaimana suatu paket masuk ke project.
- [Saran upgrade](docs/cli.id.md#saran-upgrade): versi perbaikan terendah yang tidak terdampak advisory mana pun di database dan lolos cooldown rilis, dengan perintah yang mencegah install script berjalan bila package manager mendukungnya, atau alasan mengapa tidak ada.
- [Cooldown rilis](docs/release-cooldown.id.md): `antguard scan` gagal untuk versi paket yang dipublikasikan kurang dari `minimum_release_age` lalu (default 3 hari), memakai indeks rilis lokal (sejauh ini Go, PyPI, dan crates.io) atau, untuk npm dan hanya bila Anda menyalakannya, [registry npm](docs/network.id.md#lookup-registry); versi yang umurnya tidak diketahui ditampilkan sebagai tidak diperiksa.
- [Policy](docs/policy.id.md): paket berbahaya, kerentanan yang dieksploitasi (CISA KEV), versi dalam masa cooldown, dan temuan berisiko tinggi atau kritis menggagalkan scan (kode exit 1); risiko di bawahnya menjadi peringatan. Ambang dan pengecualian cooldown yang berkedaluwarsa diatur di `.antguard.yaml`.
- [Panduan untuk paket berbahaya](docs/incident-response.id.md): sejak kapan versinya ada di lockfile (dari riwayat git, tanpa menjalankan git), jenis secret yang perlu diganti, dan jejak tercatat yang ada di project.
- [Bundel offline](docs/cli.id.md#bundel-offline): `antguard db export` dan `antguard db import` membawa database ke mesin tanpa akses jaringan; umur datanya tetap terlihat. Bundel belum ditandatangani; bandingkan SHA-256-nya.
- Tooling build, test, lint, dan fuzz (`make build test lint fuzz`).

## Roadmap (direncanakan, belum tersedia)

- Lebih banyak ekosistem.
- Sumber advisory tambahan (misalnya EPSS), juga di [model risiko](docs/risk-model.md) (dalam bahasa Inggris), yang saat ini memakai CVSS dan CISA KEV.
- Rilis dengan unduhan bertanda tangan, package manager, image container, dan GitHub Action.
- Database kerentanan offline yang ditandatangani dan diverifikasi dengan TUF, didistribusikan sebagai OCI artifact.
- Deteksi paket berbahaya yang belum dilaporkan advisory mana pun.
- Aturan hardening CI/CD lainnya (kredensial yang tersimpan, cache, artefak, self-hosted runner).
- Input dan output SBOM (CycloneDX, SPDX) dan VEX; laporan SARIF.
- Ekspresi policy, preset, dan policy organisasi.

Prioritas dan cakupan bisa berubah. Keputusan desain dicatat di [docs/adr](docs/adr/README.md).

## Build dari source

Butuh Go 1.26 atau lebih baru.

```bash
make build          # build ./bin/antguard
./bin/antguard version
make test lint      # test (dengan -race) dan golangci-lint
```

## Dokumentasi

- [Mulai memakai antguard](docs/getting-started.id.md): memasang, scan pertama, membaca hasil
- [Pemakaian di CI](docs/ci.id.md)
- [Kode exit](docs/exit-codes.id.md): apa yang harus dilakukan
- [Konfigurasi](docs/configuration.id.md)
- [Referensi command line](docs/cli.id.md): semua perintah, flag, pengaturan, format file, dan field JSON.
- [Perilaku jaringan](docs/network.id.md): hanya `antguard db update` dan `antguard db build` yang terhubung, dan tidak mengirim apa pun tentang project Anda.
- [Pemberitahuan atribusi](docs/attribution.id.md): tempat `by:sumberdev` muncul dan cara output baru wajib menyertakannya.

Dokumen teknis lainnya saat ini tersedia dalam bahasa Inggris:

- [Format laporan JSON](api/README.md) beserta JSON Schema-nya
- [Threat model](docs/threat-model.md)
- [Model risiko (draf)](docs/risk-model.md)
- [Benchmark akurasi](docs/benchmarks/phase1.md) (dalam bahasa Inggris): apa yang ditemukan, terlewat, dan tidak diputuskan `antguard` pada korpus berlabel dan 25 repository publik, serta pada [24 repository lain](docs/benchmarks/fresh-repositories.md) yang belum pernah dipakai untuk memperbaikinya.
- [Architecture decision records](docs/adr/README.md)
- [Kontribusi](CONTRIBUTING.md), [Kebijakan keamanan](SECURITY.md), [Tata kelola](GOVERNANCE.md)

## Lisensi

AntTechGuardian dilisensikan di bawah [GNU Affero General Public License v3.0 atau versi setelahnya](LICENSE), dengan [ketentuan tambahan berdasarkan Section 7(b)](LICENSE-ADDITIONAL-TERMS.md) (draf, menunggu review hukum). Rencana model lisensi komersial dijelaskan di [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md) (draf; belum ada perjanjian komersial yang dipublikasikan). Format laporan di [`api/`](api/README.md) dilisensikan di bawah [Apache-2.0](api/LICENSE).

[by:sumberdev](https://sumberdev.com)
