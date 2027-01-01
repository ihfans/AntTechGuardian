# Perilaku jaringan

[English](network.md) | Bahasa Indonesia

AntTechGuardian bekerja secara lokal (local-first). Halaman ini mencantumkan setiap koneksi jaringan keluar dari binary `antguard`, apa yang dikirim, dan cara bekerja tanpa jaringan. Setiap perubahan perilaku jaringan wajib memperbarui halaman ini di pull request yang sama.

## Singkatnya

- **Secara bawaan hanya `antguard db update` dan `antguard db build` yang memakai jaringan,** dan hanya selama perintah itu berjalan. `db build` menghubungi host dari sumber `osv-direct` dan `cisa-kev`. `scan`, `explain`, `why`, `db status`, `db export`, `db import`, `version`, `completion`, dan `help` bekerja offline.
- **Secara bawaan tidak ada informasi tentang project yang dikirim:** tidak ada kode, nama paket, nama file, atau identifier. Tidak ada akun, token, atau cookie yang dipakai.
- **Satu opsi mengubah itu:** `antguard scan --registry-lookup` mengirim nama paket publik ke registry npm, dan untuk beberapa versi bertanya ke npm atau PyPI tentang provenance-nya. Opsi ini mati sampai Anda menyalakannya, dan project yang di-scan tidak bisa menyalakannya. Lihat [lookup registry](#lookup-registry).
- **Tidak ada telemetri,** pemeriksaan pembaruan, analitik, atau laporan crash. Tidak ada pula yang direncanakan.

Yang bisa dilihat server sama dengan yang dilihat setiap server web: alamat IP Anda, waktunya, versi `antguard` (header `User-Agent: antguard/<version>`), dan file yang diminta. Dengan `osv-direct`, nama filenya menunjukkan ekosistem yang dipakai, misalnya `npm`.

## Koneksi

Semua koneksi memakai HTTPS di port 443. Izinkan host berikut di firewall, sesuai sumber yang dipakai:

| `--source` | Host | Request |
| --- | --- | --- |
| `osv-direct` | `storage.googleapis.com` | `GET /osv-vulnerabilities/ecosystems.txt` satu kali, untuk memeriksa nama yang diberikan; lalu `GET /osv-vulnerabilities/<ECOSYSTEM>/all.zip` untuk setiap `--ecosystem` |
| `ghsa` | `codeload.github.com` | `GET /github/advisory-database/tar.gz/refs/heads/main` satu kali |
| `ghsa-malware` | `api.github.com` | `GET /advisories?type=malware&...` dengan waktu perubahan dan posisi halaman, 100 advisory per request, paling banyak 50 request |
| `cisa-kev` | `www.cisa.gov` | `GET /sites/default/files/feeds/known_exploited_vulnerabilities.json` satu kali |
| `release-index`, `Go` | `index.golang.org` | `GET /index?since=<time>&limit=2000`, diulang sampai waktu sekarang |
| `release-index`, `PyPI` | `pypi.org` | `POST /pypi`, panggilan XML-RPC `changelog_last_serial` dan `changelog_since_serial(<serial>)` |
| `release-index`, `crates.io` | `static.crates.io`, yang mengalihkan ke host CDN seperti `cloudfront-static.crates.io` | `GET /db-dump.zip` dengan header `Range`: 7 request untuk dump baru, 3 untuk dump yang sudah dikenal |

Selain URL dan `User-Agent`, request hanya membawa header yang dibutuhkan protokolnya: `If-None-Match` atau `If-Modified-Since` dengan nilai dari unduhan sebelumnya, supaya data yang tidak berubah tidak dikirim lagi, `Accept`, `Range`, dan versi API untuk API GitHub. Token GitHub di environment atau milik tool `gh` tidak pernah dibaca.

### Jumlah data

| Sumber | Biasanya, Desember 2026 | Batas |
| --- | --- | --- |
| `osv-direct` | npm 215 MiB, PyPI 37 MiB, Go 13 MiB, crates.io 4 MiB, GitHub Actions 0,1 MiB; tidak ada bila tidak berubah | 2 GiB per arsip, 16 GiB setelah diekstrak, 2.000.000 record masing-masing paling besar 16 MiB, rasio kompresi record besar 200 |
| `ghsa` | 152 MiB; tidak ada bila tidak berubah | 1 GiB, 16 GiB setelah diekstrak, 10.000.000 entri, 16 MiB per advisory |
| `ghsa-malware` | sekitar 10 request pada kali pertama (14 hari terakhir), lalu hanya perubahannya. GitHub mengizinkan 60 request per jam per alamat tanpa akun | 64 MiB per respons |
| `cisa-kev` | 2 MiB; tidak ada bila tidak berubah | 64 MiB |
| `release-index`, `Go` | sekitar 7.000 request untuk 30 hari, seperempatnya untuk bawaan 7 hari; lalu hanya entri baru | 16 MiB per respons, 64 KiB per baris |
| `release-index`, `PyPI` | sekitar 25 request kecil untuk mencari titik awal, lalu satu per 50.000 peristiwa | 256 MiB dan 1.000.000 peristiwa per respons |
| `release-index`, `crates.io` | sekitar 1,8 GiB untuk setiap dump harian baru, 64 KiB bila tidak berubah | arsip 16 GiB, 32 GiB per file setelah diekstrak, 30.000.000 versi, 5.000.000 crate |

Arsip `osv-direct` dan `ghsa` ditulis ke file sementara di samping database lalu dihapus. Yang lain diproses di memori atau sebagai stream.

### Aturan untuk setiap koneksi

| | |
| --- | --- |
| Enkripsi | TLS 1.2 atau lebih baru dengan verifikasi sertifikat. URL lain ditolak, juga pada pengalihan. Paling banyak 5 pengalihan; `ghsa` dan `ghsa-malware` hanya mengikutinya di host yang sama |
| Percobaan ulang | Error jaringan, respons yang tidak lengkap, dan status 408, 429, serta 5xx: sampai 3 kali, setelah 1, 2, dan 4 detik atau `Retry-After` dari server (paling lama 1 menit). Kuota GitHub yang habis tidak dicoba ulang. Unduhan crates.io dilanjutkan dari titik terputusnya, paling banyak 20 kali per file |
| Batas waktu | 15 detik untuk handshake TLS, 1 menit sampai respons dimulai. Untuk satu unduhan, 30 menit (`osv-direct`, `ghsa`) atau 5 menit (`cisa-kev`). Ctrl+C langsung menghentikannya |
| Kegagalan | Kode exit `3` dengan `DB_UPDATE_FAILED`. Database yang ada tidak berubah. Pengecualian: bila kuota GitHub habis di tengah `ghsa-malware`, yang sudah dibaca disimpan dan dianggap terkini hanya sampai titik itu |
| Konkurensi | Update mengunci `<database>.lock` sebelum request pertamanya. Update kedua untuk database yang sama gagal sebelum menghubungi jaringan |

### Integritas

**Tidak satu pun sumber ini ditandatangani.** Anda bergantung pada HTTPS dan pada pengelola sumbernya, dan tidak ada perlindungan bila salinan lama yang disajikan, kecuali yang disebut di bawah. `db update` menyebutkannya di output. Distribusi bertanda tangan direncanakan ([ADR-0002](adr/0002-tuf-and-db-distribution.md)). Yang diperiksa sebagai tambahan:

- `osv-direct`: checksum CRC32C dan MD5 yang dilaporkan layanan penyimpanannya.
- `ghsa`: panjang dan CRC-32 arsip. Arsip yang lebih lama dari yang tersimpan, atau bertanggal di masa depan, ditolak.
- `cisa-kev`: skema yang dipublikasikan. Katalog yang lebih lama dari yang tersimpan ditolak.
- `release-index`: waktu yang mundur, nomor seri yang tidak naik, dan rilis di masa depan ditolak; untuk crates.io juga ukuran dan nilai CRC-32 di arsip.

Pemeriksaan ini menemukan kerusakan dan kesalahan, bukan sumber yang sudah disusupi.

### Proxy dan sertifikat

antguard memakai proxy di `HTTPS_PROXY`, kecuali untuk host di `NO_PROXY`. Jika proxy mengganti sertifikat, certificate authority-nya harus dipercaya sistem operasi; di Linux, `SSL_CERT_FILE` atau `SSL_CERT_DIR` bisa menunjuknya. Verifikasi sertifikat tidak bisa dimatikan.

## Lookup registry

`antguard scan --registry-lookup`, atau `ANTGUARD_REGISTRY_LOOKUP=true`, bertanya ke registry npm publik kapan paket npm di project dipublikasikan, karena tidak ada [indeks rilis](cli.id.md#indeks-rilis) untuk npm. Dengan itu [cooldown rilis](release-cooldown.id.md) juga mencakup npm. Opsi ini juga bertanya ke npm dan PyPI tentang provenance versi yang terlalu baru tetapi memperbaiki kerentanan yang dieksploitasi (CISA KEV) atau kritis. Tanpa opsi ini scan tidak membuat request apa pun.

| Host | Request | Yang terungkap |
| --- | --- | --- |
| `registry.npmjs.org` | `GET /<paket>`, satu kali per nama paket, dengan `Accept` dan `Accept-Encoding: gzip`. Tidak dibuat bila database punya indeks rilis untuk npm | **Nama** paketnya, bukan versinya. Semua request bersama-sama menunjukkan paket npm publik yang dipakai project, berikut alamat IP Anda dan waktunya |
| `registry.npmjs.org` | `GET /-/npm/v1/attestations/<paket>@<versi>`, hanya untuk versi yang terlalu baru dan memperbaiki kerentanan seperti itu | **Nama dan versi** paketnya |
| `pypi.org` | `GET /integrity/<paket>/<versi>/<file>/provenance`, hanya untuk versi seperti itu, satu kali per file di lockfile sampai ada yang tidak cocok | **Nama dan versi** paketnya serta **nama file yang dipublikasikannya** |

**Yang tidak pernah dikirim:** hash, nama atau isi file Anda sendiri, nama project, dan kredensial apa pun. Pengaturan npm di mesin Anda tidak dibaca.

**Nama yang tidak pernah dikirim.** Ini berlaku untuk ketiga request. Sebuah nama hanya dikirim bila file yang di-scan menunjukkan bahwa paketnya berasal dari registry publik. Satu alasan yang menentangnya, di file mana pun dan untuk versi mana pun, sudah cukup:

| Paketnya | Alasan di laporan |
| --- | --- |
| dideklarasikan di [`internal_packages`](cli.id.md#dependency-confusion) | `internal_package` |
| berasal dari registry lain, mirror (juga yang dideklarasikan atau yang publik), git, file, atau URL | `other_registry` |
| punya scope yang diarahkan ke registry lain oleh [file pengaturan](cli.id.md#integritas-lockfile) npm, pnpm, Yarn, atau Bun di dalam project, atau file itu menyebut registry lain untuk semua paket, atau tidak bisa dibaca | `other_registry` |
| ada di file yang tidak mencatat asal paket, seperti `pnpm-lock.yaml`, `bun.lock`, dan `yarn.lock` dari Yarn 2 ke atas | `registry_not_recorded` |

Jika semua paket npm di project berasal dari registry publik, nyatakan dengan `registries: {npm: ["https://registry.npmjs.org"]}` di `.antguard.yaml`. Nama di baris terakhir lalu ikut dikirim. Hal yang sama berlaku untuk PyPI: `poetry.lock` dan `pdm.lock` bisa tidak menyebut index-nya, dan `registries: {pypi: ["https://pypi.org/simple"]}` menyatakannya. Jika ada file yang di-scan juga menyebut index lain, nama seperti itu tetap tidak dikirim.

> **Keterbatasan:** antguard tidak membaca `~/.npmrc` pribadi Anda atau variabel lingkungan npm. Jika hanya di sana registry privat disebut, lockfile tetap bisa menunjukkan host publik. Deklarasikan nama privat di `internal_packages`.

**Siapa yang bisa menyalakannya.** Hanya flag dan variabel lingkungannya. Key `registry_lookup` di `.antguard.yaml` tidak berpengaruh dan memunculkan peringatan, karena file itu biasanya bagian dari project yang di-scan. Mode air-gapped menolak opsi ini dengan kode exit `2` sebelum ada request. Perintah lain tidak pernah melakukan lookup. Laporan memuat satu baris untuk setiap jenis lookup yang menyebut berapa banyak yang dikirim.

**Batas.** Paling banyak 5.000 nama paket, 8 sekaligus, 5 menit, dan 1 GiB untuk satu scan; 32 MiB per respons, 128 MiB setelah diekstrak, 1 menit per percobaan, dan paling banyak 3 percobaan. Pengalihan ke host lain ditolak. Setelah 5 kegagalan berturut-turut registry tidak ditanya lagi. Kebanyakan respons berukuran 3 sampai 50 KiB, untuk paket dengan ribuan versi 1 sampai 3 MiB. Apa pun yang gagal atau dilewati dilaporkan sebagai tidak diperiksa dan tidak mengubah kode exit. Untuk provenance: 300 request dan 2 menit untuk satu scan, 100 file per versi, 4 MiB per respons.

**Jawaban yang disimpan.** Waktu publikasi disimpan di `npm-release-times.json` di samping database, hanya bisa dibaca oleh user Anda, supaya satu versi paket cukup ditanyakan sekali. Isinya tidak kedaluwarsa: npm tidak pernah mengizinkan nomor versi dipakai ulang. Versi yang tidak ada tidak disimpan. File itu memuat nama paket; Anda bisa menghapusnya kapan saja.

Jawaban tentang provenance tidak disimpan.

Registry tidak menandatangani waktu publikasi. Anda bergantung pada HTTPS dan pada registry npm. Attestation ditandatangani, tetapi antguard belum memverifikasi tanda tangannya: isinya ditampilkan sebagai klaim dan [tidak pernah mengecualikan sebuah versi](release-cooldown.id.md#pengecualian-darurat).

## Bekerja tanpa jaringan

Scan tidak butuh jaringan, hanya database. Untuk memastikan tidak ada yang terhubung, aktifkan **mode air-gapped**: `--airgapped`, `db.mode: airgapped`, atau `ANTGUARD_DB_MODE=airgapped`, bersama `db.max_age`. Setelah itu `db update`, `db build`, dan lookup registry ditolak dengan kode exit `2` sebelum ada request. Test otomatis memeriksa bahwa tidak ada request yang datang. Database dibawa masuk sebagai file, dengan `db export` di mesin yang terhubung dan `db import` di mesin tujuan: lihat [bundel offline](cli.id.md#bundel-offline). Bundelnya tidak ditandatangani.

## Memeriksanya sendiri

Jalankan scan saat sistem operasi memblokir jaringan. Hasilnya sama:

```bash
# macOS
sandbox-exec -p '(version 1)(allow default)(deny network*)' antguard scan
# Linux
unshare --map-root-user --net antguard scan
```

Di source code, `net/http` hanya dipakai di bawah `internal/intelligence` dan oleh helper test, dan tidak ada program lain yang dijalankan.

## Koneksi yang bukan dibuat antguard

- **Build dari source** membuat perintah `go` mengunduh modul, secara bawaan dari `proxy.golang.org` dan `sum.golang.org`, dan mungkin juga toolchain Go.
- **Perintah upgrade yang disarankan** seperti `npm install` hanya dicetak, tidak pernah dijalankan. Saat Anda menjalankannya, package manager menghubungi registry-nya.
- **Tautan** di laporan hanyalah teks.

## Prinsip

Ini berlaku untuk setiap fitur jaringan, termasuk yang akan datang:

- Tanpa telemetri, tanpa pelacakan di latar belakang, tanpa wajib punya akun.
- Source code tidak pernah diunggah secara bawaan.
- Hanya HTTPS untuk sumber intelijen jarak jauh; respons dibatasi ukuran dan waktunya serta divalidasi.
- Unduhan database tidak pernah menyertakan identitas project atau daftar paket pengguna.
- Fitur yang mengirim nama paket ke pihak ketiga **mati secara bawaan** dan harus diaktifkan secara eksplisit.
- Mode air-gapped menjamin tidak ada akses jaringan untuk database. Pemeriksaan `doctor --network` yang menunjukkan apa yang akan dihubungi masih direncanakan.
- Pemrosesan lokal, sinkronisasi database advisory, dan integrasi eksternal opsional dipisahkan dengan jelas.

## Koneksi yang direncanakan

Tidak satu pun dari ini sudah ada. Daftar ini dibuat supaya pengguna dan reviewer tahu apa yang akan datang dan bisa menagihnya. Host bisa berubah sebelum rilis; tabel ini diperbarui saat setiap fitur selesai. (Mengunduh ekspor OSV, GitHub Advisory Database, katalog CISA KEV, dan feed rilis secara langsung sudah tersedia, lihat di atas.)

| Tujuan | Alamat (rencana) | Data yang dikirim | Bawaan |
| --- | --- | --- | --- |
| Mengunduh database kerentanan dan memverifikasi pembaruannya | Registry OCI yang menyimpan database bertanda tangan (misalnya `ghcr.io`) dan metadata TUF-nya, lihat [ADR-0002](adr/0002-tuf-and-db-distribution.md) | Request HTTPS/OCI biasa; tanpa data project atau paket | Aktif saat pengguna menjalankan scan atau `db update`; mati dengan `--airgapped` |
| Sumber tambahan untuk database yang dibangun sendiri (`antguard db build`) | Data FIRST EPSS, NVD, dan sumber advisory publik lain | Hanya request data publik massal; tanpa data project | Hanya saat pengguna menjalankan perintah ini |
| Scan image container dari registry | Registry yang disebut pengguna | Referensi image dan kredensial registry pengguna (jika dikonfigurasi) | Hanya saat pengguna men-scan image jarak jauh |
| Layanan canary pihak ketiga | Layanan yang dikonfigurasi pengguna | Identifier canary | **Mati**, harus diaktifkan secara eksplisit |
| Mengunggah hasil ke server AntTechGuardian yang di-host sendiri | URL server yang dikonfigurasi pengguna | Hasil scan / SBOM project itu | **Mati**, konfigurasi eksplisit |
| Webhook dan integrasi | Endpoint yang dikonfigurasi pengguna | Temuan atau peringatan | **Mati**, konfigurasi eksplisit |

Komponen jaringan yang menerima koneksi (registry proxy, server yang di-host sendiri, endpoint canary) juga direncanakan; perilakunya akan didokumentasikan di sini saat sudah ada.

## Data lokal yang sensitif

Log akses registry proxy, laporan egress CI, dan inventaris aset (semuanya direncanakan) hanya disimpan secara lokal, dengan masa simpan yang bisa diatur, dan tidak pernah dikirim ke mana pun oleh AntTechGuardian.
