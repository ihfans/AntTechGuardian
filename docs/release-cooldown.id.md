<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Cooldown rilis

[English](release-cooldown.md) | Bahasa Indonesia

Versi berbahaya dari paket populer biasanya ditemukan dan dihapus dalam hitungan jam atau hari. Cooldown rilis memanfaatkan hal itu: `antguard scan` melaporkan setiap versi paket yang dipublikasikan kurang dari umur minimum (default 3 hari) dan menggagalkan scan.

## Pengaturan

```yaml
# .antguard.yaml
minimum_release_age: 3d
```

| Nilai | Arti |
| --- | --- |
| tidak diisi, atau kosong | `3d` |
| durasi seperti `7d`, `36h`, atau `1d12h` | Cooldown selama itu, maksimal `90d` (indeks rilis tidak pernah menjangkau lebih jauh) |
| `0` | Cooldown mati. Laporan menyebutkannya |

Angka tanpa satuan (`3`), nilai negatif, atau nilai lain adalah kesalahan konfigurasi (kode exit `2`). `ANTGUARD_MINIMUM_RELEASE_AGE` mengalahkan isi file.

## Mengisi indeks rilis

Secara bawaan scan tidak pernah bertanya ke registry. Waktu publikasi berasal dari indeks rilis di database lokal, yang harus dibangun dulu dan diperbarui setiap hari:

```bash
antguard db update --source release-index --ecosystem PyPI --ecosystem Go
```

Indeks harus menjangkau ke belakang minimal sepanjang cooldown. Bawaannya mencakup 7 hari untuk Go dan 30 hari untuk PyPI dan crates.io; untuk cooldown yang lebih panjang, beri `--window` di setiap update, misalnya `--window 14d`. Jika tidak, versinya dilaporkan tidak diperiksa (`window_too_short`); `db update` memberi peringatan bila jendelanya lebih pendek dari `minimum_release_age` di konfigurasinya sendiri. Lihat [indeks rilis](cli.id.md#indeks-rilis) untuk ekosistem yang tersedia dan lamanya proses pertama.

### npm

npm tidak menerbitkan daftar waktu publikasi, jadi tidak ada indeks rilis untuknya, dan paket npm secara bawaan tidak diperiksa. Anda bisa mengizinkan scan bertanya ke registry npm tentang setiap paket:

```bash
antguard scan --registry-lookup        # atau ANTGUARD_REGISTRY_LOOKUP=true
```

**Ini mengirim nama paket npm publik yang Anda pakai ke `registry.npmjs.org`.** Nama yang privat, atau yang mungkin privat, tidak dikirim dan tetap tidak diperiksa. Untuk `pnpm-lock.yaml`, `bun.lock`, dan Yarn 2 ke atas, yang tidak mencatat registry, Anda harus mendeklarasikannya dulu. [Lookup registry](network.id.md#lookup-registry) menjelaskan persis apa yang dikirim, ke siapa, dan batasnya. Opsi ini juga bertanya tentang [provenance](#pengecualian-darurat) beberapa versi.

## Hasil

| Hasil | Arti | Akibat |
| --- | --- | --- |
| Terlalu baru | Dipublikasikan kurang dari umur minimum | Temuan `AG-REL-001`, kode exit `1` (`POLICY_FAIL`) |
| Diterima | Terlalu baru, tetapi diterima lewat [pengecualian](#pengecualian) | Ditampilkan; tidak mengubah kode exit |
| Dikecualikan | Terlalu baru, tetapi memenuhi [pengecualian darurat](#pengecualian-darurat) | Peringatan dengan label `cooldown-emergency-exempt` |
| Lebih lama menurut indeks | Indeks mencakup seluruh masa cooldown dan tidak memuat versi itu di dalamnya | Tidak ada |
| Tidak diperiksa | Umurnya tidak diketahui | Ditampilkan dengan jumlah per ekosistem dan alasan. Ini **bukan** berarti lolos cooldown |
| Tidak berlaku | Dependency git, URL, atau path lokal, yang bukan rilis registry | Dihitung terpisah |

Alasan "tidak diperiksa" (di JSON: `release_cooldown.not_checked[].reason`):

| Alasan | Arti |
| --- | --- |
| `no_index` | Database tidak punya indeks rilis untuk ekosistem itu |
| `out_of_scope` | Jenis versi yang tidak dimuat indeks: pseudo-version Go dan pustaka standar Go |
| `window_too_short` | Indeks tidak menjangkau sejauh masa cooldown |
| `not_listed` | Hanya crates.io: versi tidak ada di snapshot harian registry, jadi terbit sesudahnya atau memang tidak ada di sana |
| `index_outdated` | Versi tidak ada di indeks yang terakhir diambil lebih dari 24 jam lalu, jadi bisa saja lebih baru daripada indeksnya |
| `unresolved_version` | File yang dipindai tidak menentukan versinya |
| `other_registry` | Lockfile atau file requirements menyebut registry selain registry publik yang dicakup indeks (deklarasikan mirror di [`public_mirrors`](cli.id.md#mirror-publik)), atau versinya adalah versi lokal Python seperti `2.1.0+cu118` |
| `internal_package` | Lookup registry: namanya dideklarasikan di `internal_packages`, jadi tidak dikirim |
| `registry_not_recorded` | Lookup registry: file tidak menyebut dari registry mana paketnya, jadi namanya tidak dikirim |
| `not_in_registry` | Lookup registry: registry publik tidak punya paket atau versi ini |
| `lookup_failed` | Lookup registry: registry tidak memberi jawaban yang bisa dipakai |
| `lookup_limit` | Lookup registry: batas jumlah atau waktu tercapai |

Versi yang tidak diperiksa tidak mengubah kode exit. Jika CI Anda mengandalkan cooldown, periksa `release_cooldown.summary.not_checked` di laporan JSON.

Indeks rilis yang ada tetapi berumur lebih dari 24 jam mengikuti [aturan kesegaran](cli.id.md#kesegaran): menggagalkan scan di CI dan mode air-gapped (`DB_STALE`, kode exit `3`), dan hanya peringatan di luar itu. Yang dinilai hanya indeks untuk ekosistem yang dipakai project. Melonggarkan `db.max_age` menghentikan kegagalan itu, tetapi versi yang tidak ada di indeks tetap dilaporkan sebagai `index_outdated`.

## Pengecualian darurat

Cooldown tidak boleh menahan rilis yang memperbaiki kerentanan yang sedang diserang. Versi yang terlalu baru menjadi peringatan jika **semua** syarat ini terpenuhi:

1. Versi itu memperbaiki kerentanan pada paket yang sama yang ada di katalog CISA KEV atau punya rating CVSS kritis. Ini diputuskan dari range yang dipublikasikan: versi sebelumnya terdampak dan versi ini tidak, di setiap record kerentanan itu.
2. Versi perbaikan yang disebut advisory juga masih dalam masa cooldown. Jika perbaikannya sudah tersedia lebih lama, pakai rilis itu, bukan rilis terbaru.
3. Data advisory lengkap dan masih segar, tidak ada advisory yang melaporkan versi itu berbahaya, dan tidak ada yang gagal diputuskan untuk versi itu.
4. Provenance versi itu terverifikasi.

> **Keterbatasan: saat ini pengecualian tidak pernah diberikan.** AntTechGuardian belum memverifikasi tanda tangan attestation, jadi syarat 4 tidak pernah terpenuhi dan patch darurat tetap menggagalkan scan. Laporan menyebut kerentanan yang diperbaiki dan setiap syarat yang belum terpenuhi, supaya Anda bisa memutuskan. Untuk menerima patch itu, periksa sendiri rilisnya lalu tambahkan [pengecualian](#pengecualian) untuk versi tersebut.

Dengan `--registry-lookup`, scan juga bertanya ke npm atau PyPI tentang provenance versi seperti itu dan menampilkan jawabannya, untuk membantu Anda memeriksa rilisnya. [Lookup registry](network.id.md#lookup-registry) menjelaskan apa yang dikirim. Di JSON nilainya ada di `emergency_exemption.provenance` pada temuannya:

| Nilai | Arti |
| --- | --- |
| `claimed` | Registry menampilkan attestation yang menyebut hash di lockfile Anda dan sebuah repositori sumber. `provenance_claim` berisi repositori, workflow, dan commit. **Tanda tangannya tidak diverifikasi, jadi ini tidak membuktikan apa pun:** bandingkan repositorinya dengan yang Anda kenal untuk paket ini |
| `unverified` | Ada file tanpa attestation, atau ada attestation yang menyebut file lain, hash lain, atau repositori yang saling bertentangan. Kebanyakan paket tidak punya attestation, jadi ini saja bukan tanda serangan |
| `unknown` | Tidak ada yang ditanyakan atau dijawab; `provenance_reason` menyebut alasannya. `requirements.txt`, `Pipfile.lock`, dan Yarn 2 ke atas tidak mencatat hash yang diperlukan |
| `verified` | Disediakan untuk tanda tangan yang terverifikasi. Belum pernah dilaporkan |

## Pengecualian

Pengecualian di `.antguard.yaml` menerima satu versi sampai kedaluwarsa, paling lama 90 hari ke depan:

```yaml
policy:
  exceptions:
    - rule: release-cooldown
      package: pkg:pypi/example@1.2.3
      reason: Memperbaiki gangguan, rilis sudah diperiksa manual
      expires: 2027-01-15
```

Versi itu tetap ada di laporan dan ditandai sebagai diterima (`cooldown.excepted[]` di JSON). Lihat [policy](policy.id.md) untuk detailnya.

## Batasan

- Paket privat yang tidak ditandai di lockfile (misalnya module Go privat, atau `requirements.txt` yang dipakai dengan indeks privat) tidak ada di indeks publik dan dihitung sebagai "lebih lama menurut indeks".
- Versi yang dipublikasikan setelah pembaruan indeks terakhir tidak dikenal indeks. Batas 24 jam membatasi celah ini.
- Untuk Go, waktu publikasi adalah saat mirror module publik pertama kali menyajikan versi itu. Tag lama yang belum pernah diminta siapa pun terlihat baru.
- Dependency git tidak tercakup: commit dari pagi ini tidak dilaporkan oleh aturan ini.

## Perlindungan yang sama di package manager

Scan baru melihat sebuah versi setelah versi itu tertulis di lockfile. Package manager bisa menolaknya saat resolusi. Pengaturan berikut diperiksa di dokumentasi resmi pada 2026-12-24:

| Tool | Pengaturan untuk 3 hari | Catatan |
| --- | --- | --- |
| [pnpm](https://pnpm.io/settings/dependency-resolution) | `minimumReleaseAge: 4320` di `pnpm-workspace.yaml` | Dalam menit; default yang terdokumentasi `1440` (satu hari). `minimumReleaseAgeExclude` berisi pengecualian |
| [npm](https://docs.npmjs.com/cli/v11/using-npm/config) | `min-release-age=3` di `.npmrc` | Dalam hari; default tidak diisi |
| [uv](https://docs.astral.sh/uv/reference/settings/) | `exclude-newer = "3 days"` di bawah `[tool.uv]` pada `pyproject.toml` | Juga menerima tanggal atau durasi ISO 8601. `exclude-newer-package` mengatur pengecualian |
| [Renovate](https://docs.renovatebot.com/key-concepts/minimum-release-age/) | `"minimumReleaseAge": "3 days"` di `renovate.json` | Update keamanan melewatinya |
