<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Konfigurasi

[English](configuration.md) | Bahasa Indonesia

`antguard` berjalan tanpa konfigurasi. Halaman ini menunjukkan pengaturan yang paling mungkin dibutuhkan. [Referensi](cli.id.md#konfigurasi) berisi tabel semua key beserta variabel lingkungan, flag, dan nilai bawaannya.

## Asal pengaturan

Pengaturan dibaca dari file bernama `.antguard.yaml`. Variabel lingkungan mengalahkan file, dan flag mengalahkan keduanya. File bernama `.antguard.yml` tidak dibaca, dan ada peringatan soal itu.

> **File itu dicari di direktori tempat `antguard` dijalankan, bukan di direktori yang di-scan.** `antguard scan ./shop` tidak memakai `shop/.antguard.yaml`; ada peringatan soal itu. Sebuah project tidak boleh menentukan sendiri cara ia di-scan. Jika Anda memercayai file itu, jalankan `cd shop && antguard scan`, atau sebut filenya: `antguard scan ./shop --config shop/.antguard.yaml`.

> **Perhatikan peringatan.** Key yang tidak dikenal tidak berpengaruh. `antguard` menyebutnya di standard error, beserta key yang mungkin Anda maksud, dan mencantumkannya di laporan JSON pada `config_warnings`:
>
> ```text
> Peringatan: /home/anda/shop/.antguard.yaml: key scope.exlude tidak dikenal dan diabaikan; mungkin maksud Anda scope.exclude?
> ```
>
> Kode exit tidak berubah. Hanya key tidak dikenal di `policy` yang merupakan error.

Daftar seperti `scope`, `policy`, atau `registries` hanya bisa diatur di file.

## Menerima file yang tidak bisa dibaca antguard

Manifest atau lockfile dengan format yang tidak didukung membuat scan berakhir dengan kode exit `3`. Jika file itu tidak perlu diperiksa, nyatakan untuk file yang satu itu:

```yaml
# .antguard.yaml
scope:
  acknowledge_unsupported:
    - path: .vscode/extensions.json
      reason: Rekomendasi editor, bukan dependency produk
      expires: 2027-03-15
```

`path` relatif terhadap direktori yang di-scan. `expires` paling jauh 90 hari ke depan; pada hari itu scan kembali berakhir dengan `3`, supaya ada yang meninjau keputusannya. Filenya tetap terlihat di laporan.

## Mengecualikan path

Untuk file yang sengaja rusak atau milik pihak lain:

```yaml
scope:
  exclude:
    - path: testdata/broken/      # direktori diakhiri garis miring
      reason: Lockfile rusak untuk test parser
      expires: 2027-03-15
```

Tidak ada yang dibaca di bawah path itu, jadi kerentanannya juga tidak dilaporkan. Pola seperti `*` tidak diperbolehkan. Pilih acknowledgement bila filenya hanya tidak didukung.

## Mengubah kapan scan gagal

```yaml
policy:
  fail_severity: medium           # critical, high (bawaan), medium, atau low
minimum_release_age: 7d           # bawaan 3d; 0 mematikan cooldown
```

`critical` adalah nilai yang paling longgar. Paket berbahaya, kerentanan yang dieksploitasi, dan temuan tanpa rating selalu menggagalkan scan. Pengecualian untuk satu versi tersedia untuk cooldown rilis dan dependency confusion, tidak untuk kerentanan; lihat [policy](policy.id.md#pengaturan). Cooldown membutuhkan [indeks rilis](release-cooldown.id.md#mengisi-indeks-rilis).

## Memakai registry privat

```yaml
registries:                       # paket hanya boleh berasal dari sini
  npm:
    - https://registry.npmjs.org
    - https://npm.example.com/repository/internal
public_mirrors:                   # menyajikan paket yang sama dengan registry publik
  pypi:
    - https://repo.example.com/api/pypi/pypi-public
internal_packages:                # tidak boleh berasal dari registry publik
  npm:
    - "@acme/*"
```

- `registries` menggantikan nilai bawaan, jadi cantumkan juga registry publik jika dipakai. Tanpa ini, paket dari registry sendiri dilaporkan oleh [pemeriksaan lockfile](cli.id.md#integritas-lockfile).
- `public_mirrors` hanya untuk salinan murni dari registry publik. Lihat [mirror publik](cli.id.md#mirror-publik).
- `internal_packages` mengaktifkan pemeriksaan [dependency confusion](cli.id.md#dependency-confusion).

Key-nya `npm`, `pypi`, dan `cargo`. URL memakai `https` dan tidak berisi kata sandi.

## Umur database dan mesin air-gapped

```yaml
db:
  max_age: 36h                    # menggantikan batas 24 jam dan 3 hari
  mode: online                    # atau airgapped, yang mewajibkan max_age
```

`max_age` yang lebih panjang berarti Anda lebih lambat tahu tentang paket berbahaya. Laporan menampilkan bahwa batasnya dilonggarkan. `max_age` 24 jam atau kurang tidak melonggarkan apa pun. Lihat [kesegaran](cli.id.md#kesegaran) dan [mode air-gapped](cli.id.md#mode-air-gapped). Dalam mode air-gapped, pesan tentang data yang tidak ada atau lama menyebut `antguard db import`, bukan `antguard db update`.

## Antarmuka

```yaml
lang: id                          # en atau id; bawaan: bahasa sistem
no_color: true
log_level: warn                   # error, warn, info, atau debug
ci: false
```

Pengaturan ini biasanya diberikan lewat flag atau variabel lingkungan, misalnya `ANTGUARD_LANG=id`.

## Variabel lingkungan

Setiap key di atas yang bukan daftar punya variabel: `ANTGUARD_` diikuti key dengan huruf besar, dengan `_` sebagai ganti titik, misalnya `ANTGUARD_DB_MAX_AGE` atau `ANTGUARD_MINIMUM_RELEASE_AGE`. Kecuali `policy.fail_severity`, yang hanya bisa diatur di file. `ANTGUARD_CONFIG` menyebut file konfigurasi. Pengaturan ya/tidak menerima `true`, `false`, `1`, dan `0`. Variabel dengan nama yang tidak dikenal tidak berpengaruh, dan sebuah peringatan menyebutnya.

Variabel yang bukan milik `antguard` juga berpengaruh:

| Variabel | Pengaruh |
| --- | --- |
| `CI` | `true`, `1`, `yes`, `y`, atau `on` mengaktifkan mode CI; `false` atau `0` mematikannya. Nilai lain diabaikan |
| `NO_COLOR` | Nilai apa pun mematikan warna. Begitu juga `TERM=dumb` |
| `LC_ALL`, `LC_MESSAGES`, `LANG` | Bahasa antarmuka bila tidak diatur |
| `XDG_CACHE_HOME` (Linux) | Direktori induk untuk direktori database bawaan, sebagai ganti `~/.cache` |
| `HTTPS_PROXY`, `NO_PROXY` | Proxy untuk `antguard db update`, lihat [perilaku jaringan](network.id.md#proxy-dan-sertifikat) |

## Error

Nilai yang tidak valid menghentikan proses dengan kode exit `2`, bagian `policy` yang tidak valid dengan `3`. Pesannya menyebut file dan key-nya. Jika nilainya berasal dari variabel lingkungan, yang disebut adalah variabelnya, bukan file, dan nilainya tidak ditampilkan:

```text
Error: konfigurasi tidak valid: /home/anda/shop/.antguard.yaml: minimum_release_age tidak valid: 3 tidak punya satuan (tulis 3d untuk hari)
Error: konfigurasi tidak valid: ANTGUARD_DB_MAX_AGE: db.max_age tidak valid: (nilai tidak ditampilkan) bukan durasi seperti 7d atau 36h
```

**Siapa pun yang bisa mengubah `.antguard.yaml` bisa menyembunyikan masalah.** Tinjau seperti kode.
