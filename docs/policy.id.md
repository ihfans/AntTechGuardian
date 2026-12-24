# Policy

[English](policy.md) | Bahasa Indonesia

Setelah scan mencocokkan paket dan memeriksa lockfile, policy menentukan temuan mana yang menggagalkannya. Aturannya bawaan; bagian kecil `policy` di `.antguard.yaml` menyesuaikannya.

## Aturan bawaan

| Aturan | Berlaku untuk | Akibat |
| --- | --- | --- |
| `block-malware` | Versi paket yang dilaporkan berbahaya oleh advisory | Gagal |
| `kev-block` | Kerentanan di katalog CISA Known Exploited Vulnerabilities | Gagal |
| `kev-ransomware` | Entri KEV yang diketahui dipakai ransomware | Gagal |
| `release-cooldown` | Versi yang dipublikasikan kurang dari `minimum_release_age` lalu (`AG-REL-001`, lihat [cooldown rilis](release-cooldown.id.md)) | Gagal; peringatan jika kena pengecualian darurat; diterima lewat pengecualian |
| `severity-threshold` | Semua temuan lain yang punya tingkat risiko, termasuk [integritas lockfile](cli.id.md#integritas-lockfile) dan [dependency confusion](cli.id.md#dependency-confusion) | Gagal mulai dari `policy.fail_severity` (default `high`), peringatan di bawahnya |
| `severity-unknown` | Temuan tanpa tingkat risiko, misalnya advisory tanpa vector CVSS | Gagal: data yang tidak ada bukan berarti risikonya rendah |

Beberapa aturan bisa berlaku untuk satu temuan; akibat yang terberat yang dipakai. `block-malware`, `kev-block`, `kev-ransomware`, dan `severity-unknown` tidak bisa dimatikan atau diberi pengecualian. Tingkat risiko dijelaskan di [model risiko](risk-model.md).

## Pengaturan

```yaml
# .antguard.yaml
policy:
  fail_severity: high                    # critical, high, medium, atau low
  exceptions:
    - rule: release-cooldown
      package: pkg:pypi/example@1.2.3    # satu versi persis
      reason: Memperbaiki gangguan, rilis sudah diperiksa manual
      expires: 2027-01-15                # atau waktu RFC 3339
```

- `fail_severity: medium` atau `low` membuat scan lebih ketat. `critical` mengubah temuan berisiko tinggi menjadi peringatan, kecuali untuk aturan di atas yang selalu gagal.
- Hanya `release-cooldown` yang menerima pengecualian. Pengecualian menyebut satu versi sebagai Package URL tanpa qualifier, jadi rilis berikutnya diperiksa lagi. Pengecualian berlaku untuk versi itu di semua file, dan hanya untuk cooldown: jika kemudian ada advisory yang melaporkan versi itu berbahaya atau rentan, temuan itu dinilai seperti biasa.
- `reason` dan `expires` wajib diisi. Tanggal berarti 00:00 UTC hari itu, dan pada hari itu pengecualian sudah tidak berlaku. Kedaluwarsa lebih dari 90 hari setelah scan tidak valid.
- Bagian ini hanya dibaca dari file konfigurasi, tidak dari variabel lingkungan.

Key yang tidak dikenal, nilai yang tidak dimengerti, atau bagian `policies` membuat policy tidak valid: scan berhenti sebelum mulai dengan kode exit `3` (`POLICY_INVALID`). Pengaturan yang tidak berpengaruh tidak pernah diabaikan diam-diam.

> **Siapa pun yang bisa mengubah `.antguard.yaml` bisa melonggarkan policy,** termasuk di pull request yang sedang di-scan. Laporan menampilkan ambang yang dipakai (`policy.fail_severity` di JSON) dan setiap pengecualian. Pastikan perubahan file itu ditinjau, misalnya dengan CODEOWNERS. Membaca policy dari base branch masih direncanakan.

## Hasil

Temuan yang diterima atau hanya menjadi peringatan tetap ada di laporan beserta buktinya. Setiap temuan menyebut putusannya, dan laporan teks diakhiri dengan salah satu status ini:

| Status di JSON | Arti | Kode exit |
| --- | --- | --- |
| `fail` | Setidaknya satu aturan gagal | `1`, atau `3` jika scan juga tidak lengkap |
| `incomplete` | Tidak ada aturan yang gagal, tetapi scan tidak lengkap. Ini bukan lolos | `3` |
| `warn` | Tidak ada aturan yang gagal; setidaknya satu temuan menjadi peringatan | `0` |
| `pass` | Tidak ada aturan yang gagal atau memberi peringatan | `0` |

`exit.reasons[]` berisi satu entri `POLICY_FAIL` per aturan yang gagal, dengan nama aturan di `message`. Temuan penyebabnya punya `policy.action` `fail` dan nama aturan itu di `policy.rules`.

Paket yang tidak bisa diperiksa, misalnya paket npm tanpa indeks rilis, bukan temuan. Paket itu ditampilkan sebagai tidak diperiksa dan tidak mengubah kode exit.

Kondisi berupa ekspresi, preset, dan policy organisasi belum tersedia. Rancangannya dicatat di [ADR-0026](adr/0026-built-in-policy.md).
