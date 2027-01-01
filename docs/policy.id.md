# Policy

[English](policy.md) | Bahasa Indonesia

Setelah scan mencocokkan paket dan memeriksa lockfile, policy menentukan temuan mana yang menggagalkannya. Aturannya bawaan; bagian kecil `policy` di `.antguard.yaml` menyesuaikannya.

## Aturan bawaan

| Aturan | Berlaku untuk | Akibat |
| --- | --- | --- |
| `block-malware` | Versi paket yang dilaporkan berbahaya oleh advisory, atau file paket yang hash-nya dicatat berbahaya oleh advisory dengan nama lain | Gagal |
| `kev-block` | Kerentanan di katalog CISA Known Exploited Vulnerabilities | Gagal |
| `kev-ransomware` | Entri KEV yang diketahui dipakai ransomware | Gagal |
| `release-cooldown` | Versi yang dipublikasikan kurang dari `minimum_release_age` lalu (`AG-REL-001`, lihat [cooldown rilis](release-cooldown.id.md)) | Gagal; peringatan jika kena pengecualian darurat; diterima lewat pengecualian |
| `severity-threshold` | Semua temuan lain yang punya tingkat risiko, termasuk [integritas lockfile](cli.id.md#integritas-lockfile), [dependency confusion](cli.id.md#dependency-confusion), dan [hardening CI](cli.id.md#hardening-ci) | Gagal mulai dari `policy.fail_severity` (default `high`), peringatan di bawahnya; temuan dependency confusion bisa diterima lewat pengecualian |
| `severity-unknown` | Temuan tanpa tingkat risiko, misalnya advisory tanpa vector CVSS yang juga tidak diberi rating oleh GitHub | Gagal: data yang tidak ada bukan berarti risikonya rendah |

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
    - rule: AG-DEPCONF-001
      package: pkg:npm/%40acme/tool@2.0.0
      reason: Paket kami sendiri, tidak sengaja dipublikasikan, sudah diperiksa manual
      expires: 2027-01-31
```

- `fail_severity: medium` atau `low` membuat scan lebih ketat. `critical` mengubah temuan berisiko tinggi menjadi peringatan, kecuali untuk aturan di atas yang selalu gagal.
- Hanya `release-cooldown`, `AG-DEPCONF-001`, dan `AG-DEPCONF-002` yang menerima pengecualian, dan setiap entri berlaku untuk salah satunya. Pengecualian menyebut satu versi sebagai Package URL tanpa qualifier, jadi rilis berikutnya diperiksa lagi. Pengecualian berlaku untuk versi itu di semua file, dan hanya untuk temuan aturannya: jika kemudian ada advisory yang melaporkan versi itu berbahaya atau rentan, temuan itu dinilai seperti biasa.
- Paketnya harus berupa nama yang valid dengan versi yang valid, bukan scope, prefix, atau rentang. `release-cooldown` menerima paket npm, PyPI, crates.io, dan Go; aturan [dependency confusion](cli.id.md#dependency-confusion) menerima paket npm, PyPI, dan crates.io. Entri yang tidak mungkin berlaku membuat policy tidak valid. Ejaan PyPI yang setara dianggap sama: `Acme_Utils@1.0-RC1` adalah `acme-utils@1.0rc1`. Versi Go ditulis seperti di `go.mod`, dengan `v`.
- Untuk aturan dependency confusion, requirement yang tidak di-pin tidak bisa diberi pengecualian; pin dulu versinya. Entri yang tercantum sebagai "Registry tidak diketahui" bukan temuan, dan tidak ada pengecualian yang menyembunyikannya. Putusan temuan yang diterima menyebut `severity-threshold`, yaitu aturan yang seharusnya menilainya.
- Pengecualian yang kedaluwarsa tidak menerima apa pun, dan yang tidak cocok dengan temuan mana pun ditampilkan sebagai tidak dibutuhkan. Periksa ejaan dan versinya jika seharusnya berlaku: nama npm membedakan huruf besar dan kecil, nama crate membedakan `_` dan `-`, dan `1.0` bukan `1.0.0`.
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

Kondisi berupa ekspresi, preset, dan policy organisasi belum tersedia. Rancangannya dicatat di [ADR-0026](adr/0026-built-in-policy.md) dan [ADR-0032](adr/0032-dependency-confusion-exceptions.md).
