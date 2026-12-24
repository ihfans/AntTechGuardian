# Pemberitahuan atribusi

[English](attribution.md) | Bahasa Indonesia

AntTechGuardian berlisensi AGPL-3.0-or-later dengan
[ketentuan tambahan](../LICENSE-ADDITIONAL-TERMS.md) (draf, menunggu
review hukum). Ketentuan itu mewajibkan setiap permukaan output memuat
pemberitahuan atribusi `by:sumberdev` yang menaut ke
`https://sumberdev.com`. Teks badge dan tautannya tetap: tidak pernah
diterjemahkan, dipendekkan, diubah gayanya, atau disembunyikan.

## Tempat atribusi muncul saat ini

| Permukaan | Bentuk | Status |
| --- | --- | --- |
| `antguard version` (teks) | Baris terakhir: `by:sumberdev · https://sumberdev.com`, di semua bahasa, juga dengan `--quiet` | Tersedia |
| `antguard --version` | Sama dengan bentuk teks di atas | Tersedia |
| `antguard version --output json` | Objek `attribution`: `{"organization": "sumberdev", "url": "https://sumberdev.com", "text": "by:sumberdev"}` | Tersedia |
| Ringkasan scan di terminal (`antguard scan`) | Baris yang sama di akhir ringkasan (disembunyikan dengan `--quiet`) | Tersedia |
| Laporan HTML, dashboard web | Badge yang bisa diklik, lihat di bawah | Belum ada |
| Markdown, komentar pull request | `<sub>Dipindai oleh AntTechGuardian · [by:sumberdev](https://sumberdev.com)</sub>` (awalan diterjemahkan, dalam bahasa Inggris `Scanned by AntTechGuardian`) | Helper tersedia, laporan Markdown belum ada |
| JSON, SARIF, SBOM, API | Metadata alat dengan organisasi `sumberdev` dan URL-nya | Tersedia di `antguard version --output json` dan `antguard scan --output json` (`attribution`, serta `tool.organization` dan `tool.url`); SARIF, SBOM, dan API belum ada |

Contoh:

```text
$ antguard version --lang id
AntTechGuardian
  Versi    : 0.0.0-dev
  Versi Go : go1.27.5
  Platform : darwin/arm64

by:sumberdev · https://sumberdev.com
```

## Badge HTML

Permukaan HTML menyematkan anchor persis berikut:

```html
<a href="https://sumberdev.com" target="_blank" rel="noopener"
   class="sumberdev-badge" aria-label="by sumberdev">by:sumberdev</a>
```

Badge SVG mandiri ada di [`assets/badge/`](../assets/badge/):
`by-sumberdev-light.svg` untuk latar terang dan `by-sumberdev-dark.svg`
untuk latar gelap. Badge tidak memakai font, gambar, atau tautan eksternal,
memiliki `role="img"` dan `<title>`, dan kontras teks terhadap latarnya
memenuhi WCAG AA (minimal 4.5:1). Test menghitung rasio kontras dari warna
di file SVG.

## Untuk kontributor

Semua permukaan mengambil pemberitahuan dari paket
`internal/reporting/attribution`, bukan menulis teksnya sendiri:

- `attribution.Terminal()` mengembalikan baris terminal.
- `attribution.HTML()` mengembalikan anchor sebagai `template.HTML`.
- `attribution.Markdown(localizer)` mengembalikan pemberitahuan Markdown
  dalam bahasa antarmuka (key katalog `attribution_markdown_prefix` di
  `locales/<lang>/attribution.toml`).
- `attribution.Meta()` mengembalikan struct untuk disematkan di output
  mesin dengan nama field `attribution`.

Setiap permukaan output baru wajib punya test bahwa pemberitahuan ada.
Helper `attribution.InTerminal`, `attribution.InHTML`,
`attribution.InMarkdown`, dan `Metadata.Valid` membuat pengecekan itu
cukup satu baris.
