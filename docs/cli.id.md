# Referensi baris perintah antguard

[English](cli.md) | Bahasa Indonesia

> AntTechGuardian masih pra-alfa. Halaman ini menjelaskan perilaku yang
> sudah tersedia: flag global, konfigurasi, exit code, bahasa,
> warna, auto-complete shell, penemuan file project dengan `antguard scan`,
> dan database kerentanan lokal (`antguard db`). Hanya ekosistem di
> [format yang didukung](#format-yang-didukung) yang di-parse.
>
> Baru mulai? Baca dulu [mulai memakai antguard](getting-started.id.md),
> [pemakaian di CI](ci.id.md), [kode exit](exit-codes.id.md), dan
> [konfigurasi](configuration.id.md). Halaman ini adalah referensinya.

## Perintah

| Perintah | Fungsi |
| --- | --- |
| `antguard scan [path]` | Menemukan manifest dan lockfile project lalu melaporkan cakupannya, fail-closed. Lihat [antguard scan](#antguard-scan). |
| `antguard explain <id> [path]` | Menjelaskan kaitan suatu advisory, temuan, atau aturan dengan project. Lihat [antguard explain](#antguard-explain). |
| `antguard why <paket> [path]` | Menampilkan kenapa suatu paket ada di project. Lihat [antguard why](#antguard-why). |
| `antguard version` | Menampilkan versi, commit, tanggal build, versi Go, dan platform. Bentuk teks selalu diakhiri baris atribusi `by:sumberdev · https://sumberdev.com`, termasuk dengan `--quiet`. `--output json` mencetak objek JSON yang stabil, termasuk objek `attribution` (`organization`, `url`, `text`) ([skema](../api/version.v1.schema.json)). `antguard --version` sama dengan bentuk teks. Lihat [atribusi](attribution.id.md). |
| `antguard db update --source osv-direct --ecosystem <nama>...` | Mengunduh advisory OSV ke database kerentanan lokal. Lihat [database kerentanan](#database-kerentanan). |
| `antguard db update --source ghsa` | Mengunduh advisory yang sudah ditinjau GitHub, untuk semua ekosistem. `--source ghsa-malware` membaca advisory paket berbahaya terbaru dari GitHub. Lihat [GitHub Advisory Database](#github-advisory-database). |
| `antguard db update --source cisa-kev` | Mengunduh katalog CISA Known Exploited Vulnerabilities ke database lokal dan mencetak berapa CVE KEV yang terpetakan ke advisory. Lihat [CISA KEV](#cisa-kev). |
| `antguard db update --source release-index` | Membangun indeks versi Go, PyPI, dan crates.io yang baru dipublikasikan, yang dibaca cooldown rilis secara offline. Lihat [Indeks rilis](#indeks-rilis). |
| `antguard db status` | Menampilkan lokasi, ukuran, jumlah advisory, kesegaran sumber, katalog KEV yang tersimpan beserta cakupan pemetaannya, dan lisensi data dari database lokal, lalu menerapkan [aturan kesegaran](#kesegaran). Offline. |
| `antguard completion bash\|zsh\|fish\|powershell` | Mencetak skrip auto-complete shell. `--no-descriptions` menghilangkan deskripsi. |
| `antguard help [perintah]` | Menampilkan bantuan perintah apa pun (sama dengan `--help`). |

Menjalankan `antguard` tanpa perintah mencetak cara penggunaan ke stderr
dan keluar dengan kode `2`.

## antguard scan

```bash
antguard scan [path] [--output text|json] [--allow-partial] [--db-path <file>]
```

Menjelajahi direktori project (default: direktori saat ini), menemukan
manifest dan lockfile-nya, lalu menyerahkannya ke adapter ekosistem.

`scan` mem-parse [format yang didukung](#format-yang-didukung),
melaporkan manifest atau lockfile lain yang dikenalinya sebagai
`unsupported` (kode exit `3`), lalu mencocokkan paket dengan database
kerentanan lokal (lihat [pencocokan kerentanan](#pencocokan-kerentanan)).

### Pencocokan kerentanan

Setiap paket yang versinya diketahui (dari lockfile atau pin persis)
dicocokkan dengan advisory di database lokal, yang diisi dengan
`antguard db update --source osv-direct --ecosystem <nama>`. `--db-path`
memilih file database lain. Scan tidak pernah memakai jaringan.

- **Pemilihan.** Advisory berlaku jika salah satu entri terdampaknya
  menyebut ekosistem dan nama paket itu. Nama Python dibandingkan dalam
  bentuk normalnya (`Django` dan `django` adalah paket yang sama), dan
  repository [GitHub Actions](#github-actions) tanpa membedakan huruf besar;
  ekosistem lain membandingkan nama persis. Advisory yang ditarik
  (withdrawn) diabaikan.
- **Versi.** Versi terpasang dievaluasi terhadap range dan daftar versi
  yang dipublikasikan dengan aturan versi ekosistemnya sendiri. Bila range
  tidak punya akhir dan GitHub menyebutkannya di samping range (`< 3.0.0`),
  batas itu dipakai, kecuali untuk paket berbahaya; `antguard explain`
  menunjukkan di mana
  ([ADR-0039](adr/0039-upper-bound-outside-the-range.md)).
- **Alias.** Record yang menjelaskan kerentanan yang sama (misalnya
  `PYSEC-...`, `GHSA-...`, dan `CVE-...`) digabung menjadi satu temuan per
  paket dan file, dinamai dengan record kanonik, dengan ID lain sebagai
  alias. Setiap temuan punya `id` stabil yang tidak bergantung pada nomor
  baris.
- **Bukti.** Setiap temuan mencantumkan alasannya: identitas paket yang
  cocok, range terdampak yang memuat versi terpasang, sumber advisory dan
  kapan diambil, asal versi, dan jalur dependency. Confidence diberikan per
  dimensi; reachability dan remediation saat ini `not_available`.
- **Fail-closed.** Scan keluar dengan `3` jika database tidak ada
  (`DB_MISSING`), tidak punya data untuk ekosistem yang dipakai project
  (`DB_MISSING` menyebut ekosistemnya), sumber yang dipakai basi di CI atau
  mode air-gapped (`DB_STALE`; mode interaktif hanya memberi peringatan,
  lihat [kesegaran](#kesegaran)), dan jika advisory tidak bisa dievaluasi
  untuk versi terpasang sementara tidak ada record lain untuk kerentanan
  yang sama yang menyatakannya terdampak (`MATCH_INCOMPLETE`), misalnya
  range yang hanya berupa commit git. Hanya sumber untuk ekosistem yang
  dipakai project yang dinilai.
- **Range git.** Jika advisory menyebut rilis yang terdampak dan juga range
  commit git, rilis yang memutuskan. Commit-nya tidak dievaluasi, dan laporan
  mengatakannya: satu baris berisi jumlah advisory seperti itu, daftarnya
  dengan `--verbose` dan di `git_ranges_set_aside` pada laporan JSON. Jika
  range rilisnya tidak bisa dibaca, advisory itu tetap tidak bisa diputuskan.
- **Build lokal paket Python.** Advisory yang menyebut sebuah rilis sebagai
  versi terakhir yang terdampak, atau mencantumkannya dalam daftar, juga
  berlaku untuk build lokalnya: dengan `2.6.0`, `torch 2.6.0+cu124`
  terdampak. Buktinya menyebut rilis itu
  ([ADR-0072](adr/0072-local-builds-of-python-releases.md)).
- **Risiko.** Setiap temuan mendapat level risiko (`critical`, `high`,
  `medium`, `low`, `informational`, `unknown`) dari aturan
  [`risk-model/v0`](risk-model.md) (dalam bahasa Inggris): rating CVSS
  paling parah dari record advisory-nya (dihitung dari vector yang
  dipublikasikan; untuk record tanpa vector, rating yang dinyatakan GitHub
  dengan kata), dinaikkan ke `critical` untuk paket berbahaya, minimal
  `high` untuk kerentanan di katalog CISA KEV, dan `critical` bila dipakai
  kampanye ransomware. Tanpa katalog KEV di database, temuan mencatat
  bahwa KEV tidak bisa dicek. Temuan diurutkan dari yang paling mendesak.
- **Ekosistem yang tidak dicocokkan.** Referensi image container tidak punya
  sumber advisory. Paket ini dicantumkan di `not_matched`; paket itu tidak
  membutuhkan data di database, dan scan tidak menyatakan apa pun soal
  keamanannya.
- **Temuan.** [Policy](policy.id.md) menentukan temuan mana yang
  menggagalkan scan dengan kode exit `1` (`POLICY_FAIL`, satu alasan per
  aturan yang gagal): paket berbahaya, entri KEV, risiko tinggi dan
  kritis, serta temuan tanpa severity. Risiko sedang ke bawah menjadi
  peringatan.
- **Versi tidak diketahui.** Dependency yang versinya tidak ditentukan oleh
  file (range di manifest tanpa lockfile, sumber git atau URL) tidak
  dicocokkan. Yang punya advisory dicantumkan di `not_checked`. Begitu juga
  GitHub Actions yang di-pin ke commit atau ke nama yang bisa dipindah. Ini
  tidak mengubah exit code.
- **Paket dari sumber lain.** Advisory membahas paket di registry publik.
  Bila lockfile atau file requirements mengambil paket dari git, registry
  lain, atau path, versi yang terdampak tetap menjadi temuan, dengan
  confidence lebih rendah dan sumbernya di bukti. Versi di luar range
  terdampak tidak membuktikan apa pun untuk paket seperti ini, jadi
  advisory-nya dicantumkan di `not_checked` beserta sumbernya; exit code
  tidak berubah. Mirror publik yang dikenal dianggap registry publik
  ([ADR-0040](adr/0040-packages-from-other-sources.md)). Deklarasikan mirror
  milikmu sendiri di [`public_mirrors`](#mirror-publik).
- Tidak ada temuan bukan bukti bahwa paket aman: hanya advisory yang
  diketahui dan sudah dipublikasikan yang dicocokkan.
- Scan tanpa paket sama sekali tidak membuka database.

### Saran upgrade

Untuk setiap paket dengan temuan kerentanan atau malware, `scan` dan
`explain` menyebut versi tujuan upgrade, atau alasan mengapa tidak bisa.
Saran ini tidak pernah mengubah exit code. Alasan di balik aturannya ada di
[ADR-0042](adr/0042-upgrade-suggestions.md).

**Versinya.** Hanya versi perbaikan yang dipublikasikan advisory yang
dipertimbangkan; versi lain tidak pernah disebut. Versi aman minimum adalah
yang terendah di atas versi terpasang dan tidak terdampak advisory mana pun
di database, termasuk advisory yang tidak menyangkut versi terpasang, serta
tidak tercatat hilang atau ditarik (yanked) di indeks rilis. Versi yang
disarankan juga harus lolos [cooldown rilis](#cooldown-rilis):

| `status` | Arti |
| --- | --- |
| `recommended` | Tidak ada advisory yang berdampak pada versi ini, dan umurnya melewati `minimum_release_age`. |
| `age_unknown` | Tidak ada advisory yang berdampak, tetapi umurnya **tidak diperiksa**, misalnya karena database tidak punya indeks rilis untuk ekosistem itu (npm tidak punya) atau cooldown dimatikan. |
| `waiting` | Semua versi yang bisa dipakai masih terlalu baru. `available_after` menyebut kapan yang pertama cukup umur. |
| `no_fix` | Tidak ada versi perbaikan di atas versi terpasang yang dipublikasikan. Advisory yang hanya menyebut versi terdampak terakhir termasuk di sini. |
| `commits_only` | Hanya commit perbaikan yang dipublikasikan, bukan versi. |
| `none_usable` | Semua versi perbaikan ditolak; alasannya dicantumkan. |
| `advisory_data_incomplete` | Database tidak punya advisory ekosistem itu, jadi versi apa pun tidak bisa dinilai. |
| `other_source` | File itu mengambil paket dari git, path lokal, atau sumber yang tidak bisa dibaca. Nomor versinya tidak menunjukkan apakah perbaikannya sudah ada. |
| `undecided` | Versi paket ini tidak bisa diurutkan. |
| `malicious` | Versi terpasang berbahaya. Ikuti [panduannya](#paket-berbahaya); upgrade tidak membatalkan yang sudah dilakukannya. |

Versi yang tidak bisa dievaluasi terhadap suatu advisory juga ditolak, karena
scan atas versi itu akan berakhir dengan exit code `3`.

**Perintahnya.** Dijalankan di shell dari direktori lockfile, dan mencegah
install script paket berjalan bila package manager punya opsinya:

| File | Perintah |
| --- | --- |
| `package-lock.json`, `npm-shrinkwrap.json` | `npm install X@V --ignore-scripts` |
| `pnpm-lock.yaml` | `pnpm update [--recursive] X@V --ignore-scripts` |
| `yarn.lock` (Yarn 1) | `yarn upgrade X@V --ignore-scripts` |
| `yarn.lock` (Yarn 2 ke atas) | `yarn up X@V --mode=skip-build` |
| `bun.lock` | `bun add X@V --ignore-scripts` |
| `package.json` tanpa lockfile | `npm pkg set "dependencies.X=V"`, apa pun package manager project itu |
| File requirements | `pip install --only-binary :all: X==V`; ubah juga pin di filenya |
| `poetry.lock` | `poetry add X==V --lock [--group G]` |
| `uv.lock` | `uv lock --upgrade-package X==V --no-build` |
| `Pipfile.lock` | `pipenv upgrade X==V [--dev]` |
| `go.mod` | `go get X@V` |
| `Cargo.lock` | `cargo update X@LAMA --precise V` |

- Perintah untuk `package.json` hanya mengubah versi di sana dan tidak
  memasang apa pun. Tidak ada perintah bila `devEngines` membuat npm menolak
  berjalan, atau bila sebuah override meminta versi lain (`overridden`). Lihat
  [ADR-0073](adr/0073-upgrade-command-without-a-lockfile.md).
- Perintah untuk Poetry, uv, Pipenv, dan Cargo hanya mengubah file. Build
  atau instalasi sesudahnya tetap menjalankan build script paket.
- Poetry dan Pipenv tidak punya opsi untuk mencegah build script paket tanpa
  wheel berjalan saat keduanya membaca dependency paket itu.
- Tergantung package manager, perintah menulis versi persis ke manifest atau
  mempertahankan rentangnya. Tinjau perubahannya sebelum di-commit.
- Tidak ada perintah bila hasilnya bisa berbeda dari yang dimaksud: paket
  transitif (yang disebut adalah dependency langsung pembawanya), paket yang
  tidak dideklarasikan manifest di sebelah lockfile atau dideklarasikan
  dalam bentuk khusus, beberapa versi dalam satu lockfile, modul Go yang
  diganti, GitHub Actions, PDM, serta nama atau versi dengan karakter yang
  bisa dibaca lain oleh shell atau package manager.

- Paket yang sama bisa menjadi dependency langsung di satu file dan transitif
  di file lain. Setiap file mendapat sarannya sendiri, dan perintahnya
  mengikuti `relationship` di file itu.
- Setiap file juga dinilai sendiri bila satu file mengambil paket itu dari
  registry publik dan file lain dari registry privat. Indeks rilis hanya
  menggambarkan registry publik, jadi untuk file kedua umur dan keberadaan
  versinya tidak diperiksa (`other_registry`).

**Apakah versinya ada** diperiksa dengan indeks rilis di database, tidak
pernah lewat jaringan (`checks.exists`):

- crates.io: indeksnya memuat semua versi. Versi yang tidak tercantum tidak
  disarankan (`not_listed`).
- Go dan PyPI: indeksnya hanya memuat rilis terbaru. Versi yang tercantum
  memang ada; untuk versi lain, laporan menyebut hal ini tidak diperiksa.
- npm dan ekosistem lain tidak punya indeks: tidak diperiksa.

`exists_as_of` menunjukkan seberapa lama pengetahuan itu.

**Apakah versinya sudah ditarik penerbitnya (yanked)** diperiksa dengan cara
yang sama (`checks.yanked`):

- crates.io: versi yang sudah ditarik saat indeks dibuat tidak disarankan
  (`rejected_versions[].reason` berisi `yanked`). Versi yang ditarik setelah
  `exists_as_of` tidak diketahui.
- Ekosistem lain: `not_checked`, dengan alasannya di `yanked_reason`. Begitu
  juga indeks crates.io yang ditulis antguard versi lama (`not_recorded`),
  sampai `db update` membaca dump berikutnya.

**Tidak diperiksa:** provenance versi itu dan kompatibilitasnya dengan
project. Uji upgrade ini lalu scan ulang.

### Paket berbahaya

Untuk setiap paket berbahaya (`MAL-...`) laporan memuat panduan:

- sejak kapan versinya ada di lockfile yang di-commit, dibaca dari riwayat
  git tanpa menjalankan git, atau "tidak diketahui" beserta alasannya
  (shallow clone, file belum di-commit, batas tercapai). Riwayat linked
  worktree atau submodule dibaca bila direktori git-nya menunjuk balik ke sana
  ([ADR-0049](adr/0049-worktrees-and-submodules.md));
- lingkungan yang mungkin terdampak;
- jenis secret yang perlu diganti, disimpulkan dari teks advisory, atau
  daftar yang diberi label umum bila teksnya tidak menyebutkannya;
- salinan terpasang paket npm atau PyPI di `node_modules`, `site-packages`,
  dan direktori serupa di bawah target scan, beserta versinya, dan apa yang
  tidak diperiksa;
- apakah hash di lockfile adalah hash file paket berbahaya itu, bila advisory
  mencatatnya;
- file di target scan yang cocok dengan hash, path, atau nama workflow yang
  tercatat di advisory atau di laporan publik yang dikutip. Tidak ada yang
  cocok bukan bukti aman.

**File yang sama dengan nama lain.** Hash di lockfile juga dibandingkan dengan
semua file paket yang dicatat berbahaya oleh advisory di database, apa pun nama
paketnya. Bila sebuah paket memuat hash file seperti itu dan advisory-nya
tentang paket dengan nama lain, paket itu berbahaya: scan gagal dengan exit
code `1` (aturan `block-malware`). Temuannya menyebut advisory dan file yang
tercatat. Bila namanya sama, kecocokan itu hanya informasi: versi yang
tercantum sudah menjadi temuan, dan versi yang tidak tercantum di advisory
ditampilkan supaya kamu memeriksanya.

- Yang dibandingkan adalah sha512, sha256, sha1, dan md5, masing-masing hanya
  dengan jenis yang sama, dari npm, PyPI, dan ekosistem lain yang lockfile-nya
  mencatat hash file yang dipublikasikan. Termasuk file yang dideklarasikan
  tanpa versi yang diketahui, misalnya URL dengan hash di file requirements.
- Yang tidak dibandingkan: checksum Yarn 2 ke atas (dari arsip hasil
  konversi), hash modul Go, image container, dan GitHub Actions. Baris
  "Hash paket" dan field `package_hashes` menghitung paket lain tanpa hash
  yang bisa dibandingkan.
- Tidak ada yang cocok bukan bukti aman: sekitar 3 dari 100 advisory paket
  berbahaya mencatat hash, dan satu byte yang berubah menghasilkan hash lain.
  Advisory yang sudah ditarik tidak dihitung.

Lihat [ADR-0071](adr/0071-package-hashes-across-names.md) (bahasa Inggris).

Panduan ini hanya informasi: tidak menambah temuan dan tidak pernah mengubah
exit code. Scan menampilkan 5 paket pertama secara ringkas; `antguard explain
MAL-...` menampilkan semuanya, juga ketika paketnya sudah tidak ada di
project. Langkah penanganannya ada di
[menangani paket berbahaya](incident-response.id.md), batasannya di
[ADR-0028](adr/0028-compromise-guidance.md) dan
[ADR-0066](adr/0066-installed-copies-and-package-hashes.md).

Scan yang tidak menemukan paket berbahaya di manifest dan lockfile tidak
melihat paket yang terpasang. Setelah menghapusnya dari lockfile, jalankan
`antguard explain MAL-...` untuk melihat apakah masih ada salinannya.

### Cooldown rilis

Versi paket yang dipublikasikan kurang dari `minimum_release_age` lalu
(default `3d`) adalah temuan aturan `AG-REL-001` dan menggagalkan scan dengan
exit code `1` (`POLICY_FAIL`). Waktu publikasi berasal dari
[indeks rilis](#indeks-rilis) lokal; scan tidak bertanya ke registry,
kecuali `--registry-lookup` mengizinkannya [bertanya tentang paket npm](release-cooldown.id.md#npm). Versi
yang umurnya tidak diketahui, misalnya karena ekosistemnya belum punya indeks
rilis, ditampilkan sebagai tidak diperiksa oleh cooldown; ini tidak mengubah
exit code dan bukan berarti lolos. Indeks rilis yang lebih tua dari 24 jam
menggagalkan scan di CI dan mode air-gapped (`DB_STALE`). Di laporan
JSON, temuannya ada di `findings` dan sisanya di objek `release_cooldown`. Lihat
[cooldown rilis](release-cooldown.id.md) untuk semua hasil, pengecualian
darurat beserta keterbatasannya saat ini, dan pengaturan setara di package
manager.

### Integritas lockfile

`scan` juga memeriksa apa yang dicatat lockfile tentang sumber dan hash
setiap paket, untuk menemukan lockfile yang diubah supaya memasang sesuatu
yang lain dengan nama yang sudah dikenal. Pemeriksaan ini hanya membaca
file.

| Aturan | Temuan | Level |
| --- | --- | --- |
| `AG-LOCK-001` | diunduh dari host yang bukan registry terkonfigurasi, atau dari sumber yang tidak bisa dibaca dengan pasti | tinggi |
| `AG-LOCK-002` | dipasang dari repositori version control | sedang jika ada commit, selain itu tinggi |
| `AG-LOCK-003` | diambil tanpa enkripsi (`http://`, `git://`) atau tanpa memverifikasi server (`--trusted-host`, `verify_ssl: false`) | tinggi |
| `AG-LOCK-004` | tidak ada hash yang bisa dipakai, padahal formatnya mencatat hash; satu temuan untuk satu file jika sebagian besar entrinya begitu | sedang |
| `AG-LOCK-005` | file itu, file pengaturan npm, pnpm, Yarn, atau Bun, atau tabel uv, Poetry, PDM, Pixi, Hatch, atau Rye menyebut registry yang tidak dikonfigurasi | sedang; tinggi jika registry sudah dikonfigurasi |
| `AG-LOCK-006` | URL atau nama file milik paket atau versi lain, atau sebuah paket dipasang dengan nama yang menurut deklarasi merujuk ke paket lain | kritis |

- **File.** `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
  `pnpm-lock.yaml`, `bun.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`,
  `Pipfile.lock`, `pixi.lock`, file requirements, dan `Cargo.lock`.
- **Registry.** Registry publik diizinkan secara bawaan. Cantumkan registry
  milikmu di `registries` (lihat [konfigurasi](#konfigurasi)). Daftar itu
  menggantikan nilai bawaan ekosistem tersebut. `https://pypi.python.org`,
  alamat lama PyPI, dianggap sama dengan `https://pypi.org`.
- **File pengaturan npm, pnpm, Yarn, dan Bun.** File ini tidak pernah membuat
  sebuah registry dipercaya: siapa pun yang bisa mengubah lockfile juga bisa
  mengubahnya. File ini hanya dibaca untuk melaporkan registry yang disebutnya
  dan tidak dikonfigurasi di antguard. Laporannya hanya menampilkan skema dan
  host dari URL dan tidak ada isi lain dari file itu, karena bisa memuat
  kredensial. File yang tidak bisa dibaca dicantumkan sebagai tidak bisa
  diperiksa, begitu juga URL dengan variabel lingkungan, yang tidak diisi oleh
  antguard. Sebuah file hanya berlaku untuk lockfile milik package manager yang
  membacanya:

  | File | Lockfile | Pengaturan |
  |---|---|---|
  | `.npmrc` di sebelah lockfile, untuk Yarn 1 juga di direktori induk | npm, pnpm, Yarn 1, Bun | `registry`, `@scope:registry` |
  | `bunfig.toml` di sebelah lockfile | Bun | `registry` dan `scopes` di bawah `[install]` |
  | `.yarnrc` di sebelah lockfile atau di direktori induk | Yarn 1 | `registry`, `"@scope:registry"`, `--registry`, `--<perintah>.registry` |
  | `.yarnrc.yml` di sebelah lockfile atau di direktori induk | Yarn 2 ke atas | `npmRegistryServer`, juga di bawah `npmScopes` |
  | `pnpm-workspace.yaml` di sebelah lockfile atau di direktori induk terdekat, dan file yang disertakannya | pnpm | `registry`, `registries`, `namedRegistries` |
  | `.npmrc` di sebelah `pnpm-workspace.yaml` itu | pnpm | `registry`, `@scope:registry` |

  `package.json` tanpa lockfile tidak menunjukkan package manager-nya. Jika
  file itu mendeklarasikan versi persis, semua file di atas berlaku, dan "di
  sebelah lockfile" berarti di sebelah `package.json` atau di root workspace
  yang mencantumkannya. Jika dua file menyebut registry yang berbeda,
  keduanya dilaporkan. Hanya file di dalam direktori yang dipindai yang dibaca:
  jika direktori induk di atasnya mengarahkan scope privat ke registry lain,
  pindai dari sana, atau cantumkan scope itu di `internal_packages`.
- **Indeks tool Python.** Hal yang sama berlaku untuk indeks paket di
  `[[tool.uv.index]]` dan opsi lama uv, `[[tool.poetry.source]]`,
  `[[tool.pdm.source]]`, `[tool.pixi.pypi-options]`, `[[tool.rye.sources]]`,
  variabel yang diatur
  Hatch untuk pip dan uv (`PIP_INDEX_URL`, `UV_INDEX`, dan sejenisnya), serta
  di `uv.toml`, `pixi.toml`, dan `hatch.toml`. Proyek yang mengambil wheel
  dari `https://download.pytorch.org` mendapat temuan sedang sampai alamat itu
  dicantumkan di `registries`.
- **Alias.** npm, pnpm, Yarn, dan Bun bisa memasang paket dengan nama lain.
  File `package.json` milik project menentukan apakah itu disengaja:
  specifier `npm:`, `overrides`, `resolutions`, dan catalog, untuk pnpm juga
  yang ada di `pnpm-workspace.yaml` dan file yang disertakannya. Lockfile yang
  mengatakan hal lain adalah temuan. Alias yang hanya terlihat di lockfile,
  biasanya karena dideklarasikan paket yang sudah terbit
  (`string-width-cjs`), dicantumkan sebagai tidak bisa diperiksa, beserta
  nama dan paket di baliknya (lima pertama per file; `--verbose` menampilkan
  sampai 100).
- **Hash yang hilang.** Satu entri tanpa hash adalah ciri lockfile yang
  dimanipulasi, jadi menjadi temuan tersendiri. Jika lebih dari separuh
  entri sebuah file tidak punya hash, file itu memang ditulis begitu:
  hasilnya satu temuan dengan jumlah paket dan paling banyak lima contoh.
  Buat ulang lockfile untuk memperbaikinya.
- **Tidak bisa diperiksa.** Sebagian format tidak mencatat sumber (pnpm,
  Yarn 2 ke atas, Bun dan poetry untuk registry bawaan) atau hash. Entri
  seperti itu dihitung di bagian "Tidak bisa diperiksa" (`not_checked` di
  JSON) beserta alasannya. Itu bukan berarti lolos, dan tidak mengubah exit
  code.
- **Exit code.** [Policy](policy.id.md) menilai temuan ini menurut
  tingkatnya: tinggi dan kritis menggagalkan scan dengan `1`
  (`POLICY_FAIL`), sedangkan yang sedang, misalnya dependency git yang
  di-pin ke commit, menjadi peringatan.
- **Laporan.** Di laporan JSON, temuannya ada di `findings` dengan `check`
  `lockfile_integrity`; objek dengan nama itu memuat `records` dan
  `not_checked`. Kredensial, query string, dan fragment
  dari URL tidak pernah ditampilkan.

`antguard explain AG-LOCK-006` menampilkan satu aturan beserta temuannya.

Lihat [ADR-0023](adr/0023-lockfile-integrity.md) untuk apa yang dicatat
setiap format dan apa yang tidak bisa dideteksi aturan ini,
[ADR-0053](adr/0053-packages-under-another-name.md) untuk alias, dan
[ADR-0054](adr/0054-package-manager-registries-and-missing-hashes.md) untuk
file konfigurasi dan hash yang hilang.

### Dependency confusion

Deklarasikan nama paket yang hanya ada di registry privatmu, lalu `scan`
melaporkan jika sebuah file mengambil salah satunya dari registry publik,
tempat siapa pun bisa memublikasikan nama itu:

```yaml
# .antguard.yaml
internal_packages:
  npm: ["@acme", "acme-*"] # scope, prefix
  pypi: [acme-utils] # satu nama; juga cocok dengan Acme_Utils
registries:
  npm:
    - https://registry.npmjs.org
    - https://npm.example.com/repository/internal
```

| Aturan | Temuan | Level |
| --- | --- | --- |
| `AG-DEPCONF-001` | paket internal diambil dari registry publik | tinggi |
| `AG-DEPCONF-002` | registry publik ikut dicari bersama registry lain, misalnya dengan `--extra-index-url` | tinggi |

- **Pola.** Satu nama, prefix yang diakhiri pemisah dan `*`, atau scope untuk
  npm. Pola yang terlalu luas (`*`, `acme*`) atau bukan nama yang valid
  adalah error konfigurasi. Beri tanda kutip pada nilai yang diawali `@`.
  Pola yang tidak cocok dengan paket mana pun dicantumkan di laporan: periksa
  ejaannya.
- **Jangan mendeklarasikan** nama yang kamu publikasikan sendiri secara
  publik, termasuk paket privat di npmjs.com.
- **Tidak diketahui.** pnpm, Yarn 2 ke atas, Bun, dan poetry tidak mencatat
  registry bawaan, dan registry yang tidak ada di `registries` tidak bisa
  dinilai. Entri seperti itu dicantumkan sebagai "Registry tidak diketahui"
  (`not_checked` di JSON). Itu bukan berarti lolos, dan tidak mengubah exit
  code.
- **Tanpa lockfile.** `Cargo.toml` mengambil crate dari crates.io kecuali
  jika menyebut registry lain, yang URL-nya dibaca dari `.cargo/config.toml`
  di dalam direktori yang dipindai. Entri Pipfile dinilai dari `[[source]]`
  yang disebut `index`-nya, atau dari semuanya bila tidak ada. Indeks yang
  dideklarasikan proyek untuk uv, Poetry, PDM, Pixi, Hatch, atau Rye dinilai dengan
  cara yang sama, bersama PyPI kecuali jika salah satunya menggantikannya. Yang
  tidak dijelaskan file-file ini, misalnya registry yang tidak didefinisikan
  atau crate yang punya `[patch]`, dicantumkan sebagai tidak diketahui. Lihat
  [ADR-0058](adr/0058-registries-named-by-manifests.md).
- **Mirror.** Registry di [`public_mirrors`](#mirror-publik) dianggap publik
  di sini, juga bila `registries` mencantumkannya.
- **Tidak dicakup.** Go modules: atur `GOPRIVATE` sebagai gantinya.
- **Laporan.** Di laporan JSON, temuannya ada di `findings` dengan `check`
  `dependency_confusion`; objek dengan nama itu memuat apa yang diperiksa.
  Apakah sebuah
  temuan menggagalkan scan ditentukan oleh [policy](policy.id.md); secara
  bawaan kedua aturan ini menggagalkannya. Satu versi bisa diterima paling
  lama 90 hari lewat [pengecualian](policy.id.md#pengaturan).

Lihat [ADR-0027](adr/0027-dependency-confusion.md) untuk rincian dan
batasannya.

### Hardening CI

`scan` memeriksa workflow di `.github/workflows` dan composite action untuk
pengaturan yang mempermudah serangan terhadap pipeline. Temuannya adalah
kelemahan konfigurasi, bukan kerentanan yang sudah diketahui.

| Aturan | Temuan | Level |
| --- | --- | --- |
| `AG-CI-001` | action atau reusable workflow tidak di-pin ke SHA commit penuh | sedang; rendah untuk action milik GitHub sendiri |
| `AG-CI-002` | action punya advisory, tetapi ref-nya tidak menyebut versinya | dicantumkan sebagai tidak diperiksa; versi yang terdampak menjadi temuan kerentanan |
| `AG-CI-003` | `pull_request_target`, `workflow_run`, atau `issue_comment` men-checkout dan menjalankan kode pull request dengan akses ke secret atau token yang bisa menulis | tinggi; sedang bila file tidak memastikannya; rendah bila `actions/checkout` menolak fork |
| `AG-CI-004` | `permissions` tidak diatur, atau `write-all` | rendah atau sedang |
| `AG-CI-005` | teks yang bisa dipilih orang luar, misalnya judul issue, ditempelkan ke dalam skrip | tinggi; sedang bila file tidak memastikannya |

- **Pasti atau mungkin.** Bila sebuah kondisi, environment, atau pemeriksaan
  sebelumnya mungkin menahan orang luar, atau file tidak cukup menunjukkannya,
  level temuan lebih rendah dan alasannya disebutkan (`certainty` dan `reason`
  di bukti). Untuk `AG-CI-003`, pemeriksaan seperti itu dihitung bila berada
  sebelum checkout atau di antara checkout dan build, tetapi tidak setelah
  kode pull request berjalan. Kondisi yang tetap dilewati orang luar, misalnya
  yang hanya mengecualikan bot, tidak dihitung di aturan itu. Untuk `AG-CI-003`
  dan `AG-CI-005`, pemeriksaan di job lain tidak dihitung bila job ini tetap
  berjalan, misalnya dengan `if: always()`. Tambahkan hasilnya ke kondisi:
  `always() && needs.check.result == 'success'`. Hal yang sama berlaku untuk
  step dengan kondisi seperti itu setelah pemeriksaan di job yang sama:
  `always() && steps.check.outcome == 'success'`. Pemeriksaan
  dengan `continue-on-error: true` juga tidak dihitung, begitu pula pemeriksaan
  di job lain yang memakai `continue-on-error: true`: bagi job yang
  membutuhkannya, GitHub melaporkan job itu sebagai `success`
  ([ADR-0056](adr/0056-checks-before-a-build.md)).
- **Lockfile.** Action yang tercatat di `.github/workflows/actions.lock`
  dianggap sudah di-pin. Pemanggilan reusable workflow tidak dicakup file itu.
- **Tidak diperiksa.** Laporan mencantumkan apa yang tidak bisa diputuskan,
  misalnya apakah commit yang di-pin memang milik repository yang disebut dan
  bukan milik fork-nya. Itu bukan berarti lolos, dan tidak mengubah exit code.
- **Komentar.** Siapa pun bisa memicu workflow `issue_comment`, dan
  `actions/checkout` tidak menolak fork di sana. Pemeriksaan
  `author_association` membuat temuannya sedang, bukan hilang: itu membatasi
  siapa yang berkomentar, tetapi kode lain bisa di-push sebelum checkout
  ([ADR-0048](adr/0048-checkout-after-a-comment.md)).
- **Tidak dicakup.** Cache, artefak, dan self-hosted runner.
- **Laporan.** Di JSON, temuannya ada di `findings` dengan `check`
  `ci_hardening`; objek dengan nama itu memuat apa yang diperiksa. Apakah
  sebuah temuan menggagalkan scan ditentukan oleh [policy](policy.id.md):
  secara bawaan level tinggi menggagalkannya, level di bawahnya menjadi
  peringatan.

Lihat [ADR-0035](adr/0035-ci-hardening-rules.md) untuk rincian dan
batasannya.

### Format yang didukung

- Go modules: `go.mod` dan `go.sum`, lihat [Go modules](#go-modules).
- Image container: `Dockerfile`, `Containerfile`, `Dockerfile.*`, `*.Dockerfile` (juga untuk Containerfile, huruf besar/kecil bebas; file `.dockerignore` dan file kode sumber atau dokumentasi seperti `dockerfile.go` atau `Dockerfile.md` bukan Dockerfile), `docker-compose*.yml`/`.yaml`, `compose.yml`/`.yaml`, dan `compose.*.yml`/`.yaml`. Image yang dirujuk project dilaporkan sebagai paket ekosistem `container-image` dengan Package URL `pkg:docker`: base image (`FROM`), image sumber salinan file (`COPY --from`) atau yang di-mount saat build (`RUN --mount=from=`), frontend Dockerfile dari direktif `# syntax=`, dan `image` setiap service Compose. Registry, repository, tag, dan digest disimpan; digest dicatat sebagai nilai integritas. Referensi tanpa tag dan digest berarti `latest` dan, sama seperti `latest` yang ditulis eksplisit, ditandai unresolved karena tidak menunjuk rilis tertentu. Build stage, `scratch`, dan service Compose yang dibangun dari source (`build:`) adalah first-party. Image dari stage yang menjadi dasar stage terakhir berscope produksi, image dari stage lain yang dipakainya berscope dev, image yang di-mount dan frontend berscope dev, dan stage yang tidak dipakai berscope tidak diketahui. Variabel hanya diganti dari default `ARG` sebelum `FROM` pertama dan dari fallback `${VAR:-default}`; referensi yang bergantung pada build argument tanpa default atau pada environment variable dicantumkan sebagai unresolved, tag tidak pernah dikarang. File `.env` tidak dibaca. Isi image belum dipindai dan belum ada sumber advisory untuk image. File yang akan ditolak builder atau tidak bisa dibaca dengan pasti (instruksi atau flag tak dikenal, frontend `# syntax` kustom, `FROM` atau `COPY --from` yang merujuk stage yang didefinisikan belakangan, referensi tidak valid, kunci YAML ganda) gagal di-parse. Lihat [ADR-0020](adr/0020-container-image-references.md).
- GitHub Actions: workflow (`.github/workflows/*.yml`/`.yaml`) dan action (`action.yml`/`.yaml`), lihat [GitHub Actions](#github-actions).
- npm: `package-lock.json`, `npm-shrinkwrap.json` (lockfile versi 1, 2, dan 3), `package.json`. Workspace dan paket lokal yang di-link dianggap kode sendiri (first-party); dependency-nya menjadi dependency langsung. Scope dev, optional, dan peer, alias (`npm:`), dependency git, tarball, dan bundled ditangani, dan setiap paket menyimpan nilai `resolved` dan `integrity`-nya. `package.json` yang bersebelahan dengan lockfile (package manager apa pun) atau berada di dalam workspace tidak menambah apa-apa. Tanpa lockfile, dependency langsung dengan versi persis (`"3.0.5"`, juga `"=3.0.5"`, `"v3.0.5"`, dan `"npm:name@3.0.5"`) adalah paket yang dicocokkan seperti paket dari lockfile: itu versi yang dideklarasikan file, dan tidak ada yang menunjukkan apa yang benar-benar terpasang. Dependency langsung lainnya dilaporkan dengan range yang dideklarasikan sebagai versi dan ditandai belum ter-resolve (confidence rendah); versi tidak pernah ditebak. Versi persis juga tetap belum ter-resolve bila sesuatu di project bisa menggantinya: versi lain di `overrides`, `pnpm.overrides`, `resolutions`, atau `pnpm-workspace.yaml` dan file yang disertakannya (milik project itu atau workspace tempatnya berada), anggota workspace dengan nama yang sama, atau file semacam itu yang tidak bisa dibaca. Dependency transitif tidak diketahui tanpa lockfile. Lockfile versi 1 membaca `package.json` di sebelahnya untuk dependency langsung.
- pnpm: `pnpm-lock.yaml` (lockfileVersion 5.4, 6.0, dan 9.0, ditulis oleh pnpm 7 sampai 10), dilaporkan sebagai paket npm. Anggota workspace (`importers`), dependency `link:`, dan direktori `file:` dianggap kode sendiri (first-party); dependency-nya menjadi dependency langsung dengan scope deklarasinya. Paket yang terpasang dengan peer dependency berbeda tetap satu paket dengan edge dari setiap variannya. Alias dilaporkan dengan nama aslinya, dependency git dan tarball menyimpan asal dan integrity-nya, dan versi yang tidak pasti disimpan apa adanya serta ditandai belum ter-resolve. Lockfile yang diawali dokumen terpisah untuk dependency konfigurasi dan package manager dibaca seluruhnya; dependency itu dianggap dev. Runtime Node.js, Bun, atau Deno yang dipasang pnpm (`node@runtime:24.1.0`, dengan satu arsip per platform) bukan paket npm: runtime itu dicantumkan di `unresolved` beserta server arsipnya dan tidak diperiksa kerentanannya, tanpa mengubah exit code. Versi lockfile lain, kunci ganda, anchor, alias, dan tag YAML, serta jenis resolution yang tidak dikenal membuat file gagal di-parse. `package.json` di direktori yang dicatat `pnpm-lock.yaml` di atasnya sebagai anggota workspace atau direktori lokal tidak menambah apa-apa. Lihat [ADR-0015](adr/0015-pnpm-lockfile.md).
- Bun: `bun.lock` (lockfileVersion 0 sampai 3, lockfile teks yang ditulis Bun 1.1.39 ke atas), dilaporkan sebagai paket npm. Root, anggota workspace, serta direktori `file:` dan `link:` dianggap kode sendiri (first-party); dependency-nya menjadi dependency langsung dengan scope deklarasinya. Dependency di-resolve seperti Bun: salinan yang bersarang di bawah path instalasi paket yang membutuhkannya (atau di bawah nama anggota workspace) menang atas salinan yang di-hoist. Alias dilaporkan dengan nama aslinya; dependency git, GitHub, dan tarball memakai resolution-nya sebagai versi, ditandai belum ter-resolve, serta menyimpan asal (commit atau URL) dan integrity-nya; paket yang dikirim di dalam paket lain ditandai bundled. Koma di akhir daftar diterima; komentar, versi lockfile lain, field yang tidak dikenal, kunci ganda, jenis resolution yang tidak dikenal, dan dependency produksi atau dev yang tidak dijelaskan entri mana pun membuat file gagal di-parse. `package.json` di direktori yang dicatat `bun.lock` di atasnya sebagai workspace atau direktori `file:` tidak menambah apa-apa. Lockfile biner `bun.lockb` tidak dibaca: file itu dilaporkan tidak didukung (kode exit 3); jalankan `bun install --save-text-lockfile` untuk menulis `bun.lock`. Lihat [ADR-0019](adr/0019-bun-lockfile.md).
- Rust (crates.io): `Cargo.lock` (versi 1, 2, 3, dan 4) dan `Cargo.toml`. Crate lokal (paket root, anggota workspace, dependency `path`) adalah kode first-party; crate yang mereka butuhkan menjadi dependency langsung. `Cargo.toml` di sebelah lockfile, anggota workspace, dan dependency `path` mereka memberi scope: `[dev-dependencies]` = dev, dependency `optional` = optional, `[dependencies]` dan `[build-dependencies]` = produksi, juga per target. Dependency dengan `workspace = true` dicari di workspace milik crate itu, yang bisa berbeda dari workspace lockfile; jika root-nya tidak bisa dibaca di dalam direktori yang dipindai, dependency itu dicantumkan sebagai unresolved dan scope yang terdampak dihitung sebagai produksi. Setiap paket menyimpan `source` dan `checksum`-nya; crate dari git atau registry lain diberi qualifier `vcs_url` atau `repository_url`. `Cargo.toml` di sebelah `Cargo.lock` atau di dalam workspace yang punya lockfile tidak menambah apa pun; anggota workspace juga bisa menunjuknya dengan `package.workspace`. Tanpa lockfile, dependency-nya dicantumkan sebagai unresolved; hanya requirement crates.io persis `=x.y.z` yang dihitung sebagai paket, dan manifest yang mewarisi dari workspace yang root-nya tidak bisa dibaca gagal di-parse (kode exit `3`), sama seperti di Cargo. Binary hasil `cargo-auditable` belum dibaca.
- PyPI: `requirements*.txt` dan [nama lain untuk file requirements](#file-requirements-pip) (pip), `poetry.lock`, `uv.lock` (schema versi 1), `Pipfile.lock` (beserta `Pipfile`), `pdm.lock`, `pylock.toml` dan `pylock.*.toml` (versi 1.0), `pyproject.toml`, `setup.cfg`, dan `setup.py`. `pyproject.toml` atau `Pipfile` di sebelah lockfile memberi daftar dependency langsung jika lockfile tidak mencatatnya; tanpa file itu statusnya dilaporkan tidak diketahui, bukan ditebak. `Pipfile` di sebelah `Pipfile.lock` juga tetap dibaca: entri yang tidak tercatat di lock tetap dilaporkan. `pyproject.toml` juga dibaca sebagai manifest: versi yang di-pin persis menjadi paket, sisanya ditampilkan sebagai belum pasti versinya. Yang tidak ditampilkan adalah nama yang tercatat di `poetry.lock`, `uv.lock`, atau `pdm.lock` yang mencakupnya (di sebelahnya, atau di direktori atasnya dengan entri untuk direktori itu; `pylock.toml` hanya jika di sebelahnya), dependency yang tidak dikunci karena tidak ada versi Python yang didukung project yang membutuhkannya, dan nama tanpa pin yang sudah tercantum di file requirements atau Pipenv di sebelahnya, atau di file requirements dalam direktori `requirements` di sebelahnya. Jadi dependency yang belum masuk ke lockfile yang usang tetap dilaporkan. Yang dibaca adalah `[project]`, `[dependency-groups]`, `[tool.poetry]`, `[tool.pdm]`, dan `[tool.uv]`. Dependency yang dinyatakan `dynamic` dibaca dari lockfile yang dibuat untuk project itu atau dari file yang disebut di `[tool.setuptools.dynamic]` atau untuk plugin `hatch-requirements-txt`. Jika hanya kode yang mengetahuinya, laporan menampilkan `project.dependencies (dynamic)` sebagai belum pasti versinya bila ada file dependency lain di sebelahnya; jika tidak ada, file itu gagal di-parse (kode exit `3`).
  - `[build-system] requires` (produksi) serta environment Hatch, Pixi, dan Rye dipasang terpisah dari project, jadi tetap dilaporkan walaupun lockfile project mencatat paket dengan nama yang sama. Kebanyakan project punya requirement build seperti ini tanpa pin; requirement itu ditampilkan sebagai belum pasti versinya dan tidak mengubah kode exit. Versi yang di-pin persis menjadi paket yang dicocokkan seperti paket lain. Paket conda milik Pixi bukan paket PyPI: ditampilkan sebagai satu entri yang belum pasti versinya untuk tiap tabel, misalnya `tool.pixi.dependencies (conda): numpy, python`, dan tidak diperiksa. `pixi.lock` (versi 4 sampai 7) di sebelah manifest menggantikan entri yang tercatat di dalamnya.
  - `hatch.toml`, `pixi.toml`, dan `tox.toml` dibaca seperti tabel tool tersebut di `pyproject.toml`. `uv.toml` dan `[tool.uv]` bisa menambah dependency build lewat `extra-build-dependencies`.
  - `tox.ini`, `[tox:tox]` di `setup.cfg`, dan `[tool.tox]`: `requires` dan `deps` setiap environment adalah dependency development. Kondisi seperti `py312:` tidak dievaluasi dan constraints tidak diterapkan. Yang tidak bisa dibaca ditampilkan sebagai belum pasti versinya.
  - `noxfile.py` adalah kode dan tidak pernah dijalankan. Jika teksnya memasang paket, laporan menampilkan `session.install (set by code)` sebagai belum pasti versinya. Lihat [ADR-0052](adr/0052-more-python-dependency-files.md).
  - `setup.cfg` dibaca seperti `pyproject.toml`: `install_requires`, `extras_require`, `setup_requires`, dan `tests_require`, termasuk rujukan `file:`.
  - `setup.py` adalah kode dan tidak pernah dijalankan. Jika teksnya menetapkan dependency, laporan menampilkan `install_requires (set by code)` sebagai belum pasti versinya bila file lain di sebelahnya kemungkinan mencantumkannya; jika tidak ada, file itu gagal di-parse (kode exit `3`). Modul di dalam package yang hanya kebetulan bernama sama tidak menyatakan apa pun, bila tidak ada kode yang berjalan saat import yang bisa berujung pada pemanggilan `setup`. `setup.py` yang menyerahkan pemanggilan itu ke kode lain, seperti `from build_helper import main; main()`, `runpy.run_path(...)`, atau alias dari `setup`, dilaporkan dengan cara yang sama sebagai `setup through main() (set by code)`. Lihat [ADR-0046](adr/0046-python-build-and-setup-files.md).
- Yarn: `yarn.lock` dalam format Yarn 1 (`# yarn lockfile v1`) dan format Yarn 2 ke atas (`__metadata.version` 4 sampai 10, ditulis oleh Yarn 2, 3, dan 4), dilaporkan sebagai paket npm. Lockfile tidak mencatat dependency mana yang dideklarasikan project, jadi `package.json` di sebelahnya dan milik anggota workspace menentukan dependency langsung beserta scope-nya (dev, optional, peer). Workspace (entri `workspace:` di Yarn 2; direktori yang cocok dengan field `workspaces` di Yarn 1) serta direktori `portal:`, `link:`, dan `file:` dianggap kode sendiri (first-party); dependency-nya menjadi dependency langsung. Field `resolutions` milik project dan range `catalog:` dari `.yarnrc.yml` diterapkan seperti Yarn menerapkannya. Alias dilaporkan dengan nama aslinya, juga saat Yarn 1 menggabungkan alias dan paketnya dalam satu entri; entri dengan kunci yang menyebut paket berbeda dilaporkan untuk masing-masing paket. Di format Yarn 2, versi diambil dari resolution, yaitu yang dipasang Yarn. Paket yang di-patch dilaporkan sebagai paket aslinya, dan setiap paket menyimpan `integrity` atau `checksum` serta URL `resolved` atau resolution-nya apa adanya; versi yang tidak pasti disimpan dan ditandai belum ter-resolve. Versi lockfile dan field yang tidak dikenal, kunci ganda, anchor, alias, dan tag YAML, baris yang rusak, serta dependency yang tidak dijelaskan lockfile membuat file gagal di-parse. `package.json` di direktori yang dicatat `yarn.lock` di atasnya sebagai workspace atau direktori lokal tidak menambah apa-apa. Lihat [ADR-0018](adr/0018-yarn-lockfile.md).

**Dependency yang tidak di-pin.** Dependency yang dideklarasikan tanpa satu
versi pasti (rentang seperti `requests>=2`, tanpa versi, referensi VCS atau
URL, path lokal, instalasi editable) tidak punya versi terpasang yang
diketahui. Versinya tidak pernah dikarang: dependency itu dicantumkan di
`unresolved` dengan confidence `low` dan tidak dihitung sebagai paket. Ini
bukan celah cakupan. Include `-r`/`-c` pip hanya diikuti di dalam target;
include berupa URL, path absolut, variabel lingkungan, atau yang keluar dari
target membuat file gagal di-parse.

**Cakupan.** Setiap file kandidat mendapat satu status:

| Status | Arti | Alasan exit |
| --- | --- | --- |
| `scanned` | Adapter berhasil mem-parse file. | tidak ada |
| `unsupported` | File adalah manifest atau lockfile yang dikenal (mis. `bun.lockb`, `go.work`, `Gemfile.lock`, `.gitlab-ci.yml`) yang belum didukung adapter mana pun, atau symbolic link dengan nama seperti itu. | `COVERAGE_UNSUPPORTED` |
| `parse_error` | Adapter gagal, melewati batas waktu, panic, atau file lebih besar dari 64 MiB. | `PARSE_ERROR` |

Batas penjelajahan yang tercapai (lebih dari 64 tingkat direktori, lebih
dari satu juta entri, direktori yang tidak bisa dibaca) juga dihitung
sebagai celah, dengan alasan `SCAN_ERROR`. File yang tidak ditangani
adapter dan bukan manifest yang dikenal diabaikan.

### File requirements pip

`requirements*.txt` selalu dibaca sebagai file requirements. Nama umum lain
juga dipakai teks lain, jadi isinya yang menentukan:

- nama yang memuat `requirement` dengan ekstensi `.txt`, `.in`, atau `.lock`,
  seperti `dev_requirements.txt`, `requirements.in`, atau
  `requirements-dev.lock` milik Rye;
- setiap file dengan salah satu ekstensi itu di bawah direktori bernama
  `requirements`, seperti `requirements/prod.txt` atau
  `requirements/web/base.in`.

| Isi | Hasil |
| --- | --- |
| Requirements | Dibaca seperti `requirements.txt`. |
| Tampak seperti requirements, tetapi tidak bisa dibaca | Gagal di-parse, exit code `3`. Satu pin persis (`nama==1.0`), opsi pip seperti `-r` atau `--hash`, atau sebuah repository sudah cukup untuk dianggap demikian, begitu juga file yang separuh barisnya bisa berupa requirement. |
| Selain itu, misalnya prosa | Dicantumkan di `skipped` dengan alasan `not_dependency_file`. Exit code tidak berubah. |

**File `.txt` atau `.in` lain**, seperti `deps/prod.txt`, juga dibaca jika
isinya hampir tidak meragukan:

- ada pin persis, `-r` atau `-c` dengan nama file, opsi index, repository, atau
  hash, dan sedikitnya separuh barisnya bisa berupa requirement;
- atau ada rentang versi (`nama>=2`) dan setiap barisnya bisa berupa
  requirement;
- atau nama file atau direktorinya memuat `deps`, `dependencies`, atau `reqs`,
  dan setiap barisnya bisa berupa requirement. Daftar untuk package manager
  lain, seperti `deps/apt.txt`, tidak termasuk.

File seperti itu yang memuat baris yang tidak bisa dibaca gagal di-parse. Teks
lain diabaikan dan tidak dicantumkan. Karena itu daftar nama tanpa versi di file
seperti `install/names.txt` hanya ditemukan lewat perintah.

**File yang disebut sebuah perintah** dibaca apa pun namanya: file yang
diberikan ke `pip install -r` (juga `pip download`, `pip wheel`, dan
`uv pip install`), `uv pip sync`, atau `pip-sync` oleh instruksi `RUN` di
Dockerfile, atau oleh langkah `run` di workflow atau composite action. Perintahnya dibaca sebagai teks dan tidak
pernah dijalankan.

- Di Dockerfile, `COPY`, `ADD`, bind mount, dan `WORKDIR` menentukan file proyek
  mana yang dimaksud. Direktori Dockerfile dianggap sebagai build context, atau
  jika filenya tidak ada di sana, direktori terdekat di atasnya yang memuatnya.
- Di workflow, nama file dimulai dari root repositori, atau dari
  `working-directory`.
- File yang tidak bisa dibaca gagal di-parse, exit code `3`. Symbolic link juga,
  sebagai file yang tidak didukung.
- Jika sebuah nama tidak mengarah ke file mana pun, laporan mencantumkannya
  sebagai tidak ditentukan, dan exit code tidak berubah:
  `-r /tmp/all.txt (not among the scanned files)`. File itu bisa saja dibuat
  oleh perintah sebelumnya. Hal yang sama berlaku untuk nama yang bergantung
  pada variabel, URL (tidak pernah diunduh), dan file yang dikecualikan.
- Constraints yang disebut perintah dengan `-c` atau `--constraint` tidak
  memasang apa pun, jadi paketnya tidak dilaporkan. Isinya memberi versi untuk
  yang belum ditentukan di file requirements dari perintah yang sama. Jika
  perintah lain memasang file itu tanpa constraints, requirement-nya juga tetap
  tercantum sebagai tidak ditentukan.
- Instruksi `ONBUILD` berlaku untuk stage di file yang sama yang berbasis pada
  stage-nya. Jika tidak ada stage seperti itu, file yang disebut dicari di
  proyek yang sama.
- Skrip yang dipanggil perintah, file Compose, dan sistem CI lain tidak diikuti.

Jika sebuah teks dianggap requirements, kecualikan dengan
[`scope.exclude`](#konfigurasi).

- **Constraints.** File dengan `constraints` di namanya, atau di direktori
  bernama demikian, hanya membatasi versi. Jika isinya yang menentukan seperti
  di atas, file itu sendiri tidak menambah paket; file itu berlaku ketika file
  lain atau sebuah perintah menyebutnya dengan `-c`.
- **Include.** File yang di-include file lain dengan `-r` juga dibaca
  tersendiri. Paketnya dihitung sekali.
- **Scope.** Nama file tidak menentukan scope: paket dari
  `requirements/dev.txt` dilaporkan sebagai produksi, seperti yang dari
  `requirements-dev.txt`.
- **File input pip-tools dan uv.** Entri file `.in` tidak ditampilkan jika file
  hasil kompilasi di sebelahnya mencatat paket itu. Yang tidak ada di file hasil
  kompilasi tetap dilaporkan, begitu juga pin persis jika file lain itu tidak
  dikompilasi dari file input ini.

Lihat [ADR-0051](adr/0051-names-of-requirements-files.md) dan
[ADR-0052](adr/0052-more-python-dependency-files.md).

### GitHub Actions

Setiap `uses:` di step (juga di dalam `parallel`) dan di job (reusable
workflow), pada workflow maupun composite action, dilaporkan beserta file dan
barisnya. Tidak ada yang dicari lewat jaringan.

- `owner/repo/path@ref` adalah paket `pkg:github/owner/repo@ref`: GitHub
  mengambil seluruh repository pada ref itu, jadi action di beberapa
  direktori dalam satu repository adalah satu paket. Huruf besar-kecil owner
  dan repository tidak berpengaruh.
- `packages[].ref_kind` di JSON menyebut apa yang diketahui tentang ref dari
  file saja:

  | `ref_kind` | Ref |
  | --- | --- |
  | `commit` | SHA commit penuh (40 karakter). Satu-satunya jenis yang tidak bisa dipindahkan. |
  | `possible_short_commit` | 7 sampai 39 karakter heksadesimal: mirip SHA pendek, tetapi bisa juga tag atau branch. |
  | `tag`, `branch` | Disebut oleh ref itu sendiri: `refs/tags/...`, `refs/heads/...`. |
  | `tag_or_branch` | Nama seperti `v4` atau `main`. Hanya repository-nya yang tahu mana yang benar, jadi tidak ditebak. |
  | `other` | Nama `refs/...` lainnya. |

- Ref yang tidak menyebut satu rilis tertentu (`v4`, `main`, sebuah branch)
  ditandai `unresolved`.
- `docker://image` adalah paket image container. Begitu juga image sebuah job
  (`container:`), image di `services:`, dan image action Docker
  (`runs.image`). Isi image tidak dipindai. Image kosong berarti tidak ada
  container. Kredensial registry tidak pernah masuk hasil.
- Image yang memakai nilai matrix (`${{ matrix.image }}`,
  `postgres:${{ matrix.version }}`) dilaporkan satu kali untuk tiap nilai yang
  tercantum di file, dengan `include` dan `exclude` diterapkan seperti di
  GitHub. Perhatikan bahwa GitHub membaca `3.10` tanpa tanda kutip sebagai
  angka `3.1`. Bila sebagian matrix dihitung saat berjalan (`fromJSON(...)`,
  `inputs`, `outputs`), image yang diketahui dilaporkan dan image itu juga
  dicantumkan di `unresolved`, karena mungkin ada yang lain. Hal yang sama
  berlaku untuk matrix dengan lebih dari 4.096 kombinasi. Ekspresi lain hanya
  dicantumkan di `unresolved`; bila hanya tag atau digest yang berupa
  ekspresi, nama image-nya ikut dilaporkan. Lihat
  [ADR-0047](adr/0047-static-matrix-images.md).
- `runs.image` juga bisa menunjuk Dockerfile. File itu dianggap kode sendiri
  bila ikut dibaca scan; kalau tidak, path-nya dicantumkan di `unresolved`.
- `./path` dan `$/path` adalah kode Anda sendiri. Bila targetnya tidak ada di
  antara file yang di-scan, misalnya karena workflow men-checkout repository
  lain lebih dulu, referensinya dicantumkan di `unresolved`.
- Anchor dan alias YAML didukung. File gagal di-parse (exit `3`) bila GitHub
  akan menolak isinya: referensi tanpa `@ref`, ekspresi di `uses` atau
  `runs.image`, image yang tidak valid, key ganda atau merge key (`<<`), atau `uses` di bawah key yang tidak dikenal antguard.
- **Advisory.** Action dengan versi lengkap (`v45.0.7`) dicocokkan dengan
  advisory ekosistem `GitHub Actions`, yang harus ada di database setiap
  project yang memakai action:
  `antguard db update --source osv-direct --ecosystem "GitHub Actions"`.
  Tanpa data itu scan berakhir dengan exit `3` (`DB_MISSING`). Huruf besar
  atau kecil, `v`, dan `refs/tags/` tidak berpengaruh, dan advisory tentang
  satu action di dalam repository (`owner/repo/path`) hanya berlaku di tempat
  action itu dipakai.
- **Tidak diperiksa.** Untuk action yang di-pin ke commit, atau ke nama yang
  bisa dipindah (`v4`, `main`), rilisnya tidak diketahui. Bila ada advisory
  untuknya, action itu dicantumkan di `not_checked`; exit code tidak berubah.
  Komentar di samping commit (`# v4.1.1`) ditampilkan sebagai
  `version_comment`. Komentar itu tidak diverifikasi dan tidak menentukan apa
  pun. Cari commit itu di repository-nya dan bandingkan sendiri rilisnya
  dengan advisory.
- **Batasan.** Scan memercayai nama tag rilis; tag yang sudah dipindah tidak
  terlihat. Apa yang dipakai oleh action itu sendiri tidak dilaporkan.

Lihat [ADR-0030](adr/0030-github-actions-references.md) dan
[ADR-0038](adr/0038-github-actions-advisories.md).

### Go modules

`go.mod` adalah daftar build. Setiap `require` adalah satu paket;
requirement tanpa komentar `// indirect` adalah dependency langsung (direct),
yang memakai komentar itu adalah transitive. go.mod tidak mencatat relasi
antar-modul, jadi paket Go transitive tidak punya jalur dependency.

- Direktif `replace` diterapkan: modul yang diganti dengan versi modul lain
  dilaporkan sebagai penggantinya, karena kode itulah yang di-build. Modul
  yang diganti dengan direktori lokal adalah kode milik project sendiri
  tanpa versi dan tidak dilaporkan; `go.mod` miliknya ikut dipindai jika
  berada di dalam target scan.
- Requirement pada versi yang di-`exclude`, versi yang bukan versi modul
  kanonis (`v1.2` adalah query bagi perintah go), dan replace yang saling
  bertentangan adalah parse error (exit `3`): menyelesaikannya butuh
  jaringan.
- Sejak go 1.17, go.mod mencantumkan setiap modul yang di-build. Untuk
  go.mod yang mendeklarasikan versi go lebih lama, atau tidak sama sekali,
  modul yang hanya dibutuhkan oleh dependency diambil dari `go.sum`: setiap
  modul dengan hash isi yang tidak di-require go.mod dilaporkan sebagai
  transitive, pada versi tertinggi yang punya hash. Ini bisa mencakup modul
  yang hanya dibutuhkan oleh test milik dependency. go.mod seperti itu yang
  punya requirement tetapi tanpa go.sum di sebelahnya adalah parse error.
- Selain itu `go.sum` tidak menyumbang paket, karena juga memuat versi modul
  yang tidak di-build. File ini tetap divalidasi, dan `go.sum` tanpa
  `go.mod` di sebelahnya adalah parse error.
- `go.work` belum didukung.

**Fail-closed.** Setiap celah menghasilkan exit code `3`. `--allow-partial`
menerima file yang tidak didukung dan batas penjelajahan untuk keadaan
darurat: celah itu tidak lagi menyebabkan exit code `3`, tetapi tetap
dicantumkan, ringkasan teks menampilkan peringatan, dan laporan JSON memuat
`"allow_partial": true` dan `"complete": false`. File yang gagal di-parse
selalu keluar dengan `3`, juga dengan `--allow-partial`: perbaiki atau hapus
file itu.

**Mengakui file yang tidak didukung.** Sebagai ganti `--allow-partial`,
file yang tidak didukung bisa diterima satu per satu per path di file
konfigurasi, dengan alasan dan tanggal kedaluwarsa:

```yaml
# .antguard.yaml
scope:
  acknowledge_unsupported:
    - path: legacy/Gemfile.lock      # relatif terhadap direktori yang di-scan
      reason: Ruby belum didukung
      expires: 2027-03-15            # atau waktu RFC 3339
```

- `path` menunjuk tepat satu file, relatif terhadap direktori yang
  di-scan, dengan garis miring `/` dan huruf besar-kecil yang sama dengan
  di disk. Pola, path absolut, dan `..` ditolak.
- `reason` dan `expires` wajib. Tanggal berarti pukul 00:00 UTC hari itu:
  pada hari itu sendiri file kembali menjadi celah dan scan keluar dengan
  `3`. Kedaluwarsa lebih dari 90 hari setelah scan adalah kesalahan
  konfigurasi (exit `2`, `CONFIG_INVALID`), supaya setiap celah yang
  diterima ditinjau ulang paling lambat setiap 90 hari.
- Hanya file berstatus `unsupported` yang bisa diakui. File yang gagal
  di-parse dan batas penjelajahan tetap menghasilkan exit `3`.
- File yang diakui tetap ada di laporan: cakupan ditampilkan tidak
  lengkap beserta jumlah celah yang diakui, dan ringkasan teks mencantumkan
  setiap file yang diakui beserta alasan dan kedaluwarsanya. Entri yang
  tidak berlaku (file tidak ada, file gagal di-parse, file yang sudah
  di-scan) juga dicantumkan.
- Pengakuan hanya dibaca dari file konfigurasi, tidak pernah dari
  variabel lingkungan atau flag.

**Mengecualikan path.** File yang sengaja rusak, misalnya fixture test, atau
milik tool lain bisa dikeluarkan dari scan:

```yaml
# .antguard.yaml
scope:
  exclude:
    - path: testdata/broken/         # direktori diakhiri garis miring
      reason: Lockfile rusak untuk test parser
      expires: 2027-03-15
    - path: tools/action.yml         # satu file
      reason: Bukan GitHub action, tool ini hanya memakai nama file yang sama
      expires: 2027-03-15
```

- `reason` dan `expires` wajib dan berlaku seperti pada pengakuan: paling
  lama 90 hari ke depan, dan pada hari itu sendiri path kembali di-scan, jadi
  file yang rusak kembali menghasilkan exit `3`.
- `path` adalah satu file, atau satu direktori beserta semua isinya. Path
  relatif terhadap direktori yang di-scan, dengan garis miring `/` dan ejaan
  persis seperti di disk, di semua sistem. Apa pun yang berarti seluruh
  project (`.`, `/`, `*`, `**`), pola lain, `..`, path absolut, duplikat, dan
  path di dalam entri lain adalah kesalahan konfigurasi (exit `2`).
- Bila pengecualian tidak menyisakan file yang di-scan, scan keluar dengan
  `3` (`SCOPE_EMPTY`), juga dengan `--allow-partial`.
- File yang dikecualikan tidak dibaca serta tidak menyumbang paket maupun
  temuan. Laporan mencantumkan setiap entri beserta nama manifest dan lockfile
  yang dikecualikan, dan tidak pernah menyebut cakupannya lengkap.
- Bagi file lain, file yang dikecualikan dianggap tidak ada. `package.json`
  yang lockfile-nya dikecualikan melaporkan range yang dideklarasikan,
  workflow yang memakai action lokal yang dikecualikan mencantumkannya sebagai
  belum pasti, dan file requirements yang meng-include file yang dikecualikan
  gagal di-parse. Laporan menyebut file ter-scan yang merujuk ke path yang
  dikecualikan. Dependency milik anggota workspace yang dikecualikan tetap
  dilaporkan bila tercatat di lockfile yang di-scan.
- Entri yang tidak berlaku ikut dicantumkan: kedaluwarsa, tidak ada apa pun
  dengan path itu (dengan petunjuk bila hanya huruf besar-kecil atau bentuk
  Unicode yang berbeda), direktori tanpa garis miring atau file dengan garis
  miring, atau tidak ada manifest maupun lockfile di sana. Entri untuk
  symbolic link mencakup link-nya, bukan targetnya.
- Pencarian jejak paket berbahaya
  ([respons insiden](incident-response.id.md)) tetap memeriksa path yang
  dikecualikan, dan laporan menyebutkannya. Pencarian ini hanya menambah
  informasi.
- `antguard explain` dan `antguard why` menerapkan dan menampilkan
  pengecualian yang sama.
- Pengecualian hanya dibaca dari file konfigurasi. Siapa pun yang bisa
  mengubah file itu bisa menyembunyikan dependency, jadi tinjau perubahannya
  seperti kode.

Lihat [ADR-0036](adr/0036-scope-exclusions.md).

**Direktori kosong** (atau tanpa manifest maupun lockfile) keluar dengan
kode `0` dan ringkasannya menyatakan bahwa tidak ada yang di-scan.

**Keamanan.** Direktori yang di-scan dianggap tidak tepercaya:

- Semua pembacaan lewat handle yang terkurung di direktori target,
  sehingga path `../` dan symbolic link absolut tidak bisa mencapai file
  lain.
- Symbolic link tidak pernah diikuti, juga jika menunjuk ke dalam target.
  Link dicantumkan di `skipped` dengan alasan `symlink`.
- Named pipe, socket, dan device tidak pernah dibuka (`not_regular`).
- `.git`, `.hg`, `.svn`, dan `node_modules` tidak dijelajahi
  (`ignored_dir`): lockfile, bukan salinan terpasang, yang menjadi acuan.
- Kode project dan package manager tidak pernah dijalankan.
- Nama file dicetak dalam tanda kutip jika berisi karakter kontrol.

**Output.** Laporan teks dimulai dengan apa yang di-scan (file, paket,
cakupan, database), lalu mencantumkan celah cakupan dan temuan setiap
pemeriksaan (20 pertama per daftar; semuanya dengan `--verbose`), dan
diakhiri ringkasan:

```text
Ringkasan:
  ✖ kritis 1  ▲ tinggi 1  ● sedang 1  ○ rendah 0
  Paket berbahaya           : 0
  Kerentanan yang diketahui : 1
  Dieksploitasi (CISA KEV)  : 1 (dipakai ransomware: 1)
  Versi perbaikan ada       : 1 dari 1
  Reachability              : tidak dianalisis
  Rilis < 3d lalu           : 1
  Integritas lockfile       : 1
  Dependency confusion      : 1

✔ Scan selesai: semua file yang ditemukan berhasil di-parse.
✖ Temuan: 4 (3 menggagalkan policy, 1 peringatan, 0 diterima lewat pengecualian). Ini bukan hasil yang bersih.
✖ Policy: GAGAL (kev-block, kev-ransomware, release-cooldown, severity-threshold)

by:sumberdev · https://sumberdev.com
```

- Level menghitung temuan dari semua pemeriksaan. Temuan cooldown rilis
  tidak punya level risiko dan hanya dihitung di "Rilis < 3d lalu".
- Yang tidak diperiksa ditulis `TIDAK DIPERIKSA`, tidak pernah `0`:
  misalnya tanpa database, tanpa katalog KEV, atau untuk versi yang umurnya
  tidak diketahui.
- Baris penutup menjawab tiga pertanyaan terpisah: apakah scan selesai, apa
  yang ditemukan, dan apakah policy menerimanya. Scan yang selesai bukan
  hasil yang bersih, dan tidak ada temuan bukan bukti aman.
- Setiap level dan status punya simbol dan kata, jadi laporan tetap terbaca
  sama tanpa warna.
- `--quiet` hanya menghilangkan baris atribusi dan [baris progres](#progres).

`--output json` mencetak objek JSON:

| Field | Isi |
| --- | --- |
| `schema_version` | Versi format, `major.minor`. |
| `tool` | `name`, `version`, dan `commit` antguard, `organization`, dan `url`. |
| `project` | `name`: nama direktori yang di-scan. |
| `target` | Direktori yang di-scan, relatif terhadap direktori kerja, atau hanya namanya bila berada di tempat lain. |
| `scan` | `started_at` dan `finished_at`. |
| `summary` | Cakupan dan pencocokan: `files`, `scanned`, `unsupported`, `parse_errors`, `gaps` (termasuk yang diterima dengan `--allow-partial`; `parse_errors` tidak pernah diterima), `packages`, `direct`, `transitive`, `unresolved`, `acknowledged` (celah yang diterima lewat pengakuan yang belum kedaluwarsa; termasuk dalam `gaps`), `excluded` (manifest dan lockfile yang dikecualikan `scope.exclude`; tidak masuk hitungan lain; tidak ada bila 0), `compared` (paket yang dicocokkan berdasarkan versi), `advisories` (record advisory yang dievaluasi), `undetermined`, `git_ranges_set_aside` (advisory di daftar itu, sekali per versi paket), `not_checked`, `not_matched`. Temuan semua pemeriksaan: `findings` (total), `by_risk` (semua level) dan `unrated`, `by_action` (`fail`, `warn`, `ignore`), `by_check`, `malicious`, `vulnerabilities`, `fix_available`, `exploited`, `exploited_ransomware`. Jumlah yang tidak diperiksa bernilai `null`, tidak pernah `0`. |
| `coverage` | `complete`, `allow_partial`, dan `files[]` (`path` relatif terhadap target, `ecosystem`, `status`, `detail`, dan untuk file yang diakui `acknowledgement` berisi `reason`, `expires`, `expired`), urut menurut path. |
| `database` | `status` (`not_needed`, `missing`, `incomplete`, `stale`, `fresh`), `sources[]` (`source`, `fetched_at`, `age_seconds`, `max_age_seconds`, `stale`) untuk ekosistem yang dipakai, `licenses[]` datanya (`source`, `license`, `attribution`, `url`), `missing_ecosystems`, `enforced`, `kev_available` (`false` bila database tidak punya katalog KEV atau tidak dibuka, jadi eksploitasi tidak diperiksa), `max_age_override`. |
| `packages[]` | Semua paket hasil scan, urut menurut Package URL: field `package` di bawah, `unresolved` (`true` bila versinya bukan rilis yang pasti), `compared` (`true` bila versinya dicocokkan dengan advisory; `false` bukan berarti lolos), `ref_kind` (hanya untuk [GitHub Actions](#github-actions)), dan `locations[]`. |
| `findings[]` | Temuan semua pemeriksaan, yang paling mendesak di atas dan yang tanpa penilaian risiko di akhir: `id`, `kind` (`vulnerability`, `malicious`, `rule`), `check` (`advisory`, `release_cooldown`, `lockfile_integrity`, `dependency_confusion`, `ci_hardening`), `advisory_id` atau `rule_id`, `aliases`, `package` (tidak ada bila temuan aturan bukan tentang versi paket; `ecosystem`, `name`, `version`, `purl`, `scope`, `relationship`), `location`, `relationship` di file pada `location` (yang ada di `package` berlaku untuk seluruh project, dan direct menang; tidak ada bila file itu tidak menyebutnya), `fixed_versions` (versi rilis, sesuai publikasi; kosong bila advisory hanya menyebut commit perbaikan), `fix_commits[]` (`repo`, `commit`: commit yang memperbaiki kerentanan di kode sumber, bukan versi untuk dipasang; tidak mengubah `fix_available`), `paths` (hingga 5 jalur dependency berupa package URL), `evidence[]` (`kind`, `source`, `location`, `facts`, `observed_at`; termasuk `severity` untuk setiap entri CVSS, atau dengan tipe `publisher_rating` untuk rating berupa kata, dan `exploitation` untuk entri KEV), `confidence` (`package_identification`, `vulnerability_match`, `affected_version`, `reachability`, `remediation`), `risk` (`null` untuk temuan cooldown rilis, yang tidak punya level; selain itu `level`, `model`, `rules`, `cvss_rating`, `publisher_rating` (dinyatakan dengan kata untuk record tanpa vector CVSS, bukan skor), `kev` berisi `date_added`, `due_date`, `known_ransomware_campaign_use`, `malicious`, `fix_available`, `evaluated_at`), `release` (hanya cooldown rilis: `status` `violation`, `exempt`, atau `excepted`, `label`, `published`, `age_seconds`, `emergency_exemption`), dan `policy` (`action` `fail`, `warn`, atau `ignore`, `rules`, serta `reason` dan `expires` untuk pengecualian). |
| `remediations[]` | [Saran upgrade](#saran-upgrade), satu per versi paket dan file: `package`, `location`, `relationship` di file itu, `status`, `minimum_safe_version`, `target_version`, `change` (`major`, `minor`, `patch`), `available_after`, `checks` untuk versi tujuan (`advisories`, `release_age`, `release_age_reason`, `exists`, `exists_as_of`, `exists_reason`, `yanked`, `yanked_reason`, `provenance`, `compatibility`), `package_manager`, `directory`, `command` atau `no_command_reason`, `notes[]`, `introduced_by[]`, `advisory_ids[]`, `finding_ids[]`, dan `rejected_versions[]` (`version`, `reason`, `advisory_ids`, `published`). |
| `release_cooldown` | Yang diperiksa oleh [cooldown rilis](release-cooldown.id.md): setelannya, `indexes[]`, `registry_lookup` (tidak ada kecuali registry npm ditanya: `registry` dan jumlah nama paket `sent`, `failed`, `withheld`, `cached`, `skipped`), `provenance_lookups[]` (hal yang sama untuk [provenance](release-cooldown.id.md#pengecualian-darurat), satu per registry, dihitung per versi paket dan tanpa `cached`), `summary`, `not_checked[]`, `not_checked_counts[]`, `not_applicable[]`. |
| `lockfile_integrity` | `records` (entri yang diperiksa) dan `not_checked[]`. |
| `dependency_confusion` | `declared[]`, `records`, `private_registry`, `other_source`, dan `not_checked[]`. |
| `ci_hardening` | Yang diperiksa oleh aturan [hardening CI](#hardening-ci): `workflows`, `actions`, dan `not_checked[]` (`rule_id`, `reason`, `locations[]`). |
| `package_hashes` | Perbandingan hash di lockfile dengan [file paket berbahaya](#paket-berbahaya) yang dicatat advisory: `checked` (`false` bila database tidak dipakai), `hashes`, `packages`, `packages_without_hash`, `advisories` (yang mencatat hash), `advisories_unread` (yang punya hash yang tidak bisa dibaca), dan `matches[]` (`package`, `location`, `algorithm`, `digest`, `advisory`, `recorded_ecosystem`, `recorded_name`, `file`, `same_name`, dan `finding_id`, tidak ada bila kecocokannya hanya informasi). |
| `compromise` | Panduan untuk [paket berbahaya](#paket-berbahaya); tidak ada bila tidak ditemukan: `guides[]` (`advisories`, `package`, `finding_ids`, `lockfiles[]` dengan `status`, `reason`, `introduced`, `present_by`, `environments[]`, `secrets`, `behaviors[]`, `indicators` dengan `checked[]`, `matches[]` dan `not_checkable`, `installed` dengan `searched` dan `copies[]` (`path`, `name`, `version`, `status` `malicious`, `other_version`, atau `unknown`), `archives[]` (`path`, `status` `same`, `different`, `not_in_advisory`, `not_in_lockfile`, atau `not_comparable`, dan file yang tercatat)), `general_secrets[]`, `search`, `installed_search` (`status`, `node_modules`, `site_packages`, `packages`, `unread`, `unread_paths[]`, `limit`), `removal_is_enough` (selalu `false`), `response_url` dan `error`. |
| `not_matched[]` | Paket dari ekosistem yang tidak dicocokkan dengan advisory: `ecosystem`, `name`, `version`, `purl`, `path`. |
| `undetermined[]` | Advisory yang tidak bisa dievaluasi: `advisory_id`, `aliases`, `package`, `issues`. |
| `git_ranges_set_aside[]` | Satu entri per versi paket yang punya advisory yang menurut range rilisnya tidak berdampak, dan yang juga punya range commit git, yang tidak dievaluasi: `package`, `advisories`. |
| `not_checked[]` | Dependency yang advisory-nya belum terjawab, karena versinya tidak diketahui atau paketnya tidak berasal dari registry publik: `ecosystem`, `name`, `declared`, `path`, `line`, `advisories`, dan untuk [GitHub Actions](#github-actions) `ref_kind` serta `version_comment` (klaim komentar di samping commit, tidak diverifikasi). Untuk paket dari sumber lain `source_kind` (`vcs`, `other_host`, `local`, `unreadable`) dan `source`; `declared` lalu berisi versi terpasang. |
| `acknowledgements[]` | Setiap entri `scope.acknowledge_unsupported` sesuai urutan konfigurasi: `path`, `reason`, `expires` (RFC 3339), `status` (`applied`, `expired`, `parse_error`, `scanned`, `not_found`, `excluded`). |
| `exclusions[]` | Setiap entri `scope.exclude` sesuai urutan konfigurasi; tidak ada bila tidak ada entri: `path`, `reason`, `expires`, `status` (`applied`, `expired`, `not_found`, `wrong_type`, `no_effect`), `files[]` (`path`, `ecosystem`), `files_complete`, `used_by[]`, `similar_path`. |
| `public_mirrors[]` | Setiap entri `public_mirrors`; tidak ada bila tidak ada entri: `ecosystem`, `url`, `packages` (jumlah versi paket yang diambil sebuah file dari sana). |
| `config_warnings[]` | [Pengaturan yang diabaikan](#pengaturan-yang-diabaikan); tidak ada bila kosong: `code`, `file`, `name`, `suggestion`. |
| `skipped[]` | Path yang tidak dijelajahi atau dibaca: `path`, `reason` (`symlink`, `ignored_dir`, `not_regular`, `depth_limit`, `entry_limit`, `unreadable`, `not_dependency_file`), `incomplete`, `detail`. |
| `unresolved[]` | Dependency yang dideklarasikan tanpa versi pasti: `ecosystem`, `name`, `specifier`, `kind` (`registry`, `vcs`, `url`, `path`), `source` (kredensial dihapus), `editable`, `marker`, `path`, `line`, `confidence` (selalu `low`). |
| `policy` | `status` (`pass`, `warn`, `incomplete`, `fail`), `fail_severity`, `rules[]` (`id`, `action`, `findings`), dan `exceptions[]` (`rule`, `package`, `reason`, `expires`, `status`: `applied`, `expired`, `unused`). Lihat [policy](policy.id.md). |
| `exit` | `code` dan `reasons[]` (`code`, `exit_code`, `message` berisi nama file atau aturan policy). |
| `attribution` | `organization`, `url`, `text`; selalu ada. |

Formatnya dijelaskan oleh sebuah
[JSON Schema](../api/scan-report.v1.schema.json); [`api/`](../api/README.md)
(bahasa Inggris) menjelaskan versinya dan cara membaca laporan. Versi
berikutnya bisa menambah field: abaikan yang tidak dikenal. Path relatif
terhadap target, dan laporan tidak memuat lokasi project maupun lokasi
database.

Target yang tidak ada, target berupa file, lebih dari satu path, atau
nilai `--output` yang tidak valid adalah kesalahan penggunaan (exit `2`).

## antguard explain

```bash
antguard explain <id> [path] [--output text|json] [--db-path <file>]
```

Menjelaskan kaitan satu advisory atau temuan dengan project (default:
direktori saat ini). `<id>` adalah ID advisory atau salah satu aliasnya
(`CVE-...`, `GHSA-...`, `PYSEC-...`, `GO-...`, `RUSTSEC-...`, `MAL-...`),
atau `id` temuan advisory (`agf1-...`) dari laporan JSON `scan`. Bisa juga
aturan antguard (`AG-LOCK-...`, `AG-CI-...`, `AG-DEPCONF-...`, atau
`AG-REL-001`): jawabannya adalah apa yang dilaporkan aturan itu, temuannya
di project, dan apa yang tidak bisa diperiksanya. Hanya `AG-CI-002` dan
`AG-REL-001` yang memerlukan database kerentanan, dan exit code-nya 3 bila
database itu tidak ada.

Untuk setiap versi paket yang terdampak ditampilkan aliasnya, versi
perbaikan yang dipublikasikan beserta yang terendah di atas versi
terpasang, buktinya (range terdampak, identitas paket, sumber advisory,
file), dependency path sebagai tree, konteks risiko (level dan aturannya,
CVSS dengan vector dan apakah skornya dihitung antguard, rating yang
dinyatakan GitHub untuk record tanpa vector, CISA KEV dengan
pemakaian ransomware), dan lima dimensi confidence. EPSS, reachability,
dan provenance belum tersedia dan ditampilkan apa adanya. Setelah itu ada
[saran upgrade](#saran-upgrade).

Field JSON `status` menyebut jawabannya:

| `status` | Arti | Exit code |
| --- | --- | --- |
| `affected` | Setidaknya satu versi paket terdampak. | `0` |
| `undetermined` | Paket yang disebut terpasang, tetapi advisory-nya tidak bisa dievaluasi untuk versinya. | `3` |
| `not_checked` | Paket yang disebut dideklarasikan, tetapi versi terpasangnya tidak diketahui. Termasuk GitHub Actions yang di-pin ke commit atau ke nama yang bisa dipindah. Atau paket itu dipasang dari sumber selain registry publik, dengan versi di luar range terdampak. | `3` |
| `no_database` | Database kerentanan tidak ada. | `3` |
| `unknown` | ID tidak ada di database maupun di antara temuan. Kerentanannya tetap mungkin ada. | `3` |
| `withdrawn` | Advisory ditarik oleh penerbitnya. | `0` |
| `not_affected` | Versi terpasang di luar range terdampak. Ini bukan bukti bahwa paketnya aman. | `0` |
| `package_absent` | Tidak ada file yang di-scan yang menyebut paket advisory itu. | `0` |
| `rule_findings` | Aturan lockfile itu punya temuan. | `0` |
| `rule_no_findings` | Aturan lockfile itu tidak punya temuan. Yang tidak bisa diperiksanya ada di `lockfile_integrity.not_checked`. | `0` |

Penjelasan bukan putusan policy: exit code-nya `0` juga ketika project
terdampak. Pakai `antguard scan` untuk menggagalkan build. Apa pun
statusnya, exit code-nya `3` bila jawabannya tidak bisa dianggap lengkap:
ada file yang tidak dibaca, atau database tidak memuat data ekosistem yang
dipakai atau basi di CI atau mode air-gapped. Celah yang diakui di
konfigurasi diterima seperti pada `scan`.

`--output json` mencetak `tool`, `target`, `query` (`input`, `kind`, `id`),
`status`, `advisories[]` (record di database), `kev[]`, `kev_available`,
`findings[]` (seperti `scan`, ditambah `minimum_fixed_version`, `depth`,
`paths_total`, `paths_total_exact`), `remediations[]`, `undetermined[]`, `not_checked[]`,
`not_affected[]` (dengan `upper_bounds[]`, `git_ranges_set_aside[]`, dan `same_package_file[]`, yaitu advisory yang mencatat hash di file yang di-scan), `unnamed_dependencies`, `not_available[]`, `compromise`
(hanya paket berbahaya, seperti pada `scan`), `lockfile_integrity` (hanya untuk aturan, seperti pada `scan`), `database`,
`coverage` (`complete`, `files`, `scanned`, `gaps[]`, `skipped[]`, `exclusions[]`), `exit`,
dan `attribution`. Formatnya dijelaskan oleh sebuah
[JSON Schema](../api/explain-report.v1.schema.json).

## antguard why

```bash
antguard why <paket> [path] [--output text|json]
```

Menampilkan kenapa suatu paket ada di project: setiap versinya, file
asalnya, direct atau transitive, scope dan kedalamannya, serta sampai 10
dependency path per versi beserta jumlah yang tidak ditampilkan. Bila suatu
paket direct di satu file dan transitive di file lain, setiap file
ditampilkan dengan hubungannya sendiri. Perintah ini tidak butuh database dan tidak menyatakan apa pun soal kerentanan.

`<paket>` adalah nama (`lodash`, `@babel/core`), nama dengan versi
(`lodash@4.17.21`), atau Package URL (`pkg:pypi/requests`). Nama dicari di
setiap ekosistem dengan aturan nama masing-masing: nama Python
dinormalisasi, nama lain harus sama persis.

Field JSON `status` bernilai `found`, `other_versions` (ada, tetapi bukan
versi yang ditanyakan), `declared_only` (dideklarasikan tanpa versi yang
ditentukan file), atau `not_found`. Semuanya keluar dengan `0`; exit
code-nya `3` bila ada file yang tidak dibaca. `--output json` mencetak
`tool`, `target`, `query`, `status`, `packages[]` (seperti `scan`, ditambah
`depth`, `unresolved`, `locations[]` (`path`, `line`, `relationship` di file
itu), `paths`, `paths_total`,
`paths_total_exact`), `other_versions[]`, `declared[]`,
`unnamed_dependencies`, `coverage`, `exit`, dan `attribution`. Formatnya dijelaskan oleh sebuah
[JSON Schema](../api/why-report.v1.schema.json).

Pada kedua perintah, dependency path berasal dari graph gabungan semua file
project. `paths_total_exact` bernilai `false` bila path terlalu banyak untuk
dihitung; `paths_total` lalu berarti batas bawah. Teks dari advisory dan
lockfile dicetak dengan karakter kontrol, ANSI, dan bidirectional yang sudah
di-escape.

## Flag global

| Flag | Arti |
| --- | --- |
| `--config <file>` | File konfigurasi. Bawaan: `.antguard.yaml` di direktori saat ini, jika ada. File di direktori yang di-scan tidak dibaca; sebuah peringatan menyebutnya. |
| `--lang en\|id` | Bahasa antarmuka. |
| `--ci` | Mode CI: output non-interaktif tanpa warna; database kerentanan yang basi menggagalkan proses (lihat [kesegaran](#kesegaran)). |
| `--airgapped` | Mode air-gapped: jangan pernah memakai jaringan untuk database kerentanan dan terapkan `db.max_age` (lihat [mode air-gapped](#mode-air-gapped)). |
| `--no-color` | Matikan warna ANSI. |
| `-q, --quiet` | Log hanya error. |
| `-v, --verbose` | Log pesan informasi. |
| `--debug` | Log pesan debug. |
| `-h, --help` | Tampilkan bantuan perintah. |
| `--version` | Cetak versi; hanya tanpa perintah. |

`--quiet`, `--verbose`, dan `--debug` tidak bisa dipakai bersamaan. Log
ditulis ke stderr dalam bentuk `key=value` untuk diagnosa dan tidak
diterjemahkan.

## Konfigurasi

Pengaturan dibaca dari sumber berikut. Sumber yang lebih bawah menimpa
sumber di atasnya:

1. Nilai bawaan.
2. File konfigurasi: `--config`, jika tidak ada `ANTGUARD_CONFIG`, jika
   tidak ada `.antguard.yaml` di direktori saat ini (bila file itu ada).
   File yang disebut secara eksplisit wajib ada. File lebih dari 1 MiB
   ditolak.
3. Variabel lingkungan konvensional: `CI` (`true`, `1`, `yes`, `y`, atau `on` mengaktifkan mode CI)
   dan `NO_COLOR` (nilai apa pun yang tidak kosong mematikan warna).
4. Variabel lingkungan `ANTGUARD_*`.
5. Flag baris perintah yang diberikan secara eksplisit.

| Key di `.antguard.yaml` | Variabel lingkungan | Flag | Bawaan |
| --- | --- | --- | --- |
| `lang` | `ANTGUARD_LANG` | `--lang` | dari locale sistem |
| `ci` | `ANTGUARD_CI` (dan `CI`) | `--ci` | `false` |
| `no_color` | `ANTGUARD_NO_COLOR` (dan `NO_COLOR`) | `--no-color` | `false` |
| `log_level` (`error`, `warn`, `info`, `debug`) | `ANTGUARD_LOG_LEVEL` | `-q`, `-v`, `--debug` | `warn` |
| `db.mode` (`online`, `airgapped`) | `ANTGUARD_DB_MODE` | `--airgapped` | `online` |
| `db.max_age` (misalnya `7d`, `36h`, `1d12h`) | `ANTGUARD_DB_MAX_AGE` | tidak ada | tidak diisi: batas bawaan |
| `minimum_release_age` (misalnya `7d`, `36h`; `0` mematikannya; maksimal `90d`; lihat [cooldown rilis](release-cooldown.id.md)) | `ANTGUARD_MINIMUM_RELEASE_AGE` | tidak ada | `3d` |
| `registry_lookup` (`true` mengizinkan `antguard scan` bertanya tanggal rilis ke registry npm, dan provenance ke npm dan PyPI; lihat [lookup registry](network.id.md#lookup-registry)) **tidak bisa diatur di file** | `ANTGUARD_REGISTRY_LOOKUP` | `--registry-lookup` | `false` |
| `scope.acknowledge_unsupported` (daftar `path`, `reason`, `expires`; lihat [antguard scan](#antguard-scan)) | tidak ada | tidak ada | kosong |
| `scope.exclude` (daftar `path`, `reason`, `expires`; lihat [antguard scan](#antguard-scan)) | tidak ada | tidak ada | kosong |
| `registries.npm`, `registries.pypi`, `registries.cargo` (daftar URL https; lihat [integritas lockfile](#integritas-lockfile)) | tidak ada | tidak ada | registry publik |
| `public_mirrors.npm`, `public_mirrors.pypi`, `public_mirrors.cargo` (daftar URL https; lihat [mirror publik](#mirror-publik)) | tidak ada | tidak ada | kosong |
| `policy.fail_severity` (`critical`, `high`, `medium`, `low`) dan `policy.exceptions` (daftar `rule`, `package`, `reason`, `expires`); lihat [policy](policy.id.md) | tidak ada | tidak ada | `high`, tanpa pengecualian |
| `internal_packages.npm`, `internal_packages.pypi`, `internal_packages.cargo` (daftar nama; lihat [dependency confusion](#dependency-confusion)) | tidak ada | tidak ada | kosong |

Contoh: jika lingkungan berisi `CI=true`, `ANTGUARD_CI=false` atau
`--ci=false` mematikan mode CI lagi. Dengan cara yang sama,
`--airgapped=false` mematikan mode air-gapped yang diatur di file atau
lingkungan.

```yaml
# .antguard.yaml
db:
  mode: airgapped
  max_age: 7d
```

`db.max_age` menerima hari (`d`) serta satuan `h`, `m`, `s`; nilainya harus
lebih dari nol dan paling lama 366 hari.

```yaml
# .antguard.yaml: paket hanya boleh berasal dari registry ini
registries:
  npm:
    - https://registry.npmjs.org
    - https://npm.example.com/repository/internal
  pypi:
    - https://pypi.example.com/simple
    - https://pypi.example.com/packages # lokasi file paket
```

URL di `registries` harus memakai `https` dan tidak boleh memuat kredensial,
query, atau fragment. Setiap URL di bawah path-nya diizinkan. Host indeks
dan host file dicantumkan terpisah. Ekosistem yang tidak dikenal atau daftar
kosong adalah error.

### Mirror publik

Bila paketmu berasal dari mirror atau proxy registry publik, nyatakan di
konfigurasi:

```yaml
# .antguard.yaml
public_mirrors:
  npm:
    - https://repo.example.com/api/npm/npm-public
  pypi:
    - https://repo.example.com/api/pypi/pypi-public # indeks
    - https://files.example.com/pypi-public # file, bila di host lain
```

Paket dari URL ini lalu dicocokkan dengan advisory dan
[cooldown rilis](release-cooldown.id.md) seperti paket dari registry publik.

- **Deklarasikan hanya mirror murni.** Repositori yang menggabungkan paket
  internal dan publik di satu URL bukan mirror: paket internal akan dianggap
  paket publik yang bernama sama. URL tanpa path mendeklarasikan seluruh
  host.
- **Ini tidak mengizinkan registry.** Cantumkan juga di `registries`, atau
  aturan [integritas lockfile](#integritas-lockfile) melaporkannya.
- **Nama internal.** Paket yang dideklarasikan di `internal_packages` tetapi
  diambil dari mirror adalah temuan
  [dependency confusion](#dependency-confusion).
- **Cakupannya.** Aturan URL-nya sama dengan `registries`. Paket yang dicatat
  dengan `http` tidak dianggap berasal dari mirror. Deklarasi yang kosong,
  tumpang tindih, atau salah eja adalah error.
- **Hanya file ini yang berlaku.** `.npmrc`, `pip.conf`, dan opsi indeks di
  file requirements tidak pernah membuat registry dipercaya. Tinjau perubahan
  `.antguard.yaml` seperti kode; laporan mencantumkan setiap mirror yang
  dideklarasikan.

Lihat [ADR-0045](adr/0045-declared-public-mirrors.md).

### Pengaturan yang diabaikan

Pengaturan yang tidak berpengaruh menimbulkan peringatan di stderr, juga
dengan `--quiet`. Nilainya tidak pernah ditampilkan dan exit code tidak
berubah. Output JSON `scan`, `explain`, `why`, dan `db status` mencantumkan
hal yang sama di `config_warnings[]`, dengan `code` dan, bila ada, `file`,
`name`, dan `suggestion`:

| Kode | Arti |
| --- | --- |
| `unknown_key` | File berisi key yang tidak tercantum di atas. |
| `dotted_key` | File berisi key seperti `db.mode:`, bukan `mode:` di bawah `db:`. |
| `unknown_variable` | Variabel `ANTGUARD_*` itu tidak ada. |
| `file_only_key` | Variabel `ANTGUARD_*` menyebut key yang hanya bisa diatur di file. |
| `not_from_file` | File punya key yang hanya bisa diatur lewat variabel `ANTGUARD_*` atau flag: `registry_lookup`. |
| `unused_file` | Direktori yang di-scan punya `.antguard.yaml` yang bukan file yang dipakai. File itu tidak dibaca. |
| `wrong_file_name` | Direktori tempat `antguard` dijalankan punya `.antguard.yml`. Hanya `.antguard.yaml` yang dibaca. |

Key yang tidak dikenal di bawah `policy` adalah error (exit `3`,
`POLICY_INVALID`). Lihat [ADR-0060](adr/0060-ignored-settings.md). File atau nilai yang tidak valid menghasilkan exit code `2` dengan alasan `CONFIG_INVALID`.

## Exit code

Tindakan untuk setiap kode dijelaskan di [kode exit](exit-codes.id.md).
Kodenya stabil dan aman dipakai di skrip maupun CI:

| Kode | Arti |
| --- | --- |
| `0` | Berhasil: proses selesai dan tidak ada policy yang gagal. |
| `1` | Policy gagal. |
| `2` | Error penggunaan: flag, argumen, perintah, atau konfigurasi tidak valid. |
| `3` | Tidak lengkap: error scan, cakupan tidak didukung, database tidak ada, basi, atau tidak terverifikasi, pembaruan database gagal, policy tidak valid, proses dibatalkan, atau error internal. |

Jika beberapa kondisi terjadi bersamaan, kode berprioritas tertinggi yang
dipakai: `2` > `3` > `1` > `0`. Kegagalan policy tidak pernah menyembunyikan
cakupan yang tidak lengkap. Laporan mesin mencantumkan setiap kondisi di
`exit.reasons[]`, masing-masing dengan `code` yang stabil:

| Alasan | Exit code | Arti |
| --- | --- | --- |
| `POLICY_FAIL` | 1 | Sebuah aturan policy gagal. |
| `USAGE_ERROR` | 2 | Flag, argumen, atau perintah tidak valid. |
| `CONFIG_INVALID` | 2 | File atau nilai konfigurasi tidak valid. |
| `COVERAGE_UNSUPPORTED` | 3 | File atau ekosistem dalam cakupan tidak didukung dan tidak diakui. |
| `PARSE_ERROR` | 3 | File yang didukung gagal di-parse. Tidak diterima oleh `--allow-partial`. |
| `SCAN_ERROR` | 3 | Scan gagal karena sebab lain. |
| `SCOPE_EMPTY` | 3 | Ada path yang dikecualikan dengan `scope.exclude` dan tidak ada file ter-scan yang tersisa. Tidak diterima oleh `--allow-partial`. |
| `DB_MISSING` | 3 | Database kerentanan tidak tersedia. |
| `DB_STALE` | 3 | Database kerentanan melewati batas kesegaran. |
| `DB_UNVERIFIED` | 3 | Database kerentanan tidak dapat diverifikasi. |
| `DB_UPDATE_FAILED` | 3 | Database kerentanan gagal diperbarui: sumber tidak terjangkau, error HTTP atau data tidak valid, pembaruan lain pada database yang sama sedang berjalan, bundel lebih tua daripada database, atau (Windows) file sedang dibuka proses lain. Database sebelumnya tidak diubah. |
| `MATCH_INCOMPLETE` | 3 | Untuk setidaknya satu paket, tidak bisa diputuskan apakah suatu advisory berlaku (misalnya range yang hanya berupa commit git). Subjeknya menyebut advisory dan paketnya. |
| `LOOKUP_NOT_FOUND` | 3 | ID yang diberikan ke `antguard explain` tidak ada di database kerentanan maupun di antara temuan project, jadi pertanyaannya tidak bisa dijawab. |
| `POLICY_INVALID` | 3 | Policy tidak dapat dimuat atau tidak valid. |
| `INTERRUPTED` | 3 | Proses dibatalkan (misalnya dengan Ctrl+C). |
| `INTERNAL_ERROR` | 3 | Terjadi error internal yang tidak terduga. |

Alasan yang tidak dikenal diperlakukan sebagai `3`, sehingga kondisi tak
terduga tidak pernah berubah menjadi sukses.

### Membatalkan proses (Ctrl+C)

Ctrl+C (SIGINT) atau SIGTERM pertama membatalkan perintah yang berjalan;
perintah berhenti dengan rapi dan keluar dengan kode `3` (alasan
`INTERRUPTED`): proses yang dibatalkan tidak lengkap dan tidak pernah
melaporkan sukses. Ctrl+C kedua langsung menghentikan proses dengan
perilaku bawaan sistem operasi (di shell Unix biasanya status `130`).

## Database kerentanan

Scan dicocokkan dengan database SQLite lokal, secara default
`vulndb.sqlite` di direktori cache antguard (`~/.cache/antguard` di Linux,
`~/Library/Caches/antguard` di macOS, `%LocalAppData%\antguard` di
Windows). `--db-path <file>` memilih file lain.

### `antguard db update`

```
antguard db update --source osv-direct --ecosystem Go --ecosystem crates.io
```

| Flag | Arti |
| --- | --- |
| `--source osv-direct` | Membaca ekspor resmi [OSV.dev](https://google.github.io/osv.dev/data/#data-dumps) per ekosistem secara langsung. `--source` wajib diisi; nilai lainnya `ghsa` dan `ghsa-malware` (lihat [GitHub Advisory Database](#github-advisory-database)), `cisa-kev` (lihat [CISA KEV](#cisa-kev)) dan `release-index` (lihat [Indeks rilis](#indeks-rilis)). Distribusi database bertanda tangan direncanakan. |
| `--ecosystem <nama>` | Wajib untuk `osv-direct`, bisa diulang. Nama ekosistem OSV seperti di [ecosystems.txt](https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt), misalnya `Go`, `npm`, `PyPI`, `Maven`, `crates.io`, `RubyGems`, `NuGet`, `Packagist`, `"GitHub Actions"`. Huruf besar/kecil diabaikan. Nama yang tidak dikenal adalah error penggunaan (exit `2`). |
| `--db-path <file>` | File database yang diperbarui. Dibuat jika belum ada. |
| `--fresh` | Bangun database baru alih-alih memperbarui salinan database yang ada. Pakai untuk mengganti database yang tidak bisa dibaca. |
| `-o, --output text\|json` | Format output. |

Yang dilakukan:

- Mengunduh `<ekosistem>/all.zip` untuk setiap ekosistem (host, data yang
  dikirim, dan batasnya ada di [perilaku jaringan](network.id.md)). Ekspor yang tidak
  berubah sejak pembaruan terakhir (ETag sama) tidak diunduh ulang.
- Mengubah setiap record ke model advisory kanonik: alias, paket terdampak
  beserta range, event, dan versi, vektor severity per sumber, rating yang
  dinyatakan GitHub dengan kata, record yang
  ditarik (withdrawn), record paket berbahaya (`MAL-*`, atau record dengan
  alias `MAL-*`), referensi, dan CWE. Record OSV asli disimpan apa adanya.
  Tidak ada yang dikarang: tanggal yang tidak ada tetap tidak diketahui, dan
  skor severity tetap "tidak tersedia" karena OSV mempublikasikan vektor,
  bukan skor.
- Melewati (dan menghitung) record yang tidak mengikuti skema OSV, bukan
  menyimpannya sebagian.
- Mencatat URL sumber, waktu pengambilan, dan lisensi data untuk setiap
  advisory, serta waktu pengambilan dan waktu modifikasi di sumber untuk
  setiap ekosistem.
- Bekerja pada salinan database dan mengganti file secara atomik hanya
  setelah impor selesai dan salinan lolos pemeriksaan integritas. Pembaruan
  yang gagal atau dibatalkan tidak mengubah database sebelumnya dan keluar
  dengan kode `3` (`DB_UPDATE_FAILED` atau `INTERRUPTED`).
- Mengambil lock eksklusif pada `<database>.lock` sebelum menghubungi
  jaringan dan menahannya sampai file baru terpasang. `db update` kedua
  pada database yang sama langsung gagal dengan kode `3`
  (`DB_UPDATE_FAILED`) tanpa mengubah apa pun; jalankan lagi setelah yang
  pertama selesai. Lock ini adalah lock file sistem operasi yang lepas
  otomatis jika prosesnya mati, jadi crash tidak pernah meninggalkan
  database terkunci. File `.lock` sengaja tetap ada di samping database.
- Pembaca tidak mengambil lock. Di Linux dan macOS, scan atau `db status`
  yang sedang membuka database tetap membaca file yang dibukanya, dan
  proses berikutnya melihat file baru. Windows tidak mengizinkan penggantian
  file yang sedang dibuka proses lain: pembaruan mencoba ulang selama
  sekitar 3 detik lalu keluar dengan kode `3` (`DB_UPDATE_FAILED`) dengan
  pesan bahwa file sedang dipakai; database sebelumnya tidak diubah. Tutup
  scan yang sedang berjalan lalu perbarui lagi.
- Ditolak dalam [mode air-gapped](#mode-air-gapped) (exit `2`) sebelum ada
  request jaringan apa pun.

Data yang diperoleh dengan cara ini hanya dilindungi HTTPS dan checksum yang
dipublikasikan sumbernya; tidak ada perlindungan tanda tangan, rollback,
atau freeze, dan output menyebutkannya.

Record yang sudah ada di database tetap tersimpan jika hilang dari ekspor
berikutnya (OSV menandai advisory yang ditarik sebagai withdrawn, bukan
menghapusnya). Pakai `--fresh` untuk membangun ulang database dari ekspor
terbaru.

`--output json` mencetak satu objek JSON untuk setiap sumber. Bentuknya
bergantung pada sumbernya, yang disebut di field `source`: `osv-direct`,
`ghsa` atau `ghsa-malware` (bentuknya sama), `cisa-kev`, atau
`release-index`. Semua bentuk dijelaskan oleh satu
[JSON Schema](../api/db-update.v1.schema.json). Pembaruan yang gagal tidak
mencetak objek JSON, hanya pesan error di stderr dan exit code.

### `antguard db build`

```
antguard db build --ecosystem npm --ecosystem PyPI --db-path ./vulndb.sqlite
```

Membangun database baru dari sumber aslinya, tanpa data dari database
sebelumnya. Ini bentuk singkat dari `db update --source osv-direct --fresh` yang
dilanjutkan `db update --source cisa-kev`, dengan satu perbedaan: filenya muncul
hanya bila semua sumber selesai diimpor. Pakai untuk membuat database terpisah,
misalnya untuk [diekspor](#bundel-offline) atau dibandingkan dengan database
lain. Untuk menjaga database tetap baru, pakai `db update` yang hanya mengunduh
perubahan. Perintah itu juga bisa menambahkan sumber lain ke database baru ini.

| Flag | Arti |
| --- | --- |
| `--ecosystem <nama>` | Wajib, bisa diulang, seperti pada `osv-direct`. |
| `--db-path <file>` | File yang dibuat. |
| `--replace` | Izinkan file yang sudah ada. Datanya tidak disimpan. Tanpa flag ini, file yang sudah ada adalah error (exit `2`). |
| `-o, --output text\|json` | Format keluaran, lihat [JSON Schema](../api/db-build.v1.schema.json). |

Kegagalan, lock pembaruan, dan [mode air-gapped](#mode-air-gapped) berlaku
seperti pada `db update`.

### GitHub Advisory Database

```
antguard db update --source ghsa
antguard db update --source ghsa-malware
```

Membaca advisory langsung dari GitHub, di samping salinannya di ekspor OSV.
Kedua sumber tidak membutuhkan akun, dan antguard tidak pernah membaca atau
mengirim token GitHub.

| Sumber | Isi |
| --- | --- |
| `ghsa` | Semua advisory yang sudah ditinjau GitHub, untuk semua ekosistem termasuk GitHub Actions, dari repositori publik (satu arsip, sekitar 152 MiB; tidak diunduh lagi selama tidak berubah). |
| `ghsa-malware` | Advisory paket berbahaya, yang tidak ada di repositori itu, dari API publik: awalnya 14 hari terakhir, setelah itu perubahan sejak pembaruan terakhir. |

Cara kerja keduanya sama dengan `osv-direct`: pada salinan database, di
bawah lock pembaruan, ditolak dalam mode air-gapped, dan kegagalan tidak
mengubah database serta keluar dengan `3` (`DB_UPDATE_FAILED`).
`--ecosystem`, `--fresh`, dan `--window` tidak berlaku (exit `2`).

- **Melengkapi OSV, bukan menggantikannya.** Tambahannya terutama waktu:
  advisory baru atau yang berubah ada di GitHub beberapa jam sebelum masuk
  ekspor OSV. Scan tetap membutuhkan `osv-direct` untuk setiap ekosistem
  project dan melaporkan `DB_MISSING` tanpanya.
- **Satu kerentanan tetap satu temuan.** Setiap sumber menyimpan record,
  data asli, dan asal-usulnya sendiri, dan pembaruan hanya menyentuh record
  sumbernya sendiri. Scan menggabungkan record dengan ID yang sama atau
  alias yang sama; `antguard explain` menampilkan masing-masing.
- Advisory dianggap ditarik hanya bila semua sumber yang memilikinya sudah
  menariknya. Temuan dianggap berbahaya (malicious) bila salah satu
  recordnya demikian.
- Setelah diimpor, `ghsa` dan `ghsa-malware` memakai batas
  [kesegaran](#kesegaran) 24 jam seperti ekspor OSV: perbarui sesering itu.
- Arsip yang lebih tua dari yang tersimpan ditolak. Advisory yang tidak
  lagi tercantum sebagai sudah ditinjau, tetapi tidak ditarik, tetap
  disimpan dan disebut dalam peringatan.
- GitHub menjawab 60 permintaan API per jam per alamat jaringan. Bila habis
  saat `ghsa-malware` berjalan, yang sudah dibaca disimpan, peringatan
  menyebut sampai kapan datanya lengkap, dan sumber itu dianggap terkini
  hanya sampai waktu tersebut; jalankan lagi setelah satu jam. Di JSON:
  `complete` dan `reached`.
- Range versi malware yang tidak bisa dibaca antguard dianggap mencakup
  semua versi.

Batasan: advisory yang belum ditinjau tidak diimpor (hampir tidak ada yang
menyebut nama paket). Advisory malware yang lebih lama hanya berasal dari
OSV. Impor mencakup semua
ekosistem dan bisa menambah beberapa ratus MiB ke database. Data hanya
dilindungi HTTPS: GitHub tidak menerbitkan checksum atau tanda tangan
untuknya.

### CISA KEV

```
antguard db update --source cisa-kev
```

Mengunduh [katalog CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
(feed JSON resmi, sekitar 2 MiB) dan menggantikan salinan yang tersimpan di
database. Cara kerjanya sama dengan `osv-direct`: pada salinan database, di
bawah lock pembaruan, ditolak dalam mode air-gapped, dan kegagalan tidak
mengubah database serta keluar dengan `3` (`DB_UPDATE_FAILED`).
`--ecosystem` dan `--fresh` tidak berlaku (exit `2`).

- Katalog divalidasi ketat terhadap
  [skema yang dipublikasikan](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json):
  `count` yang berbeda dari jumlah entri, ID CVE ganda, tanggal yang bukan
  `YYYY-MM-DD`, `knownRansomwareCampaignUse` selain `Known` atau `Unknown`
  (antguard mewajibkan field ini), ID CVE atau CWE yang salah bentuk, key
  JSON ganda, atau UTF-8 yang tidak valid membuat seluruh katalog ditolak.
  Tidak ada nilai yang diisi atau ditebak. Field yang tidak dikenal antguard
  diizinkan, sesuai skema, dan dicatat di log.
- Setiap entri disimpan apa adanya: ID CVE, vendor, produk, nama, tanggal
  ditambahkan, deskripsi, tindakan yang diwajibkan, tenggat, penggunaan
  ransomware, forensic triage (jika ada), catatan, dan CWE. Entri yang
  sudah keluar dari katalog dihapus.
- Katalog yang lebih tua dari yang tersimpan (menurut `dateReleased`)
  ditolak, supaya salinan lama atau yang diputar ulang tidak bisa
  menggantikan data yang lebih baru.
- Katalog yang tidak berubah (ETag atau Last-Modified sama) tidak diunduh
  lagi; waktu pengambilan tetap diperbarui.
- Sumbernya dicatat sebagai `cisa-kev` dengan batas
  [kesegaran](#kesegaran) 24 jam, dan lisensinya sebagai `CC0-1.0`.

KEV mencantumkan vendor dan produk, bukan paket. Entri terhubung ke
advisory lewat ID CVE: sebuah entri **terpetakan** bila minimal satu
advisory di database yang tidak ditarik (withdrawn) memakai CVE itu sebagai
ID atau alias. Setelah setiap pembaruan perintah ini mencetak cakupan
tersebut: CVE KEV yang terpetakan dan tidak, hal yang sama untuk entri yang
diketahui dipakai kampanye ransomware, dan CVE terpetakan per ekosistem (di
JSON: `coverage.entries`, `mapped`, `unmapped`, `ratio`,
`ransomware_known`, `by_ecosystem`). Cakupan bergantung pada ekosistem yang
kamu impor, jadi impor ekosistem sebelum atau sesudah KEV; `db status`
selalu menampilkan nilai terkini.

Sebagian besar entri KEV adalah produk vendor dan perangkat jaringan, bukan
paket open-source, jadi cakupannya rendah dan tanda KEV pada temuan
dependency jarang muncul. Temuan tanpa tanda KEV tidak berarti aman, dan
AntTechGuardian bukan perlindungan anti-ransomware.

Data KEV hanya dilindungi HTTPS: CISA tidak mempublikasikan checksum atau
tanda tangan untuk feed ini.

### Indeks rilis

```
antguard db update --source release-index --ecosystem Go --ecosystem PyPI --ecosystem crates.io
```

Membangun indeks versi yang baru dipublikasikan, yang dibaca oleh cooldown
rilis, sehingga pertanyaan "seberapa tua versi ini?" bisa dijawab offline.
Cara kerjanya sama dengan sumber lain: pada salinan database, di bawah lock
update, ditolak di mode air-gapped, dan kegagalan membuat database tidak
berubah serta keluar dengan `3` (`DB_UPDATE_FAILED`).

| Flag | Arti |
| --- | --- |
| `--ecosystem <nama>` | Wajib, bisa diulang: `Go`, `PyPI`, atau `crates.io` (huruf besar/kecil diabaikan). Ekosistem lain adalah error penggunaan (exit `2`); npm tidak menyediakan feed massal tanggal publikasi. |
| `--window <umur>` | Seberapa jauh ke belakang indeks menjangkau, misalnya `14d`, untuk semua ekosistem di run itu. Maksimal `90d`. Bawaan: `7d` untuk Go, `30d` untuk PyPI dan crates.io. |

- **Go** dibaca dari [module index](https://index.golang.org/), catatan
  publik kapan mirror modul Go pertama kali menyajikan setiap versi. Waktu
  itu dipakai sebagai waktu publikasi: tidak pernah lebih awal dari waktu
  commit atau tag yang ditentukan penulisnya, sehingga sebuah versi hanya
  bisa tampak lebih baru, bukan lebih tua. Hanya versi bertag yang
  diindeks; pseudo-version (satu per commit) tidak, dan cooldown tidak bisa
  menilainya. Indeksnya besar: 30 hari sekitar 7.000 request
  (kira-kira tiga jam) pada kali pertama, karena itu bawaannya 7 hari,
  sekitar seperempatnya. Update berikutnya melanjutkan dari posisi terakhir.
  Cooldown (`minimum_release_age`) yang lebih panjang dari 7 hari
  membutuhkan `--window` yang lebih panjang di setiap update; tanpa itu scan
  melaporkan versi Go sebagai tidak diperiksa.
- **PyPI** dibaca dari changelog antarmuka XML-RPC PyPI
  (`changelog_since_serial`); waktu publikasi sebuah versi adalah waktu
  event `new release`-nya. Nama dinormalisasi dan versi diubah ke bentuk
  kanonis PEP 440, sama seperti scanner. Run pertama mencari titik awal
  dengan sekitar 25 request kecil.
- **crates.io** dibaca dari
  [dump database](https://crates.io/data-access) harian. Hanya file yang
  diperlukan dari arsip itu yang diunduh, tetapi ukurannya besar: sekitar
  1,8 GiB untuk setiap dump baru (kira-kira tiga menit pada 10 MB/detik,
  memori 400 MB), berapa pun jendelanya. Jika dump masih sama dengan yang
  tersimpan, update hanya butuh satu detik. Periode yang tercakup berakhir
  saat dump dibuat, yang bisa lebih dari sehari lalu; jendela yang dimulai
  setelah itu adalah error. Nama dibandingkan tanpa membedakan huruf
  besar/kecil serta `-` dan `_`, sama seperti crates.io. Versi yang di-yank
  tetap dimasukkan, karena yank tidak membatalkan publikasi, dan ditandai
  supaya tidak [disarankan](#saran-upgrade).
- Tidak ada request yang menyebut nama paket. Setiap respons divalidasi dan
  dibatasi; feed yang mundur waktunya, melaporkan rilis di masa depan, atau
  tidak bisa maju membuat update ditolak.
- Ekosistem yang indeks tersimpannya masih mencakup jendela yang diminta
  dilanjutkan dari posisi terakhir; selain itu (run pertama, jendela lebih
  panjang, ada celah) dibaca ulang. Versi yang lebih tua dari jendela
  dihapus, dan awal periode yang tercakup ikut maju: update tanpa `--window`
  memangkas indeks Go 30 hari menjadi 7 hari.
- Dua peringatan di stderr menyangkut jendela ini. Keduanya muncul sebelum
  unduhan dimulai, jadi kamu masih bisa membatalkan dan mempertahankan indeks
  yang tersimpan, dan tidak mengubah exit code. Di JSON keduanya ada di
  `ecosystems[].warnings` (kosong bila tidak ada):

  | `code` | Arti |
  | --- | --- |
  | `window_cuts_index` | Jendela update sebelumnya lebih panjang, dan sisa indeksnya dihapus. `previous_window_seconds` adalah jendela itu. Tidak dilaporkan untuk pembangunan ulang dengan `--fresh`, dan untuk update pertama atas indeks yang ditulis antguard versi lama, karena indeks itu tidak menyebut jendela yang dipakai saat dibangun. |
  | `window_below_cooldown` | Jendela lebih pendek dari `minimum_release_age` (`minimum_release_age_seconds`) pada konfigurasi yang dipakai, jadi cooldown akan melaporkan versi yang lebih lama sebagai tidak diperiksa. |
- Sumbernya dicatat sebagai `release-index/go`, `release-index/pypi`, dan
  `release-index/crates.io`
  dengan batas [kesegaran](#kesegaran) 24 jam, dan lisensinya
  `NOASSERTION` (registry tidak menerbitkan lisensi untuk feed ini). Scan
  tidak bergantung padanya; hanya cooldown yang bergantung.

Apa yang bisa dan tidak bisa dijawab indeks: versi yang ada di indeks
dipublikasikan pada waktu yang tersimpan. Versi yang tidak ada tidak
dipublikasikan di dalam periode yang tercakup, jadi ia lebih tua dari
periode itu hanya jika periodenya cukup jauh ke belakang; jika tidak,
umurnya tidak diketahui dan cooldown wajib menyatakannya. Versi yang
dipublikasikan setelah update terakhir tidak dikenal indeks, sama seperti
advisory yang lebih baru tidak dikenal database. Untuk crates.io indeksnya
lebih lengkap: semua versi yang sudah ada saat dump dibuat ikut didaftar,
sehingga versi yang terbit sesudahnya dilaporkan tidak diketahui dan tidak
pernah dikira versi lama (`all_versions_listed` di output JSON). Karena
itulah batas kesegaran 24 jam boleh dihitung sejak update terakhir yang
berhasil, walaupun dump itu sendiri bisa berumur sampai sehari.

Feed hanya dilindungi HTTPS; tidak ditandatangani.

### `antguard db status`

Menampilkan path database, versi skema, waktu pembaruan terakhir, jumlah
advisory, ukuran file, kesegaran setiap sumber (`osv-direct/<ekosistem>`,
`ghsa`, `ghsa-malware`, `cisa-kev`, `release-index/<ekosistem>`), katalog KEV yang tersimpan
(versi, waktu rilis, jumlah entri, entri yang diketahui dipakai ransomware,
cakupan pemetaan), indeks rilis per ekosistem (periode yang tercakup,
jumlah rilis, cakupan, jendela update terakhir), dan lisensi data
setiap sumber beserta atribusinya. Untuk setiap sumber
ditampilkan umurnya, batas yang berlaku, dan apakah sumber itu basi, serta
kesegaran keseluruhan dan kebijakan yang berlaku (lihat
[kesegaran](#kesegaran)). `-o json` mencetak isi yang sama sebagai objek
JSON stabil dengan objek `freshness` (`state`: `fresh`, `stale`, atau
`missing`; `mode`, `ci`, `enforced`, `max_age_override`, `relaxed`,
`evaluated_at`), per sumber `age_seconds`, `max_age_seconds`, `limit_feed`,
`feeds`, `stale`, dan `clock_skew`, objek `kev` (`catalog`, `coverage`;
tidak ada bila belum ada katalog yang tersimpan), array `release_index` (per
ekosistem `covered_from`, `covered_to`, `scope` `all` atau `tagged`,
`releases`, dan `window_seconds`, yaitu jendela update terakhir, tidak ada
bila tidak tercatat; kosong bila belum ada), objek `exit` dengan `code` dan
`reasons[]`, serta objek `attribution`. Formatnya dijelaskan oleh sebuah
[JSON Schema](../api/db-status.v1.schema.json). Tanpa database yang bisa
dibaca tidak ada objek JSON, hanya pesan error di stderr dan exit code.

Exit code: database yang tidak ada keluar dengan `3` (`DB_MISSING`),
database yang rusak dengan `3` (`DB_UNVERIFIED`). Database yang basi keluar
dengan `3` (`DB_STALE`) di CI dan dalam mode air-gapped, setelah laporan
dicetak, sehingga `antguard db status --ci` bisa menjaga pipeline sebelum
scan; dalam proses interaktif hanya muncul peringatan di stderr dan exit
code `0`.

### Kesegaran

Advisory, terutama laporan paket berbahaya, cepat kehilangan nilainya,
sehingga database punya umur maksimum. Umur sebuah sumber adalah waktu sejak
antguard terakhir berhasil mengambilnya; ekspor yang dilaporkan sumber
sebagai tidak berubah juga dihitung sebagai berhasil diambil. Waktu
modifikasi di sumber ditampilkan tetapi tidak dihitung: ekspor ekosistem
kecil bisa tidak berubah berbulan-bulan dan tetap mutakhir.

| Data yang dibawa sumber | Batas |
| --- | --- |
| Hanya advisory | 3 hari |
| Laporan paket berbahaya (`MAL-*`) atau katalog CISA KEV | 24 jam |
| Indeks rilis (hanya dinilai oleh [cooldown rilis](#cooldown-rilis)) | 24 jam |
| Jenis sumber yang tidak dikenal | 24 jam |

Setiap ekspor ekosistem OSV memuat laporan paket berbahaya ekosistem itu
bersama advisory-nya, jadi setiap sumber `osv-direct/<ekosistem>` memakai
batas 24 jam: di CI, jalankan `antguard db update` minimal sehari sekali,
atau di awal setiap pipeline (ekspor yang tidak berubah tidak diunduh
ulang). Sumber yang waktu pengambilannya lebih dari 5 menit di masa depan
dianggap basi karena umurnya tidak bisa diketahui; periksa jam sistem.

| Proses | Sumber basi | Database tidak ada atau tanpa sumber |
| --- | --- | --- |
| Interaktif | Peringatan, proses berlanjut | Exit `3` (`DB_MISSING`) |
| CI (`CI=true`, `ANTGUARD_CI=true`, atau `--ci`) | Exit `3` (`DB_STALE`) | Exit `3` (`DB_MISSING`) |
| Air-gapped (`--airgapped`) | Exit `3` (`DB_STALE`) | Exit `3` (`DB_MISSING`) |

Database yang tidak ada selalu gagal: tanpa data, hasil scan akan terlihat
bersih.

**Melonggarkan batas.** `db.max_age` (atau `ANTGUARD_DB_MAX_AGE`)
menggantikan kedua batas bawaan dengan satu nilai eksplisit. Tidak ada cara
lain untuk melonggarkannya. Pelonggaran ditampilkan di laporan teks dan
dicatat di laporan JSON (`max_age_override`, `relaxed: true`), jadi tidak
pernah diam-diam. Nilai 24 jam atau kurang tidak melonggarkan apa pun, dan
laporan hanya menyebut bahwa batasnya diatur.

### Mode air-gapped

Untuk mesin tanpa akses internet, aktifkan mode air-gapped dengan
`--airgapped`, `db.mode: airgapped`, atau `ANTGUARD_DB_MODE=airgapped`. Mode
ini mewajibkan `db.max_age` eksplisit yang sesuai dengan seberapa sering
database baru dibawa masuk (misalnya `7d`); tanpa itu konfigurasi tidak
valid (exit `2`, `CONFIG_INVALID`).

Dalam mode ini:

- Tidak ada perintah yang menghubungi jaringan untuk database kerentanan.
  `antguard db update` dan `antguard db build` ditolak dengan exit `2` sebelum
  ada request; tidak ada pemeriksaan online dalam bentuk apa pun.
- Database dibawa masuk sebagai file, yaitu
  [bundel offline](#bundel-offline): ekspor di mesin yang terhubung lalu
  impor di sini.
- Kesegaran diukur terhadap `db.max_age` dari waktu pengambilan yang
  tercatat di mesin yang terhubung, dan diterapkan (exit `3`, `DB_STALE`)
  di setiap proses, interaktif maupun CI. Laporan menampilkan mode dan
  batasnya.

### Bundel offline

```
# mesin yang terhubung
antguard db update --source osv-direct --ecosystem npm
antguard db export --offline-bundle antguard-db.tar.gz

# mesin air-gapped
antguard db import antguard-db.tar.gz --sha256 <checksum yang dicetak saat ekspor>
```

Bundel adalah satu file terkompresi berisi seluruh database. Kedua perintah
tidak memakai jaringan.

> **Bundel tidak ditandatangani.** Tidak ada isinya yang membuktikan siapa
> pembuatnya, atau bahwa data dan waktu pengambilannya asli. Checksum di
> dalamnya hanya menemukan kerusakan. `db export` mencetak SHA-256 filenya:
> kirim nilai itu ke mesin tujuan lewat jalur lain, misalnya telepon atau
> tiket, lalu berikan ke `--sha256`. Ini membuktikan bahwa filenya memang yang
> diekspor. Bundel bertanda tangan direncanakan
> ([ADR-0002](adr/0002-tuf-and-db-distribution.md)).

**Umur data tidak berubah.** [Kesegaran](#kesegaran) dihitung dari waktu setiap
sumber diambil di mesin yang terhubung, bukan dari waktu ekspor atau impor.
Jadi perbarui database sebelum mengekspor.

`antguard db export`:

| Flag | Arti |
| --- | --- |
| `--offline-bundle <file>` | Bundel yang ditulis. Wajib. File yang sudah ada tidak ditimpa (exit `2`). |
| `--db-path <file>` | Database yang diekspor. Tidak diubah. |
| `-o, --output text\|json` | Format keluaran, lihat [JSON Schema](../api/db-export.v1.schema.json). |

Database yang basi diekspor dengan peringatan; di CI dan mode air-gapped tidak
diekspor (exit `3`, `DB_STALE`). Database yang sama menghasilkan bundel yang
sama, byte demi byte, dengan versi antguard yang sama.

`antguard db import <bundel>`:

| Flag | Arti |
| --- | --- |
| `--sha256 <checksum>` | SHA-256 file yang diharapkan, dibandingkan sebelum isinya dibaca. |
| `--allow-older` | Tetap impor walaupun database sekarang lebih baru daripada bundel (lihat di bawah). |
| `--db-path <file>` | Database yang dibuat atau digantikan. |
| `-o, --output text\|json` | Format keluaran, lihat [JSON Schema](../api/db-import.v1.schema.json). |

- Bundel dibuka di samping database dan diperiksa sebelum menggantikan
  database dalam satu langkah: format, ukuran, checksum, struktur (persis
  tabel yang dibuat antguard, tidak ada yang lain), dan integritas. Bundel
  yang gagal diperiksa keluar dengan `3` (`DB_UNVERIFIED`), dan database tetap
  seperti semula.
- Bundel boleh berasal dari versi antguard yang lebih lama; databasenya
  dikonversi. Bila berasal dari versi yang lebih baru dengan susunan database
  lain, bundel ditolak: perbarui antguard di mesin ini.
- Impor ditolak (exit `3`, `DB_UPDATE_FAILED`) bila database sekarang punya
  data yang lebih baru untuk salah satu sumber, punya sumber yang tidak ada di
  bundel, atau tidak bisa dibaca. `--allow-older` tetap menggantikannya dan
  menyebutkan apa yang hilang. Bundel menggantikan seluruh database; tidak ada
  yang digabungkan.
- Data yang terlalu tua tetap diimpor, karena bisa lebih baik daripada yang ada
  sebelumnya. Perintah ini lalu keluar dengan `3` (`DB_STALE`) di CI dan mode
  air-gapped, sama seperti scan.
- Sumber dengan waktu pengambilan di masa depan ditolak: periksa jam kedua
  mesin.
- Seperti pembaruan, kedua perintah butuh ruang untuk salinan kedua database.

Menyalin `vulndb.sqlite` secara manual masih bisa, tetapi semua pemeriksaan ini
tidak dilakukan.

### Lisensi data

OSV.dev tidak melisensikan datanya sebagai satu kesatuan; setiap database
sumber tetap memakai lisensinya sendiri (misalnya GitHub Advisory Database:
CC-BY-4.0, RustSec: CC0-1.0, OpenSSF Malicious Packages: Apache-2.0).
antguard mencatat lisensi per advisory dari lisensi yang dinyatakan record
itu sendiri, atau dari lisensi sumber yang tercantum di
[halaman data OSV](https://google.github.io/osv.dev/data/), dicocokkan lewat
prefiks ID. Sumber yang lisensinya di sana bukan satu lisensi SPDX dicatat
sebagai `NOASSERTION`. `antguard db status` menampilkan setiap lisensi
beserta atribusi yang wajib ditampilkan.

Data yang dibaca langsung dari GitHub Advisory Database (`ghsa`,
`ghsa-malware`) dicatat sebagai CC-BY-4.0 dengan atribusi "GitHub Advisory
Database" ([lisensi](https://github.com/github/advisory-database/blob/main/LICENSE.md)).

Katalog CISA KEV didistribusikan CISA dengan lisensi CC0 1.0
([pernyataan lisensi](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)).
Penggunaannya tidak memberi izin memakai logo CISA atau segel DHS dan tidak
berarti ada dukungan dari CISA atau DHS.

## Bahasa

Antarmuka tersedia dalam bahasa Inggris (`en`) dan Indonesia (`id`).
Bahasa dipilih dengan urutan:

1. `--lang`
2. `ANTGUARD_LANG`
3. `lang` di file konfigurasi
4. locale sistem: nilai tidak kosong pertama dari `LC_ALL`, `LC_MESSAGES`,
   `LANG` (misalnya `id_ID.UTF-8` memilih bahasa Indonesia)
5. bahasa Inggris

Nilai tidak didukung yang diberikan secara eksplisit (`--lang fr`) adalah
error penggunaan; locale sistem yang tidak didukung otomatis kembali ke
bahasa Inggris. Di Windows, gunakan `--lang` atau `ANTGUARD_LANG`, karena
bahasa tampilan Windows tidak dibaca.

Output JSON tidak berubah mengikuti bahasa: nama field dan kode alasan
selalu sama.

## Warna dan terminal

Warna hanya dipakai jika output adalah terminal. Warna dimatikan saat output
di-pipe atau dialihkan, saat `NO_COLOR` diset, saat `TERM=dumb`, dengan
`--no-color`, dan dalam mode CI.

### Progres

Selama `antguard scan`, `explain`, atau `why` berjalan, satu baris di stderr
menyebutkan apa yang sedang dikerjakan: berapa file dan direktori yang sudah
dilihat, berapa dari manifest dan lockfile yang sudah dibaca, atau berapa
paket yang sedang dibandingkan, serta waktu sejak mulai. Tidak ada persentase
dan tidak ada perkiraan sisa waktu. Baris itu muncul setelah setengah detik
dan dihapus sebelum laporan, pesan, atau error dicetak, dan saat proses
dibatalkan.

Baris itu hanya tampil jika stderr adalah terminal dengan lebar minimal 20
kolom. Baris itu mati dalam mode CI, dengan `--quiet` atau
`log_level: error`, dan saat `TERM=dumb`. Laporan di stdout sama, dengan
atau tanpa baris itu. Baris itu tidak pernah memuat nama dari project yang
dipindai.

## Auto-complete shell

```bash
# bash
source <(antguard completion bash)
# zsh
source <(antguard completion zsh)
# fish
antguard completion fish | source
# PowerShell
antguard completion powershell | Out-String | Invoke-Expression
```

Tambahkan baris tersebut ke profil shell agar auto-complete aktif di setiap
sesi. Deskripsi auto-complete mengikuti bahasa antarmuka.
