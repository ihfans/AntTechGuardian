# Menangani paket berbahaya

Versi bahasa Inggris: [incident-response.md](incident-response.md)

`antguard scan` melaporkan paket berbahaya (`MAL-...`). Halaman ini berisi langkah berikutnya secara berurutan. Ini panduan umum dan tidak menggantikan prosedur insiden di organisasimu.

> **Menghapus paket tidak cukup.** Paket berbahaya sering berjalan saat sedang dipasang. Ketika scanner melaporkannya, kodenya mungkin sudah menyalin secret, mengubah file lain, atau memasang sesuatu yang menetap di mesin. Anggap setiap lingkungan yang memasang paket itu sudah disusupi sampai terbukti sebaliknya.

## 1. Batasi dampaknya

1. Hentikan pemasangan. Jeda pipeline CI dan deployment project yang terdampak, dan minta tim tidak menjalankan `npm install`, `pip install`, atau build.
2. Putuskan mesin developer dan self-hosted runner yang terdampak dari jaringan. Jangan matikan atau hapus isinya dulu: bukti di memori dan disk akan hilang.
3. Jangan login ke mana pun dari mesin yang terdampak. Malware yang masih berjalan juga melihat secret baru.

## 2. Simpan bukti

- Simpan lockfile, log CI, cache package manager, dan laporannya (`antguard scan --output json`).
- Catat waktu dalam UTC: kapan versi itu masuk ke lockfile, kapan dihapus, dan pemasangan apa saja yang berjalan di antaranya.
- Jangan menjalankan paket itu lagi untuk melihat perilakunya.

## 3. Cari siapa yang memasangnya

`antguard explain MAL-...` menampilkan sejak kapan versi itu ada di lockfile yang di-commit. Pakai tanggal itu sebagai titik awal, bukan bukti:

- Tanggalnya berasal dari commit git. Pembuat commit bisa mengisinya dengan apa saja, dan versi itu mungkin lebih dulu ada di branch lain atau di lockfile yang belum di-commit.
- Seseorang mungkin memasang versi itu tanpa lockfile, misalnya secara global atau di project lain.

Perintah yang sama menampilkan salinan paket yang terpasang di bawah direktori yang dipindai, yaitu di `node_modules`, virtual environment, dan direktori lain berisi paket Python terpasang, juga setelah lockfile dibersihkan. Jalankan di setiap checkout dan di setiap mesin yang mungkin pernah memasang paket itu:

- **Salinan dengan versi yang tercantum** berarti paketnya pernah dipasang di sana, jadi skrip instalasinya mungkin sudah berjalan. Anggap mesin itu sudah disusupi. Simpan salinannya sebagai bukti dan jangan dijalankan.
- **Salinan bertanda "periksa"** versinya tidak bisa dibaca, atau `package.json`-nya menyebut paket lain. Lihat file itu secara manual.
- **Tidak ada salinan** tidak menjelaskan masa lalu: pemasangan berikutnya mungkin sudah menghapusnya. Baca apa yang ditampilkan sebagai tidak diperiksa, misalnya tautan ke luar direktori. Instalasi global, cache package manager, dan image container tidak pernah dicari.

Bila advisory mencatat hash file paket berbahaya, keluarannya juga menyebut apakah lockfile-mu menunjuk file itu. Hash yang berbeda bukan tanda aman: advisory mungkin hanya menjelaskan satu dari beberapa file.

Bila temuannya menyebut hash file paket yang dicatat "dengan nama lain", paket di lockfile-mu adalah arsip yang sama dengan yang ada di advisory. Ikuti langkah-langkah ini untuk nama di lockfile-mu. Nama, versi, dan tanggal di teks advisory adalah milik paket yang lain.

Lalu daftar semua tempat yang memasang dependency pada periode itu: mesin developer, job CI (termasuk hosted runner: secret-nya sempat terjangkau walaupun mesinnya sudah tidak ada), image container yang dibangun saat itu, dan server yang memasang dependency saat deployment. Cari paket dan versi yang sama di repository lain.

## 4. Ganti secret

Kerjakan **dari mesin yang bersih**. Cabut secret lama, jangan hanya membuat yang baru.

- `antguard` menampilkan jenis secret yang disebut di teks advisory. Daftar itu adalah kesimpulan dari teks dan bisa tidak lengkap. Bila advisory tidak merincinya, pakai daftar umum.
- Mulai dari secret yang bisa mempublikasikan atau men-deploy: token npm, PyPI, dan registry lain, token GitHub dan GitLab, kredensial cloud, secret CI, kunci signing.
- Lanjutkan dengan SSH key, kredensial Kubernetes dan Vault, login registry container, password database, API key di file `.env`, serta password dan sesi yang tersimpan di browser dan password manager.
- Akhiri sesi yang aktif dan hapus aplikasi OAuth, deploy key, dan token yang tidak kamu kenali.
- `antguard` tidak pernah membaca atau menampilkan secret milikmu. Secret apa saja yang ada di suatu lingkungan harus kamu daftar sendiri.

## 5. Cari apa yang dilakukan penyerang

- **Workflow.** Tinjau semua file di `.github/workflows/` pada setiap branch, bukan hanya yang ditampilkan `antguard`, dan self-hosted runner yang tidak kamu daftarkan.
- **Repository.** Cari repository, branch, commit, kolaborator, dan webhook baru, serta repository privat yang berubah menjadi publik.
- **Paket yang dipublikasikan.** Bandingkan versi paketmu yang ada di registry dengan rilis buatanmu. Sebagian malware mempublikasikan dirinya sendiri dengan token curian. Bila ada versi yang bukan buatanmu, laporkan ke registry dan peringatkan penggunamu.
- **Audit log cloud dan registry.** Periksa pemakaian secret lama sejak tanggal dari langkah 3.
- **Log jaringan.** Advisory mungkin mencantumkan domain, alamat IP, dan URL. `antguard` tidak memeriksanya.

## 6. Bersihkan dan bangun ulang

1. Pindah ke versi yang tidak tercantum di advisory, atau hapus paketnya. Perbarui lockfile dan tinjau diff-nya.
2. Pasang ulang mesin developer dan self-hosted runner yang terdampak, jangan hanya dibersihkan, terutama bila advisory menyebut persistence atau backdoor.
3. Hapus `node_modules`, virtual environment, cache package manager, dan cache CI, lalu bangun ulang image container tanpa build cache.
4. Jalankan `antguard db update` dan scan lagi.
5. Beri tahu pihak yang terdampak. Bila data pribadi atau sistem pelanggan sempat terjangkau, mungkin ada kewajiban hukum untuk melapor.

## 7. Cegah kejadian berikutnya

- Pasang dari lockfile (`npm ci`) dan matikan install script bila memungkinkan (`npm ci --ignore-scripts`).
- Biarkan [cooldown rilis](release-cooldown.id.md) aktif: banyak versi berbahaya dihapus dalam hitungan hari.
- Beri job CI hanya secret yang diperlukan, dengan masa berlaku pendek. Utamakan OIDC dan trusted publishing daripada token yang disimpan.

## Yang tidak diketahui antguard

- **Tidak ada jejak bukan bukti aman.** `antguard` mencari hash dan nama file yang tercatat di advisory di direktori yang di-scan, serta nama workflow dari laporan publik tentang kampanye yang disebut advisory. Sebagian besar advisory hanya mencatat sedikit atau tidak sama sekali, dan malware bisa mengubah atau menghapus file-nya.
- Kecocokan **nama** file saja bisa kebetulan. Tinjau isi dan riwayat file itu.
- Bagian lain dari mesin, proses yang berjalan, branch lain, dan akun-akunmu tidak diperiksa.
- "Sejak: tidak diketahui" berarti riwayatnya tidak bisa menjawab, misalnya pada shallow clone. Artinya bukan "baru saja".

Cara panduan ini dibuat dijelaskan di [ADR-0028](adr/0028-compromise-guidance.md) dan [ADR-0066](adr/0066-installed-copies-and-package-hashes.md).
