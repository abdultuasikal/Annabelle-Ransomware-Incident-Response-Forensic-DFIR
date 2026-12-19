# Annabelle-Ransomware-Digital-Forensic-Incident-Response-DFIR

Dokumentasi investigasi forensik digital dan respons insiden (Digital Forensics and Incident Response — DFIR) pada simulasi penanganan insiden ransomware **Annabelle** (ekstensi enkripsi `.ANNABELLE`). Repositori portofolio ini mencatat inisiasi layanan dan pembuatan case di Autopsy Forensic Browser 2.24 pada Kali Linux, pemetaan partisi *disk image* berformat EnCase (`ewf1`), penelusuran artefak sistem file terenkripsi dan *registry hive* pengguna (`NTUSER.DAT`), pelacakan biner eksekusi utama pada direktori `Downloads`, hingga ekstraksi dan verifikasi hash SHA-256 sampel malware secara terisolasi.

---

## Ringkasan Eksekutif

Simulasi penanganan insiden dilakukan terhadap *disk image* bukti (`/mnt/ewf_abdul/ewf1`) dari sistem operasi Windows milik korban (`PC_Abdul`) yang terdampak eksekusi ransomware `Annabelle.exe`. Aktivitas serangan teramati melalui perubahan nama sejumlah berkas dokumen pribadi dan akademik pada direktori pengguna menjadi pola `<nama_file>.ANNABELLE` pada pukul `03:29:08–03:29:10 WIB` (`2026-12-19`).

Untuk menyelidiki akar penyebab (*root cause*) dan mengamankan sampel biner berbahaya, *disk image* dianalisis menggunakan **Autopsy Forensic Browser 2.24** pada sistem **Kali Linux** (`VIRUSCORONA` / `PC_Abdul`). Penelusuran pada volume `D:/` (`vol4`, NTFS) mengungkap keberadaan berkas eksekusi `Annabelle.exe` (16,712,192 bytes) di dalam folder `D:/Users/Cybersecurity/Downloads` yang tercatat dibuat pada `03:27:55 WIB`—dua menit sebelum enkripsi massal berlangsung. Sampel biner tersebut kemudian disalin ke folder karantina terisolasi sebagai `Annabelle.exe.bin` dan diverifikasi tipe berkas serta nilai hash SHA-256-nya (`716335ba5cd1e7186c40295b199190e2b6655e48f1c1cbe12139ba67faa5e1ac`).

---

## Profil Target, Akuisisi & Artefak

- **Sumber Evidence Image:** `/mnt/ewf_abdul/ewf1` (EnCase Evidence File, skema partisi GUID Partition Table / GPT, 512-byte sectors)
- **Lingkungan Analisis:** Kali Linux (`kali@kali`), Autopsy Forensic Browser 2.24 (`http://localhost:9999/autopsy`)
- **Autopsy Case & Host:** Case `VIRUSCORONA` (Investigator: `TUASIKAL`), Host `PC_Abdul` (Timezone `Asia/Jakarta`, Timeskew `0`, *Evidence Locker*: `/var/lib/autopsy/VIRUSCORONA/PC_Abdul/`)
- **Konfigurasi Partisi Image (`mmls` & Volume Mapping):**
  - `vol1`: `ewf1-disk` (GPT Disk Image)
  - `vol2`: `C:/` (`ewf1-2048-206847`, `fat32`, EFI System Partition)
  - `vol3`: `/2/` (`ewf1-206848-239615`, `raw`, Microsoft Reserved Partition)
  - `vol4`: `D:/` (`ewf1-239616-132049380`, `ntfs`, Basic Data Partition — *Volume Target Analisis*)
  - `vol5`: `E:/` (`ewf1-133120000-488394751`, `ntfs`, Basic Data Partition)
- **Artefak Utama di Image:**
  - `Annabelle.exe` (`16,712,192 bytes`, inode `114699-128`, dibuat `2026-12-19 03:27:55 WIB`)
  - `Annabelle.exe.ANNABELLE` (`16,712,208 bytes`, inode `110086-128`, dibuat `2026-12-19 03:29:10 WIB`)
  - `Microsoft Edge.lnk.ANNABELLE` (`2,432 bytes`, inode `114758-128-4`)
  - `NTUSER.DAT` (`D:/Users/Cybersecurity/NTUSER.DAT`, MS Windows registry file, header `regf`)
  - Dokumen & berkas akademik terenkripsi `.ANNABELLE` (`8101136503930001_kartuDaftar.pdf.ANNABELLE`, `AKREDITASI 2.jpeg.ANNABELLE`, `akreditasi compress.pdf.ANNABELLE`, `akreditasi_jurusan & kampus.pdf.ANNABELLE`, `akreditasi_jurusan, akreditasi kampus,surat pernyataan mengabdi dan surat pernyataan.pdf.ANNABELLE`, `AKREDITASI.jpeg.ANNABELLE`, `surat_lamaran.jpeg.ANNABELLE`, `surat_pernyataan.jpeg.ANNABELLE`, `TRANSKIP NILAI 2.jpeg.ANNABELLE`, `TRANSKIP NILAI 3.jpeg.ANNABELLE`, `TRANSKIP NILAI 4.jpeg.ANNABELLE`, `TRANSKIP NILAI.jpeg.ANNABELLE`)
- **Sampel Biner Terekstrak:** `/home/kali/Desktop/Sampel_Malware/Annabelle.exe.bin` (`16,712,192 bytes` / `15.9 MiB`, SHA-256: `716335ba5cd1e7186c40295b199190e2b6655e48f1c1cbe12139ba67faa5e1ac`)

---

## Tahapan Investigasi & Temuan

### 1. Inisiasi Autopsy, Pembuatan Case & Pemetaan Partisi (Batch 1 — 10 Gambar)
- **Inisialisasi Layanan Autopsy:** Layanan dijalankan melalui perintah `sudo autopsy` di terminal Kali Linux pada port `9999` (*Evidence Locker*: `/var/lib/autopsy`) dan diakses melalui browser di `http://localhost:9999/autopsy`.
- **Manajemen Case & Host Target:** Sempat dilakukan percobaan pembuatan case `PC_KORBAN` yang menghasilkan peringatan direktori sudah tersedia (`/var/lib/autopsy/PC_KORBAN/ already exists`), sehingga investigasi dilanjutkan dengan membuat case baru bernama **`VIRUSCORONA`** oleh investigator **`TUASIKAL`** dan menambahkan target host **`PC_Abdul`** dengan zona waktu `Asia/Jakarta` serta *timeskew* `0`.
- **Import Disk Image & Konfigurasi Partisi:** *Disk image* `/mnt/ewf_abdul/ewf1` dimasukkan sebagai tipe **Disk** menggunakan metode **Symlink** tanpa kalkulasi hash ulang saat impor. Autopsy membaca tabel partisi GPT (`mmls`) dan memetakan seluruh partisi, termasuk volume `D:/` (`ntfs`, sektor `239616` hingga `132049380`).

### 2. Analisis Volume D:/, Artefak Ransomware & Ekstraksi Sampel (Batch 2 — 9 Gambar)
- **Identifikasi Volume & Berkas Dokumen Terenkripsi:** Pada halaman *Open Image*, volume `D:/` (`ewf1-239616-132049380`, `ntfs`, ID `vol4`) dipilih untuk dianalisis. Melalui *File Browsing Mode*, ditemukan belasan dokumen PDF dan gambar JPEG yang seluruhnya telah terenkripsi dengan ekstensi `.ANNABELLE` secara serentak pada rentang waktu `2026-12-19 03:29:08` hingga `03:29:10 WIB`.
- **Inspeksi Direktori Pengguna & Registry Hive:** Penelusuran pada direktori profil `D:/Users/Cybersecurity/` (termasuk subdirektori `Desktop` dan `Downloads`) menunjukkan pintasan `Microsoft Edge.lnk.ANNABELLE` ikut terenkripsi serta teridentifikasinya berkas *registry hive* pengguna `NTUSER.DAT` (berformat `MS Windows registry file, NT/2000 or above` dengan *magic bytes* `regf`).
- **Pelacakan Biner Eksekusi `Annabelle.exe`:** Di dalam folder `D:/Users/Cybersecurity/Downloads`, ditemukan biner utama **`Annabelle.exe`** berukuran `16,712,192 bytes` (inode `114699-128`) dengan *timestamp* pembuatan/penulisan `2026-12-19 03:27:55 WIB` (dua menit sebelum waktu modifikasi massal file korban), berdampingan dengan salinannya yang juga berekstensi ganda `Annabelle.exe.ANNABELLE` (`16,712,208 bytes`, pukul `03:29:10 WIB`).
- **Karantina Sampel & Verifikasi Hash SHA-256:** Sampel biner disalin dari *mount point* ke direktori karantina dengan menambahkan ekstensi `.bin` (`sudo cp /mnt/windows_d/Users/Cybersecurity/Downloads/Annabelle.exe ~/Desktop/Sampel_Malware/Annabelle.exe.bin`), diubah kepemilikannya ke user `kali`, dan diverifikasi menggunakan utilitas `file` dan `sha256sum`:
  - **Tipe File:** `PE32+ executable for MS Windows 6.00 (GUI), x86-64 Mono/.Net assembly, 2 sections`
  - **SHA-256:** `716335ba5cd1e7186c40295b199190e2b6655e48f1c1cbe12139ba67faa5e1ac`

---

## Daftar 19 Bukti Visual

### Batch 1 (Gambar 01–10)
- `01-autopsy-cli-launch.png` — Menjalankan Autopsy Forensic Browser 2.24 melalui `sudo autopsy` pada port `9999` di Kali Linux
- `02-autopsy-browser-home.png` — Tampilan halaman utama Autopsy Forensic Browser 2.24 di `http://localhost:9999/autopsy`
- `03-autopsy-create-case-pc-korban.png` — Pengisian form *Create A New Case* awal dengan nama `PC_KORBAN`
- `04-autopsy-error-case-exists.png` — Pesan error `/var/lib/autopsy/PC_KORBAN/ already exists` saat pembuatan case awal
- `05-autopsy-add-host-pc-abdul.png` — Konfigurasi *Add A New Host* untuk `PC_Abdul` pada case `VIRUSCORONA` dengan zona waktu `Asia/Jakarta`
- `06-autopsy-host-directory-created.png` — Konfirmasi pembuatan direktori host dan berkas konfigurasi `/var/lib/autopsy/VIRUSCORONA/PC_Abdul/host.aut`
- `07-autopsy-open-image-empty.png` — Antarmuka host `PC_Abdul` sebelum *disk image* ditambahkan
- `08-autopsy-add-new-image-ewf1.png` — Pemasukan *path* `/mnt/ewf_abdul/ewf1` bertipe *Disk* dengan metode impor *Symlink*
- `09-autopsy-image-details-partitions.png` — Konfigurasi detail *image* dan pemetaan partisi `C:` (`fat32`) serta `/2/` (`raw`)
- `10-autopsy-image-details-mmls.png` — Pemetaan partisi `D:` (`ntfs`), `E:` (`ntfs`), serta verifikasi struktur tabel partisi GPT melalui output `mmls`

### Batch 2 (Gambar 11–19)
- `11-autopsy-partitions-linked-ok.png` — Konfirmasi pemetaan volume `img1` beserta `vol1` hingga `vol5` ke dalam *Evidence Locker*
- `12-autopsy-open-image-select-d.png` — Halaman *Open Image* dengan pemilihan volume target `D:/` (`ewf1-239616-132049380`, `ntfs`)
- `13-autopsy-d-encrypted-docs-1.png` — *File Browsing Mode* pada volume `D:/` menampilkan dokumen akademik terenkripsi `.ANNABELLE`
- `14-autopsy-d-encrypted-docs-2.png` — Daftar lanjutan berkas lamaran dan transkrip nilai yang berubah menjadi `.ANNABELLE` pada `03:29:09–03:29:10 WIB`
- `15-autopsy-desktop-shortcut-encrypted.png` — Inspeksi direktori pengguna menampilkan pintasan `Microsoft Edge.lnk.ANNABELLE`
- `16-autopsy-ntuser-dat-registry.png` — Pemeriksaan berkas *registry hive* `D:/Users/Cybersecurity/NTUSER.DAT` dengan header biner `regf`
- `17-autopsy-downloads-annabelle-exe.png` — Penemuan biner utama `Annabelle.exe` (`16,712,192 bytes`) dan `Annabelle.exe.ANNABELLE` di direktori `Downloads`
- `18-terminal-extract-sha256-file.png` — Proses penyalinan sampel ke `~/Desktop/Sampel_Malware/Annabelle.exe.bin`, pengecekan `sha256sum`, dan identifikasi header `PE32+`
- `19-thunar-sampel-malware-verified.png` — Verifikasi berkas karantina `Annabelle.exe.bin` (`15.9 MiB` / `16,712,192 bytes`) pada file manager Thunar

---

## Struktur Direktori
```text
Annabelle-Ransomware-Digital-Forensic-Incident-Response-DFIR/
├── README.md
└── screenshots/
    ├── 01-autopsy-cli-launch.png
    ├── 02-autopsy-browser-home.png
    ├── 03-autopsy-create-case-pc-korban.png
    ├── 04-autopsy-error-case-exists.png
    ├── 05-autopsy-add-host-pc-abdul.png
    ├── 06-autopsy-host-directory-created.png
    ├── 07-autopsy-open-image-empty.png
    ├── 08-autopsy-add-new-image-ewf1.png
    ├── 09-autopsy-image-details-partitions.png
    ├── 10-autopsy-image-details-mmls.png
    ├── 11-autopsy-partitions-linked-ok.png
    ├── 12-autopsy-open-image-select-d.png
    ├── 13-autopsy-d-encrypted-docs-1.png
    ├── 14-autopsy-d-encrypted-docs-2.png
    ├── 15-autopsy-desktop-shortcut-encrypted.png
    ├── 16-autopsy-ntuser-dat-registry.png
    ├── 17-autopsy-downloads-annabelle-exe.png
    ├── 18-terminal-extract-sha256-file.png
    └── 19-thunar-sampel-malware-verified.png
