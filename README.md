# Annabelle-Ransomware-Incident-Response-Forensic-DFIR

Dokumentasi investigasi forensik digital dan respons insiden (Digital Forensics and Incident Response — DFIR) pada simulasi penanganan insiden ransomware Annabelle (varian ransomware berekstensi .ANNABELLE). Repositori portofolio ini mencatat observasi dampak infeksi pada host Windows, akuisisi bit-by-bit menggunakan Guymager 0.8.13 di CAINE, pembuatan case dan pemetaan partisi GPT di Autopsy Forensic Browser 2.24, penelusuran artefak file terenkripsi dan partisi yang tidak terdampak, hingga proses mounting partisi dan ekstraksi sampel biner malware secara terisolasi.

---

## Ringkasan Eksekutif

Simulasi penanganan insiden dilakukan setelah host Windows terdampak eksekusi ransomware Annabelle (.ANNABELLE). Aktivitas serangan teramati melalui layar tebusan bergambar boneka Annabelle dengan Personal ID korban RAvIYHhHa / 47PEatz5z, tuntutan tebusan 0.1 Bitcoins melalui situs darknet Tor (annabelle85x9tbxiyki[.]onion/tbxlyki dan annabelle59l3mbtyvki[.]onion/mbtyvki), serta enkripsi berkas pada direktori pengguna menjadi pola nama <nama_file>.ANNABELLE.

Untuk menjaga keutuhan barang bukti, disk /dev/sda dikloning secara bit-by-bit dengan Guymager 0.8.13 ke format EnCase .Exx (2047 MiB per segmen) dengan verifikasi integritas hingga status Finished - Verified & ok. Selanjutnya, image diproses di Autopsy Forensic Browser 2.24 (ENNABELLE_CASE / DESKTOP_KORBAN), artefak pada partisi D:/ dan E:/ dianalisis melalui File Browsing Mode, serta sampel biner Annabelle.exe (15.9 MiB / 16,712,192 bytes) diekstraksi menggunakan mount read-only (ntfs-3g) dan disalin sebagai Annabelle.exe.bin di direktori /home/kali/Desktop/Sampel_Malware.

---

## Profil Target, Akuisisi & Artefak

- Perangkat Sumber: /dev/sda — ST250DM000-1BD141, Serial 9VYG3Y97, 250,059,350,016 bytes (233GiB / 250GB), Sector size 512 bytes
- Akuisisi Guymager: GUYMAGER 0.8.13 (CAINE), format .Exx (2047 MiB), Case ENNABELMALWARE / ENNABELLE_CASE, Examiner TUASIKAL, status Finished - Verified & ok
- Lokasi Hasil Kloning: /media/caine/Ventoy/datakorban/ABDUL.Exx (MD5 aktif, verifikasi image aktif, durasi 03:08:03, 0 bad sectors)
- Autopsy Case & Host: ENNABELLE_CASE (TUASIKAL), Host DESKTOP_KORBAN (Asia/Jakarta, timeskew 0)
- Konfigurasi Partisi Image: ewf1-disk (raw), C:/ (ewf1-2048-206847, fat32), raw (ewf1-206848-239615), D:/ (ewf1-239616-132049380, ntfs), E:/ (ewf1-133120000-488394751, ntfs)
- Volume Terpilih di Autopsy: D:/ (ewf1-239616-132049380, ntfs) pada menu Open Image
- Artefak Utama di Image: Annabelle.exe (16,712,192 bytes, inode 114699-128), Annabelle.exe.ANNABELLE (16,712,208 bytes, inode 110086-128), Microsoft Edge.lnk.ANNABELLE (2,432 bytes, inode 114758-128-4), 8101136503930001_kartuAkun (3).pdf.ANNABELLE (26,272 bytes), 8101136503930001_kartuDaftar.pdf.ANNABELLE (73,392 bytes), surat_lamaran.jpeg.ANNABELLE (626,320 bytes), surat_pernyataan.jpeg.ANNABELLE (737,488 bytes), TRANSKIP NILAI.jpeg.ANNABELLE (1,122,048 bytes), serta berkas foto WhatsApp utuh di partisi E:/
- Sampel Biner Terekstrak: /home/kali/Desktop/Sampel_Malware/Annabelle.exe.bin (15.9 MiB / 16,712,192 bytes, diekstrak dari partisi NTFS offset 239616*512)

---

## Tahapan Investigasi & Temuan

### 1. Observasi Dampak, Akuisisi Disk & Inisiasi Case (Batch 1 — 10 Gambar)
- Layar Tebusan Annabelle.exe & Jendela Credits: Jendela pemberitahuan tampil dengan pesan "All your files have been encrypted and secured with a strong key", mencantumkan Personal ID korban RAvIYHhHa dan 47PEatz5z, tuntutan pembayaran 0.1 Bitcoins melalui situs darknet annabelle85x9tbxiyki[.]onion/tbxlyki dan annabelle59l3mbtyvki[.]onion/mbtyvki via Tor Browser, tampilan IP 182.8.19.73, hitung mundur waktu (Time: 1456), serta jendela Credits bertuliskan Creator: iCoreX0812 - Discord: iCoreX0812#1337.
- Akuisisi & Verifikasi Guymager 0.8.13: Disk /dev/sda (ST250DM000-1BD141, 9VYG3Y97) dikloning ke format EnCase .Exx (2047 MiB) ke /media/caine/Ventoy/datakorban/ABDUL dengan MD5 dan verifikasi image aktif, terpantau berjalan pada progres 3% (66,93 MB/s) hingga selesai 100% (Finished - Verified & ok, 0 bad sectors, durasi 03:08:03).
- Inisiasi Autopsy Forensic Browser 2.24 & Pembuatan Case: Layanan dijalankan melalui sudo autopsy pada port 9999 dan dibuka di http://localhost:9999/autopsy untuk membuat case ENNABELLE_CASE (deskripsi FORENSIC RENSOMWARE ENNABELLE) oleh investigator TUASIKAL.

### 2. Pemetaan Partisi & Analisis Artefak Terenkripsi (Batch 2 — 10 Gambar)
- Konfigurasi Host & Pemetaan Volume GPT: Ditambahkan host DESKTOP_KORBAN dengan time zone Asia/Jakarta dan timeskew 0, kemudian diimpor image /mnt/ewf_abdul/ewf1 tipe Disk menggunakan metode Symlink yang memetakan partisi C:/ (fat32), raw (Microsoft reserved), D:/ (ntfs, sektor 239616–132049380), dan E:/ (ntfs, sektor 133120000–488394751).
- Pemilihan Volume & Artefak Root D:/: Pada halaman Open Image dipilih volume D:/ (ewf1-239616-132049380, ntfs), menampilkan desktop.ini (282 bytes) serta berkas terenkripsi Microsoft Edge.lnk.ANNABELLE (2,432 bytes) pada File Browsing Mode.
- Inspeksi Dokumen Korban Terenkripsi: Di direktori D:/Users/Cybersecurity/Documents teridentifikasi dokumen pribadi korban berupa berkas PDF (8101136503930001_kartuAkun (3).pdf, 8101136503930001_kartuDaftar.pdf) dan berkas citra (surat_lamaran.jpeg, surat_pernyataan.jpeg, TRANSKIP NILAI.jpeg) yang seluruhnya telah terenkripsi dengan ekstensi .ANNABELLE pada 2026-12-19 03:29 WIB.

### 3. Verifikasi Partisi E:/, Penemuan Biner & Ekstraksi Sampel (Batch 3 — 4 Gambar)
- Pemeriksaan Volume E:/ (Tidak Terdampak Enkripsi): Penelusuran pada partisi E:/ memperlihatkan berkas foto WhatsApp Image 2019-06-12 at 09.19.30.jpeg hingga 09.19.32.jpeg beserta aliran alternatif Zone.Identifier tetap utuh dan tidak terenkripsi .ANNABELLE.
- Penemuan Sampel Malware & Konten Terenkripsi: Di direktori D:/Users/Cybersecurity/Downloads ditemukan biner utama Annabelle.exe (16,712,192 bytes, inode 114699-128) berdampingan dengan Annabelle.exe.ANNABELLE (16,712,208 bytes, inode 110086-128) yang memperlihatkan konten biner teracak.
- Ekstraksi & Verifikasi Sampel Biner: Partisi NTFS pada offset 239616*512 di-mount secara read-only menggunakan sudo mount -t ntfs-3g -o ro,loop,offset=$((239616*512)) /mnt/ewf_abdul/ewf1 /mnt/windows_c, kemudian sampel Annabelle.exe disalin ke /home/kali/Desktop/Sampel_Malware/Annabelle.exe.bin dan terkonfirmasi berukuran 15.9 MiB (16,712,192 bytes) sebagai Windows or EFI program di Thunar File Manager.

---

## Daftar 24 Bukti Visual

### Batch 1 (Gambar 01–10)
- 01-windows-ransom-note-annabelle.png — Jendela pesan tebusan ransomware Annabelle dengan daftar file .ANNABELLE, Personal ID RAvIYHhHa, tuntutan 0.1 Bitcoins, dan IP 182.8.19.73
- 02-windows-annabelle-credits-window.png — Jendela Credits Annabelle.exe yang mencantumkan Creator: iCoreX0812 - Discord: iCoreX0812#1337 dan Personal ID 47PEatz5z
- 03-guymager-device-selection-sda.png — Pemilihan perangkat sumber /dev/sda (ST250DM000-1BD141, 9VYG3Y97, 250GB) pada Guymager 0.8.13 di CAINE
- 04-guymager-acquisition-config.png — Konfigurasi akuisisi format .Exx (2047 MiB) untuk case ENNABELMALWARE ke /media/caine/Ventoy/datakorban/ABDUL dengan MD5 aktif
- 05-guymager-acquisition-running.png — Proses akuisisi image /dev/sda berjalan pada progres 3% dengan kecepatan 66,93 MB/s
- 06-guymager-finished-verified-ok.png — Status akuisisi dan verifikasi selesai 100% (Finished - Verified & ok, 0 bad sectors, durasi 03:08:03)
- 07-autopsy-cli-launch.png — Menjalankan Autopsy Forensic Browser 2.24 melalui sudo autopsy pada port 9999
- 08-autopsy-browser-home.png — Tampilan awal Autopsy Forensic Browser 2.24 di http://localhost:9999/autopsy
- 09-autopsy-create-new-case.png — Form pembuatan case baru ENNABELLE_CASE oleh investigator TUASIKAL
- 10-autopsy-case-created-confirmation.png — Konfirmasi pembuatan direktori case /var/lib/autopsy/ENNABELLE_CASE/ dan berkas konfigurasi case.aut

### Batch 2 (Gambar 11–20)
- 11-autopsy-add-new-host.png — Pengisian host DESKTOP_KORBAN dengan time zone Asia/Jakarta dan timeskew 0
- 12-autopsy-host-created-confirmation.png — Konfirmasi pembuatan direktori host /var/lib/autopsy/ENNABELLE_CASE/DESKTOP_KORBAN/
- 13-autopsy-add-new-image-path.png — Penambahan lokasi image /mnt/ewf_abdul/ewf1 tipe Disk menggunakan metode Symlink
- 14-autopsy-image-partition-details-1.png — Detail konfigurasi Partition 1 (C:, fat32) dan Partition 2 (Microsoft reserved, raw)
- 15-autopsy-image-partition-details-2.png — Detail konfigurasi Partition 3 (D:, ntfs, sektor 239616–132049380), Partition 4 (E:, ntfs), serta output mmls
- 16-autopsy-volume-added-confirmation.png — Konfirmasi penambahan disk image (img1) dan pemetaan seluruh volume (vol1 hingga vol5)
- 17-autopsy-open-image-select-d.png — Halaman Open Image dengan pemilihan volume D:/ (ewf1-239616-132049380, ntfs)
- 18-autopsy-d-root-files-annabelle.png — File Browsing Mode pada root D:/ menampilkan desktop.ini dan pintasan terenkripsi Microsoft Edge.lnk.ANNABELLE
- 19-autopsy-documents-encrypted-pdf.png — Inspeksi berkas PDF terenkripsi .ANNABELLE (kartuAkun dan kartuDaftar) di D:/Users/Cybersecurity/Documents
- 20-autopsy-documents-encrypted-jpeg.png — Inspeksi berkas citra terenkripsi .ANNABELLE (surat_lamaran, surat_pernyataan, TRANSKIP NILAI)

### Batch 3 (Gambar 21–24)
- 21-autopsy-e-volume-unencrypted-files.png — Pemeriksaan volume E:/ yang menunjukkan berkas foto WhatsApp tetap utuh tanpa enkripsi .ANNABELLE
- 22-autopsy-downloads-annabelle-exe.png — Penemuan biner utama Annabelle.exe (16,712,192 bytes, inode 114699-128) dan Annabelle.exe.ANNABELLE pada D:/Users/Cybersecurity/Downloads
- 23-terminal-mount-extract-annabelle-bin.png — Proses mount partisi NTFS secara read-only dan penyalinan sampel menjadi /home/kali/Desktop/Sampel_Malware/Annabelle.exe.bin
24-thunar-malware-sample-verified.png — Konfirmasi file hasil ekstraksi Annabelle.exe.bin (15.9 MiB / 16,712,192 bytes) di Thunar File Manager


## Struktur Direktori

```text
Annabelle-Ransomware-Incident-Response-Forensic-DFIR/
├── README.md
└── screenshots/
    ├── 01-windows-ransom-note-annabelle.png
    ├── 02-windows-annabelle-credits-window.png
    ├── 03-guymager-device-selection-sda.png
    ├── 04-guymager-acquisition-config.png
    ├── 05-guymager-acquisition-running.png
    ├── 06-guymager-finished-verified-ok.png
    ├── 07-autopsy-cli-launch.png
    ├── 08-autopsy-browser-home.png
    ├── 09-autopsy-create-new-case.png
    ├── 10-autopsy-case-created-confirmation.png
    ├── 11-autopsy-add-new-host.png
    ├── 12-autopsy-host-created-confirmation.png
    ├── 13-autopsy-add-new-image-path.png
    ├── 14-autopsy-image-partition-details-1.png
    ├── 15-autopsy-image-partition-details-2.png
    ├── 16-autopsy-volume-added-confirmation.png
    ├── 17-autopsy-open-image-select-d.png
    ├── 18-autopsy-d-root-files-annabelle.png
    ├── 19-autopsy-documents-encrypted-pdf.png
    ├── 20-autopsy-documents-encrypted-jpeg.png
    ├── 21-autopsy-e-volume-unencrypted-files.png
    ├── 22-autopsy-downloads-annabelle-exe.png
    ├── 23-terminal-mount-extract-annabelle-bin.png
    └── 24-thunar-malware-sample-verified.png
