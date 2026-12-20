# PHISHGUARD — Email Phishing Detection Simulator

Aplikasi web sederhana untuk **simulasi edukasi** deteksi email phishing menggunakan metode
**Rule-Based Detection**. Pengguna memasukkan alamat pengirim, subjek, dan isi email; sistem
menganalisisnya dan menampilkan skor risiko, tingkat risiko, indikator yang ditemukan, penjelasan,
serta rekomendasi tindakan.

> **Disclaimer:** PHISHGUARD adalah alat simulasi edukasi berbasis aturan sederhana. Hasil analisis
> bukan jaminan bahwa email aman atau berbahaya dan tidak menggantikan penilaian manusia atau sistem
> keamanan profesional.

## Fitur

- Dashboard dengan form analisis email (pengirim, subjek, isi).
- Tiga email dummy siap pakai: Normal, Mencurigakan, dan Phishing.
- Empat kategori deteksi: Urgency, Personal Information Request, Suspicious URL, Sender Analysis.
- Risk scoring 0–100 dengan tingkat **Rendah**, **Sedang**, **Tinggi**.
- Penjelasan tiap indikator dan rekomendasi tindakan.
- Validasi input ganda (frontend dan backend), pembatasan panjang input, dan pencegahan XSS.
- Responsif untuk desktop dan mobile.

## Teknologi

| Lapisan | Teknologi |
|---|---|
| Frontend | HTML5, CSS3, JavaScript Vanilla |
| Backend | Node.js, Express.js |
| Metode | Rule-Based Detection, Keyword Matching, Pattern Matching, URL Pattern Analysis, Risk Scoring |
| Penyimpanan | Tidak ada database; data email hanya diproses di memori |

## Prasyarat

- Node.js 18 atau lebih baru
- npm

## Instalasi

```bash
cd phishguard
npm install
```

## Menjalankan

```bash
npm start
```

Buka `http://localhost:3000` pada browser.

Port dapat diubah melalui variabel lingkungan:

```bash
# Windows PowerShell
$env:PORT=8080; npm start
```

## Struktur Proyek

```
phishguard/
├── public/
│   ├── index.html      # Struktur halaman
│   ├── style.css       # Tema dan layout responsif
│   └── script.js       # Validasi klien, fetch API, rendering hasil
├── detectionEngine.js  # Modul aturan deteksi dan perhitungan skor
├── server.js           # Server Express dan endpoint POST /api/analyze
├── package.json
├── .gitignore
└── README.md
```

## API

**Endpoint:** `POST /api/analyze`

Request:

```json
{
  "sender": "admin@keamanan-contoh.test",
  "subject": "Akun Anda Akan Diblokir!",
  "body": "Akun Anda akan diblokir dalam 24 jam ..."
}
```

Response sukses (`200`):

```json
{
  "success": true,
  "result": {
    "score": 84,
    "level": "Tinggi",
    "noIndicator": false,
    "categories": [
      {
        "id": "urgency",
        "name": "Urgency Detection",
        "weight": 20,
        "score": 20,
        "detected": true,
        "findings": [
          {
            "ruleId": "U1",
            "label": "Kata urgensi",
            "matches": ["segera"],
            "explanation": "Email mendesak penerima untuk segera bertindak."
          }
        ]
      }
    ],
    "recommendations": ["..."]
  }
}
```

Response gagal validasi (`400`):

```json
{
  "success": false,
  "error": {
    "code": "INVALID_INPUT",
    "message": "Field sender tidak boleh kosong.",
    "fields": { "sender": "Field sender tidak boleh kosong." }
  }
}
```

### Batas Input

| Field | Batas |
|---|---|
| Sender | 254 karakter |
| Subject | 200 karakter |
| Body | 5.000 karakter |

Ukuran payload JSON dibatasi 32 KB.

## Mekanisme Skor

```
skor_kategori = min(bobot_kategori, Σ skor rule yang cocok)
skor_total    = min(100, Σ skor_kategori)
```

| Rentang | Tingkat |
|---|---|
| 0–30 | Rendah |
| 31–60 | Sedang |
| 61–100 | Tinggi |

Setiap rule dihitung satu kali per email meskipun banyak kata kuncinya muncul, sehingga skor tidak
bertambah tanpa kendali.

## Hasil Analisis Email Dummy

| Email Dummy | Skor | Tingkat |
|---|---|---|
| Contoh 1 — Normal | 6 | Rendah |
| Contoh 2 — Mencurigakan | 34 | Sedang |
| Contoh 3 — Phishing | 84 | Tinggi |

## Aturan Deteksi

### Urgency Detection (bobot 20)

| Rule | Indikator | Skor |
|---|---|---|
| U1 | `segera`, `mendesak`, `darurat`, `urgent`, `tindakan diperlukan`, `verifikasi sekarang`, `klik segera`, `sesegera mungkin`, `immediately`, `harap segera`, `tindakan cepat`, `respon cepat` | 14 |
| U2 | `diblokir`, `ditangguhkan`, `dibekukan`, `akun akan ditutup`, `suspended`, `blocked`, `akan dinonaktifkan`, `terancam ditutup`, `penangguhan akun`, `pemblokiran`, `dinonaktifkan`, `akan dihapus` | 14 |
| U3 | `dalam 24 jam`, `dalam 48 jam`, `hari terakhir`, `batas waktu`, `sebelum pukul`, `deadline`, `habis masa berlaku`, `expired`, `kadaluarsa`, `hingga hari ini`, `berakhir hari ini`, `maksimal besok` | 10 |
| U4 | `perlu diperbarui`, `pembaruan akun`, `pembaruan informasi`, `konfirmasi data`, `konfirmasi identitas`, `update data`, `verifikasi ulang`, `aktivitas mencurigakan terdeteksi`, `aktivitas tidak biasa`, `login tidak dikenal`, `perangkat baru` | 10 |


### Personal Information Request (bobot 30)

| Rule | Indikator | Skor |
|---|---|---|
| P1 | `password`, `kata sandi`, `sandi`, `masukkan password`, `ketik password`, `konfirmasi password`, `reset password`, `ganti password`, `ubah password` | 18 |
| P2 | `pin`, `otp`, `kode otp`, `kode verifikasi`, `token`, `kode keamanan`, `kode sms`, `kode autentikasi`, `2fa`, `two factor`, `masukkan kode`, `ketik kode` | 16 |
| P3 | `nomor rekening`, `nik`, `nomor kartu`, `cvv`, `cvc`, `data pribadi`, `nomor kartu kredit`, `kartu kredit`, `kartu debit`, `tanggal kadaluarsa`, `expired date`, `transfer`, `pembayaran segera`, `nomor identitas`, `ktp`, `sim`, `paspor` | 16 |
| P4 | `selamat anda menang`, `anda memenangkan`, `hadiah`, `bonus`, `klaim sekarang`, `pemenang`, `undian`, `beruntung`, `gratis`, `lucky draw`, `anda terpilih`, `mendapatkan hadiah` | 12 |


### Suspicious URL Detection (bobot 25)

| Rule | Indikator | Skor |
|---|---|---|
| R1 | URL diawali `http://` | 8 |
| R2 | Host berupa alamat IP | 12 |
| R3 | Shortener (`bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `is.gd`, `cutt.ly`) | 10 |
| R4 | Host domain dengan ≥ 3 titik | 7 |
| R5 | Lebih dari 2 URL dalam email | 6 |

### Sender Analysis (bobot 25)

| Rule | Indikator | Skor |
|---|---|---|
| S1 | Format email tidak valid | 15 |
| S2 | TLD khusus (`.test`, `.invalid`, `.example`, `.local`) | 6 |
| S3 | Local-part meniru peran resmi (`admin`, `security`, `support`, `no-reply`, `verifikasi`) | 8 |
| S4 | Domain dengan ≥ 3 digit berurutan atau ≥ 2 hyphen | 6 |

R2 dan R4 saling eksklusif: host berupa alamat IP hanya memicu R2.

Aturan S1 tersedia di mesin deteksi untuk menandai format pengirim yang tidak valid. Pada antarmuka aplikasi, alamat pengirim yang tidak valid ditolak oleh validasi backend sebelum hasil analisis ditampilkan.

## Pengujian Manual

1. Jalankan `npm start`, buka `http://localhost:3000`.
2. Klik **Email Phishing** lalu **Analisis Email** — hasil harus **84 / Tinggi**.
3. Klik **Email Mencurigakan** lalu **Analisis Email** — hasil harus **34 / Sedang**.
4. Klik **Email Normal** lalu **Analisis Email** — hasil harus **6 / Rendah**.
5. Kosongkan semua field lalu **Analisis Email** — muncul pesan wajib isi.
6. Isi pengirim dengan `bukan-email` — muncul pesan format tidak valid.
7. Klik **Reset** — form kosong dan hasil disembunyikan.

## Keamanan dan Batasan

- Tidak menyimpan isi email secara permanen; tidak ada database atau log isi email.
- Tidak mengakses, membuka, atau mengunjungi tautan yang dianalisis.
- Tidak mengirim email dan tidak terintegrasi dengan layanan email eksternal.
- Tidak menggunakan AI/ML; hasil sepenuhnya bergantung pada aturan yang dapat dibaca.
- Seluruh contoh email bersifat sintetis dan memakai domain/TLD khusus (`.test`) atau IP privat.

## Lisensi

Proyek ini dibuat untuk memenuhi tugas UAS mata kuliah Keamanan Sistem Informasi dan bersifat
edukasi.

