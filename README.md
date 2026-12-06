# Final Project — API Manajemen Kos & Kamar (Untad / Palu)

**Mata Kuliah:** Rekayasa API  
**Program Studi:** S1 Teknik Informatika — Fakultas Teknik, Universitas Tadulako  

## Anggota Kelompok
- **Stacia Nathalie Rarea** (`F5512510013`) — Client Console Interaktif (`client.js`) & Dokumentasi (`README.md`)
- **Muhammad Fahrul** (`F5512510018`) — Core Server REST `/v1` & `/v2`, Relasi `kamar`, Keamanan (API Key, Token HMAC-SHA256, Role), & GraphQL (`serverkos.js`)
- **Siti Zahrah R. Nulia** (`F5512510027`) — Integrasi 2 Public API (Nominatim & OSRM Routing API di `serverkos.js`) & Spesifikasi OpenAPI 3.0 (`openapi.yaml`)

---

## Struktur Proyek
```text
.
├── data/
│   ├── kos.json               # Data master kos
│   ├── kamar.json             # Data kamar berelasi dengan kos (kos_id)
│   ├── users.json             # Data akun pengguna ber-hash (lokal, diabaikan Git)
│   └── api-keys.json          # Daftar API key client (lokal, diabaikan Git)
├── serverkos.js               # Server utama (REST /v1, /v2, /login, /me, /openapi.yaml, /graphql, & 2 Public API)
├── client.js                  # Aplikasi client console interaktif
├── buat-user.js               # Utilitas CLI untuk membuat akun user (admin / mahasiswa)
├── bedah-token.js             # Utilitas CLI untuk inspeksi & uji integritas token
├── openapi.yaml               # Dokumentasi kontrak API OpenAPI 3.0.3
├── postman_collection.json    # Koleksi pengujian otomatis untuk Postman Collection Runner
├── package.json               # Konfigurasi proyek dan script npm
└── .env                       # Variabel lingkungan lokal (diabaikan Git)
```

---

## Persiapan Menjalankan dari Repository Baru

Setelah meng-clone repository ini ke komputer lokal, ikuti langkah-langkah berikut secara berurutan:

### 1. Pasang Dependensi
```bash
npm install
```

### 2. Siapkan Konfigurasi & Data Lokal (Diabaikan oleh `.gitignore`)
File rahasia tidak disertakan di GitHub demi keamanan. Buat file berikut di komputer lokal:

- **Buat file `.env`** di folder utama proyek:
  ```env
  PORT=3000
  TOKEN_SECRET=ganti-dengan-kalimat-rahasia-panjang-minimal-32-karakter
  ```

- **Buat file `data/api-keys.json`** untuk mendaftarkan API key aplikasi client:
  ```json
  [
    {
      "client": "Aplikasi Kos Untad (Console / Web)",
      "key": "kos-untad-key-2026"
    },
    {
      "client": "Pengujian Postman Rekapi",
      "key": "postman-rekapi-key-2026"
    }
  ]
  ```

- **Buat akun pengguna (`data/users.json`)** menggunakan script `buat-user.js` (password otomatis di-hash menggunakan `crypto.scryptSync` + salt acak):
  ```bash
  node buat-user.js adminkos tadulako2026 admin
  node buat-user.js mhsuntad kaledo2026 mahasiswa
  ```

### 3. Jalankan Server API (Terminal 1)
```bash
npm start
```
atau langsung dengan Node.js:
```bash
node --watch --env-file=.env serverkos.js
```
Server akan berjalan di `http://localhost:3000`.

### 4. Jalankan Client Console (Terminal 2)
```bash
npm run client
```

---

## Versi API, Autentikasi, & Fitur Utama

### 1. Keamanan & Otorisasi
- **API Key (`x-api-key`):** Seluruh request API ke server wajib menyertakan header `x-api-key` yang terdaftar (`GET /openapi.yaml` bersifat publik agar kontrak API dapat dibaca). Request tanpa API key atau dengan API key tidak dikenal akan ditolak dengan status `401 Unauthorized`.
- **Autentikasi Token (`POST /login` & `GET /me`):** Pengguna melakukan login dengan `username` dan `password` untuk memperoleh token bertanda tangan HMAC-SHA256 (`Authorization: Bearer <token>`) dengan masa berlaku `3600` detik. Endpoint `GET /me` mengembalikan profil pengguna dan sisa masa berlaku token dari payload.
- **Pembatasan Role (`401` & `403`):**
  - Operasi baca (`GET /v1/*`, `GET /v2/*`, query GraphQL) dapat diakses oleh client yang memiliki API key valid.
  - Endpoint `GET /me` dapat diakses oleh pengguna yang sudah login (`admin` maupun `mahasiswa`).
  - Operasi tulis, ubah, dan hapus (`POST`, `PUT`, `DELETE` pada `/v2/kos`, `/v2/kamar`, serta mutation GraphQL `tambahKos`, `ubahKos`, `hapusKos`) **hanya diizinkan untuk role `admin`**. Role `mahasiswa` akan ditolak dengan status `403 Forbidden`, dan request tanpa/salah token ditolak dengan status `401 Unauthorized`.

### 2. Versioning & Deprecation (`/v1` vs `/v2`)
- **`/v1` (Deprecated — Kompatibilitas Lama):**
  - Melayani `GET /v1/kos` (dengan filter `?type=`) dan `GET /v1/kos/:id` menggunakan struktur field lama (`name`, `type`, `price`, `coordinates`).
  - Menyertakan header `Sunset: Wed, 30 Jun 2027 00:00:00 GMT` sebagai penanda masa transisi sebelum layanan `/v1` dihentikan.
- **`/v2` (Aktif — Versi Utama):**
  - Menggunakan bentuk data baru (`nama_kos`, `kategori`, `harga_bulanan`, `lokasi: { lat, lng }`).
  - Mendukung CRUD lengkap pada `/v2/kos` dan `/v2/kamar` yang berelasi melalui `kos_id`.
  - Pada endpoint `GET /v2/kos/:id`, server menggabungkan data kos, daftar kamar terkait, serta data eksternal dari **Nominatim OpenStreetMap** (detail wilayah kecamatan/kota/kode pos) dan **OSRM Routing API** (`router.project-osrm.org`, menghitung jarak rute jalan raya dalam meter/km serta estimasi waktu tempuh menuju Kampus Universitas Tadulako). Keduanya dilengkapi timeout dan mekanisme *fallback* sehingga server tetap merespons `200 OK` meskipun API eksternal lambat atau tidak dapat dijangkau.

### 3. GraphQL (`POST /graphql`)
- Endpoint `POST /graphql` menggunakan validasi (`periksaKos`, `buatKos`, `perbaruiKos`, `hapusKosById`) dan aturan keamanan yang sama dengan REST `/v2`.
- Query yang tersedia: `semuaKos(kategori: String)`, `kosById(id: Int!)` (memuat relasi `kamar` serta `public_api`), dan `semuaKamar(kos_id: Int)`.
- Mutation yang tersedia: `tambahKos`, `ubahKos`, dan `hapusKos` (wajib token role `admin`, menolak tanpa token dengan `401` dan role `mahasiswa` dengan `403`).

### 4. Dokumentasi & Pengujian Otomatis
- **Swagger / OpenAPI:** Impor `openapi.yaml` ke [editor.swagger.io](https://editor.swagger.io) atau akses `GET /openapi.yaml`.
- **Postman Collection Runner:** Impor `postman_collection.json` ke Postman lalu jalankan melalui **Collection Runner** (test case positif & negatif yang menyimpan token secara otomatis dan membersihkan data uji di akhir sehingga aman dijalankan berulang kali).