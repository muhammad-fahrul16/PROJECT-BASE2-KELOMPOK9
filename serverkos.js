// =============================================================================
// FINAL PROJECT REKAYASA API: MANAJEMEN KOS & KAMAR (UNIVERSITAS TADULAKO / PALU)
// =============================================================================

console.log('Stacia Nathalie Rarea - F5512510013');
console.log('Muhammad Fahrul - F5512510018');
console.log('Siti Zahrah R. Nulia - F5512510027');

const http = require('http');
const https = require('https');
const fs = require('fs/promises');
const path = require('path');
const crypto = require('crypto');
const { buildSchema, graphql } = require('graphql');

const PORT = Number(process.env.PORT || 3000);
const TOKEN_SECRET = process.env.TOKEN_SECRET;
const MASA_TOKEN = 3600;
const V1_BERAKHIR = '2027-06-30T00:00:00Z';

if (!TOKEN_SECRET) {
    console.error('TOKEN_SECRET belum diatur. Jalankan: node --watch --env-file=.env serverkos.js');
    process.exit(1);
}

const KOS_FILE = path.join(__dirname, 'data', 'kos.json');
const KAMAR_FILE = path.join(__dirname, 'data', 'kamar.json');
const USER_FILE = path.join(__dirname, 'data', 'users.json');
const KEY_FILE = path.join(__dirname, 'data', 'api-keys.json');
const OPENAPI_FILE = path.join(__dirname, 'openapi.yaml');

const KOORDINAT_DEFAULT = { latitude: -0.844396, longitude: 119.887543 };
const KOORDINAT_UNTAD = { latitude: -0.8364, longitude: 119.8936 };

// ---------- helper respons ----------
function kirimJSON(res, statusCode, data, extraHeaders = {}) {
    const body = JSON.stringify(data);
    res.writeHead(statusCode, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(body),
        ...extraHeaders
    });
    res.end(body);
}

function kirimError(res, statusCode, pesan, extraHeaders = {}) {
    kirimJSON(res, statusCode, { error: pesan }, extraHeaders);
}

// ---------- helper data ----------
async function bacaKos() {
    const isi = await fs.readFile(KOS_FILE, 'utf8');
    return JSON.parse(isi);
}

async function tulisKos(data) {
    await fs.writeFile(KOS_FILE, JSON.stringify(data, null, 2), 'utf8');
}

async function bacaKamar() {
    try {
        const isi = await fs.readFile(KAMAR_FILE, 'utf8');
        return JSON.parse(isi);
    } catch (err) {
        if (err.code === 'ENOENT') return [];
        throw err;
    }
}

async function tulisKamar(data) {
    await fs.writeFile(KAMAR_FILE, JSON.stringify(data, null, 2), 'utf8');
}

// ---------- helper request ----------
function buatError(statusCode, pesan) {
    const err = new Error(pesan);
    err.statusCode = statusCode;
    return err;
}

function bacaBody(req) {
    return new Promise((resolve, reject) => {
        let body = '';
        req.on('data', (chunk) => {
            body += chunk;
        });
        req.on('end', () => {
            if (body === '') return resolve(null);
            try {
                resolve(JSON.parse(body));
            } catch {
                reject(buatError(400, 'Body request bukan JSON yang valid'));
            }
        });
        req.on('error', reject);
    });
}

// ---------- keamanan ----------
async function periksaApiKey(req) {
    const kunci = req.headers['x-api-key'];
    if (!kunci) {
        throw buatError(401, 'API key tidak disertakan. Kirim melalui header x-api-key');
    }

    const isi = await fs.readFile(KEY_FILE, 'utf8');
    const pemilik = JSON.parse(isi).find((k) => k.key === kunci);
    if (!pemilik) {
        throw buatError(401, 'API key tidak dikenal');
    }
    return pemilik;
}

function samaAman(a, b) {
    const x = Buffer.from(String(a));
    const y = Buffer.from(String(b));
    return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function passwordCocok(password, user) {
    if (!password || !user || !user.salt || !user.passwordHash) return false;
    const hash = crypto.scryptSync(password, user.salt, 64).toString('hex');
    return samaAman(hash, user.passwordHash);
}

function keBase64Url(data) {
    return Buffer.from(JSON.stringify(data)).toString('base64url');
}

function tandaTangan(teks) {
    return crypto.createHmac('sha256', TOKEN_SECRET).update(teks).digest('base64url');
}

function buatToken(user) {
    const header = keBase64Url({ alg: 'HS256', typ: 'JWT' });
    const payload = keBase64Url({
        sub: String(user.id),
        username: user.username,
        role: user.role,
        exp: Math.floor(Date.now() / 1000) + MASA_TOKEN
    });
    const ttd = tandaTangan(`${header}.${payload}`);
    return `${header}.${payload}.${ttd}`;
}

function bacaToken(token) {
    const bagian = String(token).split('.');
    if (bagian.length !== 3) {
        throw buatError(401, 'Format token tidak valid');
    }

    const [header, payload, ttd] = bagian;
    if (!samaAman(ttd, tandaTangan(`${header}.${payload}`))) {
        throw buatError(401, 'Tanda tangan token tidak cocok');
    }

    let isi;
    try {
        isi = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    } catch {
        throw buatError(401, 'Payload token tidak valid');
    }

    if (!isi.exp || isi.exp < Math.floor(Date.now() / 1000)) {
        throw buatError(401, 'Token sudah kedaluwarsa, silakan login kembali');
    }
    return isi;
}

function bacaPengguna(req) {
    const nilai = req.headers['authorization'];
    if (!nilai || !nilai.startsWith('Bearer ')) {
        return null;
    }
    return bacaToken(nilai.slice(7).trim());
}

function wajibLogin(req) {
    const pengguna = bacaPengguna(req);
    if (!pengguna) {
        throw buatError(401, 'Anda belum login. Kirim token melalui header Authorization: Bearer <token>');
    }
    return pengguna;
}

function wajibRole(req, roleYangBoleh) {
    const pengguna = wajibLogin(req);
    if (!roleYangBoleh.includes(pengguna.role)) {
        throw buatError(403, `Role '${pengguna.role}' tidak berhak melakukan tindakan ini`);
    }
    return pengguna;
}

// ---------- logika kos dan kamar ----------
const KATEGORI_SAH = ['putra', 'putri', 'campur'];

function periksaKos(input, koordinatCadangan = KOORDINAT_DEFAULT) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
        throw buatError(400, 'Field wajib belum diisi: nama_kos, kategori, harga_bulanan');
    }

    const kurang = [];
    if (!input.nama_kos || typeof input.nama_kos !== 'string' || input.nama_kos.trim() === '') {
        kurang.push('nama_kos');
    }

    if (
        !input.kategori ||
        typeof input.kategori !== 'string' ||
        !KATEGORI_SAH.includes(input.kategori.trim().toLowerCase())
    ) {
        kurang.push('kategori (harus putra, putri, atau campur)');
    }

    const harga = Number(input.harga_bulanan);
    if (
        input.harga_bulanan === undefined ||
        input.harga_bulanan === null ||
        input.harga_bulanan === '' ||
        !Number.isFinite(harga) ||
        harga <= 0
    ) {
        kurang.push('harga_bulanan (harus berupa angka lebih dari 0)');
    }

    if (kurang.length > 0) {
        throw buatError(400, `Field wajib belum diisi atau tidak valid: ${kurang.join(', ')}`);
    }

    let latitude = koordinatCadangan.latitude;
    let longitude = koordinatCadangan.longitude;

    if (input.lokasi !== undefined && input.lokasi !== null) {
        if (typeof input.lokasi !== 'object' || Array.isArray(input.lokasi)) {
            throw buatError(400, 'Field lokasi harus berupa objek { lat, lng }');
        }
        if (input.lokasi.lat !== undefined && input.lokasi.lat !== null) {
            const lat = Number(input.lokasi.lat);
            if (!Number.isFinite(lat) || lat < -90 || lat > 90) {
                throw buatError(400, 'lokasi.lat harus berupa angka koordinat valid (-90 sampai 90)');
            }
            latitude = lat;
        }
        if (input.lokasi.lng !== undefined && input.lokasi.lng !== null) {
            const lng = Number(input.lokasi.lng);
            if (!Number.isFinite(lng) || lng < -180 || lng > 180) {
                throw buatError(400, 'lokasi.lng harus berupa angka koordinat valid (-180 sampai 180)');
            }
            longitude = lng;
        }
    }

    return {
        name: input.nama_kos.trim(),
        type: input.kategori.trim().toLowerCase(),
        price: harga,
        coordinates: {
            latitude,
            longitude
        }
    };
}

async function buatKos(input) {
    const bersih = periksaKos(input);
    const data = await bacaKos();
    const idBaru = data.length === 0 ? 1 : Math.max(...data.map((d) => d.id)) + 1;
    const itemBaru = { id: idBaru, ...bersih };

    data.push(itemBaru);
    await tulisKos(data);
    return itemBaru;
}

async function perbaruiKos(id, input) {
    const data = await bacaKos();
    const index = data.findIndex((d) => d.id === id);
    if (index === -1) {
        throw buatError(404, `kos dengan id ${id} tidak ditemukan`);
    }

    const koordinatLama = data[index].coordinates || KOORDINAT_DEFAULT;
    const bersih = periksaKos(input, koordinatLama);
    data[index] = { id, ...bersih };

    await tulisKos(data);
    return data[index];
}

async function hapusKosById(id) {
    const data = await bacaKos();
    const index = data.findIndex((d) => d.id === id);
    if (index === -1) {
        throw buatError(404, `kos dengan id ${id} tidak ditemukan`);
    }

    data.splice(index, 1);
    await tulisKos(data);

    // Jaga integritas relasi: bersihkan kamar yang merujuk ke kos_id yang dihapus
    const daftarKamar = await bacaKamar();
    const kamarTersisa = daftarKamar.filter((km) => km.kos_id !== id);
    if (kamarTersisa.length !== daftarKamar.length) {
        await tulisKamar(kamarTersisa);
    }
}

function periksaKamar(input, daftarKos, nilaiDefault = { kapasitas: 1, tersedia: true }) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
        throw buatError(400, 'Field wajib belum diisi: kos_id, nomor_kamar, harga_bulanan');
    }

    const kurang = [];
    const kosId = Number(input.kos_id);
    if (!Number.isInteger(kosId) || kosId < 1 || !daftarKos.some((k) => k.id === kosId)) {
        kurang.push('kos_id (harus merujuk ke id kos yang tersedia)');
    }

    if (!input.nomor_kamar || typeof input.nomor_kamar !== 'string' || input.nomor_kamar.trim() === '') {
        kurang.push('nomor_kamar');
    }

    const harga = Number(input.harga_bulanan);
    if (
        input.harga_bulanan === undefined ||
        input.harga_bulanan === null ||
        input.harga_bulanan === '' ||
        !Number.isFinite(harga) ||
        harga <= 0
    ) {
        kurang.push('harga_bulanan (harus berupa angka lebih dari 0)');
    }

    let kapasitas = nilaiDefault.kapasitas;
    if (input.kapasitas !== undefined && input.kapasitas !== null) {
        const cap = Number(input.kapasitas);
        if (!Number.isInteger(cap) || cap < 1) {
            kurang.push('kapasitas (harus bilangan bulat >= 1)');
        } else {
            kapasitas = cap;
        }
    }

    let tersedia = nilaiDefault.tersedia;
    if (input.tersedia !== undefined && input.tersedia !== null) {
        if (typeof input.tersedia !== 'boolean') {
            kurang.push('tersedia (harus boolean true/false)');
        } else {
            tersedia = input.tersedia;
        }
    }

    if (kurang.length > 0) {
        throw buatError(400, `Field wajib belum diisi atau tidak valid: ${kurang.join(', ')}`);
    }

    return {
        kos_id: kosId,
        nomor_kamar: input.nomor_kamar.trim(),
        kapasitas,
        harga_bulanan: harga,
        tersedia
    };
}

// ---------- versi ----------
function bentukKeluar(versi, item) {
    if (versi === 'v1') {
        return item;
    }

    const lat = item.coordinates ? item.coordinates.latitude : KOORDINAT_DEFAULT.latitude;
    const lng = item.coordinates ? item.coordinates.longitude : KOORDINAT_DEFAULT.longitude;
    return {
        id: item.id,
        nama_kos: item.name,
        kategori: item.type,
        harga_bulanan: item.price,
        lokasi: {
            lat,
            lng
        }
    };
}

// ---------- public api ----------
function ambilJSONDenganTimeout(urlString, options = {}, timeoutMs = 4500) {
    return new Promise((resolve, reject) => {
        const req = https.get(urlString, options, (res) => {
            let raw = '';
            res.on('data', (chunk) => {
                raw += chunk;
            });
            res.on('end', () => {
                if (res.statusCode < 200 || res.statusCode >= 300) {
                    return reject(new Error(`HTTP status ${res.statusCode}`));
                }
                try {
                    resolve(JSON.parse(raw));
                } catch {
                    reject(new Error('Format respons bukan JSON valid'));
                }
            });
        });

        req.setTimeout(timeoutMs, () => {
            req.destroy(new Error(`Timeout setelah ${timeoutMs}ms`));
        });

        req.on('error', (err) => reject(err));
    });
}

async function ambilDetailWilayahNominatim(lat, lon) {
    try {
        const url = `https://nominatim.openstreetmap.org/reverse?format=json&lat=${encodeURIComponent(lat)}&lon=${encodeURIComponent(lon)}&addressdetails=1`;
        const parsed = await ambilJSONDenganTimeout(url, {
            headers: {
                'User-Agent': 'AplikasiKosUntadPalu/2.0 (f5512510027@untad.ac.id)'
            }
        });

        if (!parsed || !parsed.address) {
            return {
                sumber: 'Nominatim (OpenStreetMap)',
                atribusi: 'Data © OpenStreetMap contributors',
                status: 'fallback',
                pesan: 'Data wilayah tidak ditemukan pada respons Nominatim',
                kota_default: 'Palu',
                provinsi_default: 'Sulawesi Tengah'
            };
        }

        const addr = parsed.address;
        const kota = addr.city || addr.town || addr.county || 'Palu';
        const kecamatan = addr.district || addr.municipality || addr.city_district || 'Kecamatan tidak tercatat';
        const provinsi = addr.state || 'Sulawesi Tengah';
        const kodePos = addr.postcode || '-';

        return {
            sumber: 'Nominatim (OpenStreetMap)',
            atribusi: 'Data © OpenStreetMap contributors',
            status: 'ok',
            display_name: `${kecamatan}, ${kota}, ${provinsi}, ${kodePos}, Indonesia`,
            kecamatan,
            kota,
            provinsi,
            postcode: kodePos
        };
    } catch (err) {
        console.warn('[Fallback Nominatim]:', err.message);
        return {
            sumber: 'Nominatim (OpenStreetMap)',
            atribusi: 'Data © OpenStreetMap contributors',
            status: 'fallback',
            pesan: 'Layanan Nominatim lambat/tidak terjangkau, data utama kos tetap aman',
            kota_default: 'Palu',
            provinsi_default: 'Sulawesi Tengah'
        };
    }
}

async function ambilJarakKeUntadOSRM(lat, lon) {
    try {
        // Format OSRM: {longitude},{latitude};{longitude},{latitude}
        const url = `https://router.project-osrm.org/route/v1/driving/${encodeURIComponent(lon)},${encodeURIComponent(lat)};${KOORDINAT_UNTAD.longitude},${KOORDINAT_UNTAD.latitude}?overview=false`;
        const parsed = await ambilJSONDenganTimeout(
            url,
            {
                headers: {
                    'User-Agent': 'AplikasiKosUntadPalu/2.0 (f5512510027@untad.ac.id)'
                }
            },
            5000
        );

        if (!parsed || parsed.code !== 'Ok' || !Array.isArray(parsed.routes) || parsed.routes.length === 0) {
            throw new Error('Rute OSRM tidak ditemukan');
        }

        const rute = parsed.routes[0];
        const jarakMeter = Math.round(rute.distance);
        const jarakKm = Number((rute.distance / 1000).toFixed(2));
        const estimasiMenitMotor = Math.max(1, Math.round(rute.duration / 60));
        const estimasiMenitJalanKaki = Math.max(1, Math.round(jarakMeter / 80));

        return {
            sumber: 'OSRM Routing API (router.project-osrm.org)',
            atribusi: 'Routing by OSRM & Map data © OpenStreetMap contributors',
            fungsi: 'Menghitung jarak rute jalan raya dan estimasi waktu tempuh dari kos menuju Kampus Universitas Tadulako',
            status: 'ok',
            tujuan: 'Kampus Universitas Tadulako (Tondo, Palu)',
            koordinat_tujuan: {
                lat: KOORDINAT_UNTAD.latitude,
                lng: KOORDINAT_UNTAD.longitude
            },
            jarak_meter: jarakMeter,
            jarak_km: jarakKm,
            estimasi_waktu_motor_menit: estimasiMenitMotor,
            estimasi_waktu_jalan_kaki_menit: estimasiMenitJalanKaki
        };
    } catch (err) {
        console.warn('[Fallback OSRM]:', err.message);
        return {
            sumber: 'OSRM Routing API (router.project-osrm.org)',
            atribusi: 'Routing by OSRM & Map data © OpenStreetMap contributors',
            fungsi: 'Menghitung jarak rute jalan raya dan estimasi waktu tempuh dari kos menuju Kampus Universitas Tadulako',
            status: 'fallback',
            tujuan: 'Kampus Universitas Tadulako (Tondo, Palu)',
            jarak_meter: null,
            jarak_km: null,
            estimasi_waktu_motor_menit: null,
            estimasi_waktu_jalan_kaki_menit: null,
            pesan: 'Server OSRM eksternal sedang lambat/timeout, data utama kos tetap ditampilkan'
        };
    }
}

// ---------- handler ----------
async function tanganiOpenApi(req, res) {
    const isi = await fs.readFile(OPENAPI_FILE, 'utf8');
    res.writeHead(200, {
        'Content-Type': 'text/yaml; charset=utf-8',
        'Content-Length': Buffer.byteLength(isi)
    });
    res.end(isi);
}

async function tanganiLogin(req, res) {
    if (req.method !== 'POST') {
        res.setHeader('Allow', 'POST');
        return kirimError(res, 405, 'Endpoint /login hanya menerima method POST');
    }

    const input = await bacaBody(req);
    if (!input || typeof input.username !== 'string' || typeof input.password !== 'string') {
        return kirimError(res, 400, 'Body harus memuat username dan password');
    }

    const isi = await fs.readFile(USER_FILE, 'utf8');
    const users = JSON.parse(isi);
    const user = users.find((u) => u.username === input.username.trim());
    if (!user || !passwordCocok(input.password, user)) {
        return kirimError(res, 401, 'Username atau password salah');
    }

    return kirimJSON(res, 200, {
        token: buatToken(user),
        tokenType: 'Bearer',
        expiresIn: MASA_TOKEN,
        user: {
            id: user.id,
            username: user.username,
            role: user.role
        }
    });
}

async function tanganiProfil(req, res) {
    if (req.method !== 'GET') {
        res.setHeader('Allow', 'GET');
        return kirimError(res, 405, 'Endpoint /me hanya menerima method GET');
    }

    const pengguna = wajibLogin(req);
    const sisaDetik = Math.max(0, pengguna.exp - Math.floor(Date.now() / 1000));
    return kirimJSON(res, 200, {
        id: Number(pengguna.sub),
        username: pengguna.username,
        role: pengguna.role,
        sisaDetik
    });
}

async function daftarKos(req, res, url, versi) {
    let data = await bacaKos();
    if (versi === 'v1') {
        const tipe = url.searchParams.get('type');
        if (tipe) {
            data = data.filter((item) => String(item.type).toLowerCase() === tipe.toLowerCase());
        }
        return kirimJSON(res, 200, data.map((item) => bentukKeluar('v1', item)));
    }

    const kategori = url.searchParams.get('kategori');
    if (kategori) {
        data = data.filter((item) => String(item.type).toLowerCase() === kategori.toLowerCase());
    }
    return kirimJSON(res, 200, data.map((item) => bentukKeluar('v2', item)));
}

async function detailKos(req, res, id, versi) {
    const daftar = await bacaKos();
    const item = daftar.find((d) => d.id === id);
    if (!item) {
        return kirimError(res, 404, `kos dengan id ${id} tidak ditemukan`);
    }

    if (versi === 'v1') {
        return kirimJSON(res, 200, bentukKeluar('v1', item));
    }

    const daftarKamar = await bacaKamar();
    const lat = item.coordinates ? item.coordinates.latitude : KOORDINAT_DEFAULT.latitude;
    const lon = item.coordinates ? item.coordinates.longitude : KOORDINAT_DEFAULT.longitude;

    const [wilayah, jarakUntad] = await Promise.all([
        ambilDetailWilayahNominatim(lat, lon),
        ambilJarakKeUntadOSRM(lat, lon)
    ]);

    const kamarTerkait = daftarKamar.filter((km) => km.kos_id === id);
    return kirimJSON(res, 200, {
        ...bentukKeluar('v2', item),
        kamar: kamarTerkait,
        public_api: {
            nominatim_wilayah: wilayah,
            osrm_jarak_ke_untad: jarakUntad
        }
    });
}

async function tambahKosV2(req, res) {
    const input = await bacaBody(req);
    const itemBaru = await buatKos(input);
    res.setHeader('Location', `/v2/kos/${itemBaru.id}`);
    return kirimJSON(res, 201, bentukKeluar('v2', itemBaru));
}

async function ubahKosV2(req, res, id) {
    const input = await bacaBody(req);
    const itemDiperbarui = await perbaruiKos(id, input);
    return kirimJSON(res, 200, bentukKeluar('v2', itemDiperbarui));
}

async function hapusKosV2(req, res, id) {
    await hapusKosById(id);
    res.writeHead(204);
    return res.end();
}

async function daftarKamarV2(req, res, url) {
    let kamar = await bacaKamar();
    const kosIdParam = url.searchParams.get('kos_id');
    if (kosIdParam !== null) {
        const kosId = Number(kosIdParam);
        if (!Number.isInteger(kosId) || kosId < 1) {
            return kirimError(res, 400, 'kos_id harus bilangan bulat positif');
        }
        kamar = kamar.filter((k) => k.kos_id === kosId);
    }
    return kirimJSON(res, 200, kamar);
}

async function detailKamarV2(req, res, id) {
    const kamar = await bacaKamar();
    const item = kamar.find((k) => k.id === id);
    if (!item) {
        return kirimError(res, 404, `kamar dengan id ${id} tidak ditemukan`);
    }
    return kirimJSON(res, 200, item);
}

async function tambahKamarV2(req, res) {
    const input = await bacaBody(req);
    const [daftarKamar, daftarKos] = await Promise.all([bacaKamar(), bacaKos()]);
    const bersih = periksaKamar(input, daftarKos);

    const idBaru = daftarKamar.length === 0 ? 1 : Math.max(...daftarKamar.map((k) => k.id)) + 1;
    const kamarBaru = { id: idBaru, ...bersih };

    daftarKamar.push(kamarBaru);
    await tulisKamar(daftarKamar);

    res.setHeader('Location', `/v2/kamar/${idBaru}`);
    return kirimJSON(res, 201, kamarBaru);
}

async function ubahKamarV2(req, res, id) {
    const input = await bacaBody(req);
    const [daftarKamar, daftarKos] = await Promise.all([bacaKamar(), bacaKos()]);
    const index = daftarKamar.findIndex((k) => k.id === id);
    if (index === -1) {
        return kirimError(res, 404, `kamar dengan id ${id} tidak ditemukan`);
    }

    const bersih = periksaKamar(input, daftarKos, {
        kapasitas: daftarKamar[index].kapasitas,
        tersedia: daftarKamar[index].tersedia
    });

    daftarKamar[index] = { id, ...bersih };
    await tulisKamar(daftarKamar);
    return kirimJSON(res, 200, daftarKamar[index]);
}

async function hapusKamarV2(req, res, id) {
    const daftarKamar = await bacaKamar();
    const index = daftarKamar.findIndex((k) => k.id === id);
    if (index === -1) {
        return kirimError(res, 404, `kamar dengan id ${id} tidak ditemukan`);
    }

    daftarKamar.splice(index, 1);
    await tulisKamar(daftarKamar);
    res.writeHead(204);
    return res.end();
}

// ---------- graphql: schema ----------
const schema = buildSchema(`
    type Lokasi {
        lat: Float!
        lng: Float!
    }

    type Kamar {
        id: Int!
        kos_id: Int!
        nomor_kamar: String!
        kapasitas: Int!
        harga_bulanan: Int!
        tersedia: Boolean!
    }

    type WilayahPublik {
        sumber: String!
        atribusi: String
        status: String!
        display_name: String
        kecamatan: String
        kota: String
        provinsi: String
        postcode: String
        pesan: String
    }

    type JarakUntadPublik {
        sumber: String!
        atribusi: String
        fungsi: String
        status: String!
        tujuan: String!
        koordinat_tujuan: Lokasi
        jarak_meter: Int
        jarak_km: Float
        estimasi_waktu_motor_menit: Int
        estimasi_waktu_jalan_kaki_menit: Int
        pesan: String
    }

    type PublicApiKos {
        nominatim_wilayah: WilayahPublik!
        osrm_jarak_ke_untad: JarakUntadPublik!
    }

    type Kos {
        id: Int!
        nama_kos: String!
        kategori: String!
        harga_bulanan: Int!
        lokasi: Lokasi!
        kamar: [Kamar!]!
        public_api: PublicApiKos
    }

    type Query {
        semuaKos(kategori: String): [Kos!]!
        kosById(id: Int!): Kos
        semuaKamar(kos_id: Int): [Kamar!]!
    }

    type Mutation {
        tambahKos(
            nama_kos: String!
            kategori: String!
            harga_bulanan: Int!
            lat: Float
            lng: Float
        ): Kos!
        ubahKos(
            id: Int!
            nama_kos: String!
            kategori: String!
            harga_bulanan: Int!
            lat: Float
            lng: Float
        ): Kos!
        hapusKos(id: Int!): Boolean!
    }
`);

// ---------- fungsi pelengkap ----------
function lengkapiKos(item, daftarKamar) {
    const kosV2 = bentukKeluar('v2', item);
    return {
        ...kosV2,
        kamar: daftarKamar.filter((km) => km.kos_id === kosV2.id),
        public_api: async () => {
            const [nominatim_wilayah, osrm_jarak_ke_untad] = await Promise.all([
                ambilDetailWilayahNominatim(kosV2.lokasi.lat, kosV2.lokasi.lng),
                ambilJarakKeUntadOSRM(kosV2.lokasi.lat, kosV2.lokasi.lng)
            ]);
            return { nominatim_wilayah, osrm_jarak_ke_untad };
        }
    };
}

// ---------- graphql: resolver ----------
const resolver = {
    semuaKos: async ({ kategori }) => {
        const [daftarKos, daftarKamar] = await Promise.all([bacaKos(), bacaKamar()]);
        let hasil = daftarKos;
        if (kategori) {
            hasil = hasil.filter((k) => String(k.type).toLowerCase() === kategori.toLowerCase());
        }
        return hasil.map((item) => lengkapiKos(item, daftarKamar));
    },

    kosById: async ({ id }) => {
        const [daftarKos, daftarKamar] = await Promise.all([bacaKos(), bacaKamar()]);
        const ditemukan = daftarKos.find((d) => d.id === Number(id));
        if (!ditemukan) return null;
        return lengkapiKos(ditemukan, daftarKamar);
    },

    semuaKamar: async ({ kos_id }) => {
        const daftarKamar = await bacaKamar();
        if (kos_id !== undefined && kos_id !== null) {
            return daftarKamar.filter((km) => km.kos_id === Number(kos_id));
        }
        return daftarKamar;
    },

    tambahKos: async ({ nama_kos, kategori, harga_bulanan, lat, lng }, context) => {
        wajibRole(context.req, ['admin']);

        const payload = {
            nama_kos,
            kategori,
            harga_bulanan,
            ...(lat !== undefined || lng !== undefined ? { lokasi: { lat, lng } } : {})
        };
        const itemBaru = await buatKos(payload);
        return lengkapiKos(itemBaru, []);
    },

    ubahKos: async ({ id, nama_kos, kategori, harga_bulanan, lat, lng }, context) => {
        wajibRole(context.req, ['admin']);

        const payload = {
            nama_kos,
            kategori,
            harga_bulanan,
            ...(lat !== undefined || lng !== undefined ? { lokasi: { lat, lng } } : {})
        };
        const [itemDiperbarui, daftarKamar] = await Promise.all([
            perbaruiKos(Number(id), payload),
            bacaKamar()
        ]);
        return lengkapiKos(itemDiperbarui, daftarKamar);
    },

    hapusKos: async ({ id }, context) => {
        wajibRole(context.req, ['admin']);
        await hapusKosById(Number(id));
        return true;
    }
};

// ---------- graphql: handler ----------
async function tanganiGraphQL(req, res) {
    if (req.method !== 'POST') {
        res.setHeader('Allow', 'POST');
        return kirimError(res, 405, 'Endpoint /graphql hanya menerima method POST');
    }

    const body = await bacaBody(req);
    if (!body || typeof body.query !== 'string' || !body.query.trim()) {
        return kirimError(res, 400, 'Body harus berupa JSON yang memiliki field query');
    }

    const hasil = await graphql({
        schema,
        source: body.query,
        rootValue: resolver,
        variableValues: body.variables || {},
        contextValue: { req }
    });

    if (hasil.errors && hasil.errors.length > 0) {
        const authErr = hasil.errors.find(
            (e) =>
                e.originalError &&
                (e.originalError.statusCode === 401 || e.originalError.statusCode === 403)
        );
        if (authErr) {
            return kirimJSON(res, authErr.originalError.statusCode, {
                errors: hasil.errors.map((e) => ({ message: e.message })),
                data: hasil.data || null
            });
        }
    }

    return kirimJSON(res, 200, hasil);
}

// ---------- router ----------
async function router(req, res) {
    const url = new URL(req.url, `http://localhost:${PORT}`);
    const segmen = url.pathname.split('/').filter(Boolean);

    if (req.method === 'GET' && segmen.length === 1 && segmen[0] === 'openapi.yaml') {
        return tanganiOpenApi(req, res);
    }

    const aplikasi = await periksaApiKey(req);
    console.log(`  aplikasi: ${aplikasi.client}`);

    if (segmen.length === 1 && segmen[0] === 'login') {
        return tanganiLogin(req, res);
    }

    if (segmen.length === 1 && segmen[0] === 'me') {
        return tanganiProfil(req, res);
    }

    if (segmen.length === 1 && segmen[0] === 'graphql') {
        return tanganiGraphQL(req, res);
    }

    const versi = segmen[0];
    if (versi !== 'v1' && versi !== 'v2') {
        return kirimError(res, 404, 'Alamat harus diawali /v1 atau /v2');
    }

    const alamat = segmen.slice(1);

    if (versi === 'v1') {
        res.setHeader('Sunset', new Date(V1_BERAKHIR).toUTCString());
        if (alamat[0] !== 'kos' || alamat.length > 2) {
            return kirimError(res, 404, 'Endpoint /v1 tidak ditemukan');
        }
        if (alamat.length === 1) {
            if (req.method === 'GET') return daftarKos(req, res, url, 'v1');
            res.setHeader('Allow', 'GET');
            return kirimError(res, 405, 'Versi /v1 hanya melayani operasi GET');
        }
        const id = Number(alamat[1]);
        if (!Number.isInteger(id) || id < 1) {
            return kirimError(res, 400, 'id harus berupa bilangan bulat positif');
        }
        if (req.method === 'GET') return detailKos(req, res, id, 'v1');
        res.setHeader('Allow', 'GET');
        return kirimError(res, 405, 'Versi /v1 hanya melayani operasi GET');
    }

    if (alamat[0] === 'kos') {
        if (alamat.length === 1) {
            if (req.method === 'GET') return daftarKos(req, res, url, 'v2');
            if (req.method === 'POST') {
                wajibRole(req, ['admin']);
                return tambahKosV2(req, res);
            }
            res.setHeader('Allow', 'GET, POST');
            return kirimError(res, 405, `Method ${req.method} tidak didukung pada /v2/kos`);
        }

        if (alamat.length === 2) {
            const id = Number(alamat[1]);
            if (!Number.isInteger(id) || id < 1) {
                return kirimError(res, 400, 'id harus berupa bilangan bulat positif');
            }
            if (req.method === 'GET') return detailKos(req, res, id, 'v2');
            if (req.method === 'PUT') {
                wajibRole(req, ['admin']);
                return ubahKosV2(req, res, id);
            }
            if (req.method === 'DELETE') {
                wajibRole(req, ['admin']);
                return hapusKosV2(req, res, id);
            }
            res.setHeader('Allow', 'GET, PUT, DELETE');
            return kirimError(res, 405, `Method ${req.method} tidak didukung pada /v2/kos/:id`);
        }
    }

    if (alamat[0] === 'kamar') {
        if (alamat.length === 1) {
            if (req.method === 'GET') return daftarKamarV2(req, res, url);
            if (req.method === 'POST') {
                wajibRole(req, ['admin']);
                return tambahKamarV2(req, res);
            }
            res.setHeader('Allow', 'GET, POST');
            return kirimError(res, 405, `Method ${req.method} tidak didukung pada /v2/kamar`);
        }

        if (alamat.length === 2) {
            const id = Number(alamat[1]);
            if (!Number.isInteger(id) || id < 1) {
                return kirimError(res, 400, 'id kamar harus berupa bilangan bulat positif');
            }
            if (req.method === 'GET') return detailKamarV2(req, res, id);
            if (req.method === 'PUT') {
                wajibRole(req, ['admin']);
                return ubahKamarV2(req, res, id);
            }
            if (req.method === 'DELETE') {
                wajibRole(req, ['admin']);
                return hapusKamarV2(req, res, id);
            }
            res.setHeader('Allow', 'GET, PUT, DELETE');
            return kirimError(res, 405, `Method ${req.method} tidak didukung pada /v2/kamar/:id`);
        }
    }

    return kirimError(res, 404, 'Endpoint tidak ditemukan');
}

// ---------- server ----------
const server = http.createServer(async (req, res) => {
    console.log(`${new Date().toISOString()} ${req.method} ${req.url}`);
    try {
        await router(req, res);
    } catch (err) {
        if (err.statusCode) {
            return kirimError(res, err.statusCode, err.message);
        }
        console.error(err);
        kirimError(res, 500, 'Terjadi kesalahan pada server');
    }
});

server.listen(PORT, () => {
    console.log(`Server berjalan di http://localhost:${PORT}`);
});