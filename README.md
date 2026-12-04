# SDK TP-Link TL-WR840N v6 · Preview

SDK Node.js independen untuk perangkat yang Anda miliki atau diizinkan kelola. Kandidat `1.4.0-rc.1` menyediakan SDK JavaScript dan deklarasi TypeScript. Gunakan Node.js 18 atau yang lebih baru.

Untuk mulai membaca data router, lihat [panduan OID](docs/OID_READ_GUIDE.md). Panduan itu memuat build yang diuji, nama objek, atribut, dan contoh hasil baca untuk dashboard.

## Kompatibilitas dan aset lokal

SDK memuat dua aset firmware dari folder lokal saat `login()` dipanggil. Gunakan salinan asli `encrypt.js` dan `tpEncrypt.js` dari firmware TP-Link yang boleh Anda gunakan. Kandidat ini memverifikasi SHA-256 kedua file untuk build `0.9.1 4.17 v0001.0 Build 201124 Rel.64328n` sebelum membuka koneksi login. File yang hilang atau berbeda menghasilkan `TPLINK_FIRMWARE_ASSETS`. Untuk build lain, verifikasi kompatibilitas sebelum penggunaan.

Simpan kedua file di folder di luar proyek. Atur `firmwareAssetDir` saat membuat klien atau gunakan `TPLINK_FIRMWARE_ASSET_DIR`. Opsi dari kode diprioritaskan. Paket dan arsip sumber ini memuat kode SDK, tipe, dokumentasi, dan lisensi MIT. Arsip sumber juga menyertakan tes.

| Kemampuan | Kondisi |
| --- | --- |
| `probeRouter()` dan fungsi parsing | Dapat dipakai tanpa aset lokal. |
| `login()`, `getFullStatus()`, pembacaan klien, dan operasi lain yang memerlukan sesi | Memerlukan dua aset lokal yang cocok serta kredensial router. |
| `oid_str.js`, `lib.js`, dan `err.js` | Di luar dependensi runtime SDK ini. `oid_str.js` digunakan validator registry pada proyek asal. |
| CLI, validator registry, dan dekoder backup | Di luar cakupan paket SDK ini. |

## Contoh pemakaian

Clone repo ini. Dari proyek Node.js yang akan menggunakan SDK, jalankan `npm install ../tplink-wr840n-cgi-sdk` dan sesuaikan jalurnya dengan lokasi hasil clone. Siapkan `TPLINK_HOST`, `TPLINK_PASS`, dan `TPLINK_FIRMWARE_ASSET_DIR` di lingkungan aplikasi. Atur `TPLINK_USER` jika diperlukan.

```js
const { TPLinkGDPRClient } = require('tplink-wr840n-cgi');

async function showRouterModel() {
  const client = new TPLinkGDPRClient({
    host: process.env.TPLINK_HOST,
    username: process.env.TPLINK_USER,
    password: process.env.TPLINK_PASS
  });

  try {
    await client.login();
    const status = await client.getFullStatus();
    console.log(status.device.model);
  } finally {
    await client.logout();
    client.close();
  }
}

showRouterModel().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
```

Untuk menjalankan rangkaian tes, jalankan `npm test` dari repo SDK. Atur `TPLINK_SDK_TEST_ASSET_DIR` ke folder aset asli untuk menjalankan tes tambahan login dan status dengan koneksi mock. Tes menggunakan koneksi mock. Kandidat ini belum diuji ulang pada router fisik.
