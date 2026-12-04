# Panduan baca OID

OID di panduan ini adalah nama objek data yang diminta SDK dari router. Gunakan daftar berikut untuk memilih objek dan atribut saat membuat aplikasi pemantauan.

## Cakupan pengujian

Empat pembacaan berikut tercatat pada audit perangkat **TP-Link TL-WR840N v6**, firmware **`0.9.1 4.17 v0001.0 Build 201124 Rel.64328n`**, dalam mode **Hotspot/WISP**. Kandidat SDK `1.4.0-rc.1` diuji dengan koneksi mock. Pengujian ulang kandidat pada perangkat fisik dan dukungan build lain masih terbuka.

| Objek | Aksi yang teruji | Atribut yang berguna | Contoh penggunaan |
| --- | --- | --- | --- |
| `IGD_DEV_INFO` | `ACT.GET` | `modelName`, `hardwareVersion`, `softwareVersion`, `upTime` | Membuat kartu status perangkat dan mencatat uptime. |
| `LAN_HOST_ENTRY` | `ACT.GL` | `IPAddress`, `MACAddress`, `hostName`, `leaseTimeRemaining`, `X_TP_ConnType` | Menampilkan daftar klien dari tabel DHCP. |
| `LAN_ETH_INTF` | `ACT.GL` | `status`, `maxBitRate`, `duplexMode`, `__ifName` | Menampilkan status link dan kecepatan port fisik. |
| `LAN_WLAN_ASSOC_DEV` | `ACT.GS` | `associatedDeviceMACAddress`, `X_TP_TotalPacketsSent`, `X_TP_TotalPacketsReceived` | Menampilkan klien Wi-Fi pada antarmuka induk yang dipilih. SDK menangani `pStack` untuk pembacaan ini melalui `getFullStatus()`. |

`ACT.GET` membaca satu objek. `ACT.GL` membaca daftar entri. `ACT.GS` membaca daftar di bawah objek induk dengan `pStack`. Tabel DHCP dan daftar klien Wi-Fi dapat berbeda karena merekam informasi yang berbeda.

## Contoh baca model dan versi firmware

Ikuti [contoh penyiapan SDK](../README.md#contoh-pemakaian), lalu gunakan klien yang sudah berhasil menjalankan `login()` seperti berikut.

```js
const { ACT } = require('tplink-wr840n-cgi');

async function bacaInfoPerangkat(client) {
  const hasil = await client.call([{
    act: ACT.GET,
    oid: 'IGD_DEV_INFO',
    attrs: ['modelName', 'softwareVersion', 'upTime']
  }]);

  if (hasil.errorCode !== 0) {
    throw new Error(`Router mengembalikan kode ${hasil.errorCode}`);
  }

  return hasil.blocks[0]?.data ?? null;
}
```

Contoh berikut memakai nilai waktu aktif ilustratif. Respons mentah SDK menyimpan nilai atribut sebagai string.

```json
{
  "modelName": "TL-WR840N",
  "softwareVersion": "0.9.1 4.17 v0001.0 Build 201124 Rel.64328n",
  "upTime": "86420"
}
```

Untuk aplikasi yang membutuhkan status perangkat dan daftar klien sekaligus, mulai dari `client.getFullStatus()`. Gunakan `client.call()` saat Anda ingin memilih objek dan atribut secara spesifik.
