'use strict';

/**
 * TP-Link TL-WR840N v6 GDPR CGI Client SDK
 * Native Challenge-Response (RSA-512 + AES-128-CBC) over HTTP /cgi_gdpr
 * Zero external npm dependencies (uses Node.js built-in crypto, net, vm, fs).
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const crypto = require('crypto');
const net = require('net');

const FIRMWARE_ASSETS = {
  'encrypt.js': '8ef5ccf7a629d6463d6a1675c482d8938941d94740e306f83a2d0ac7477ef4d7',
  'tpEncrypt.js': 'a97c1c2a8406eb1487e3faf92a0cd506bca4f066bcea925ab11967db1fe1e630'
};

const ACT = {
  GET: 1,
  SET: 2,
  ADD: 3,
  DEL: 4,
  GL: 5,  // Get List
  GS: 6,  // Get Sublist (requires pStack)
  OP: 7,  // Operation (reboot, scan, WPS)
  CGI: 8  // CGI endpoint (/cgi/getParm, /cgi/login, /cgi/info)
};

function intToIp(num) {
  const n = Number(num);
  if (!Number.isFinite(n)) return String(num || '-');
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

function firmwareAssetError(message, cause) {
  const error = new Error(message, { cause });
  error.code = 'TPLINK_FIRMWARE_ASSETS';
  return error;
}

function createEncryptorContext(directory) {
  if (!directory) {
    throw firmwareAssetError(
      'Login requires local encrypt.js and tpEncrypt.js. Set firmwareAssetDir or TPLINK_FIRMWARE_ASSET_DIR.'
    );
  }

  const sources = Object.entries(FIRMWARE_ASSETS).map(([name, expectedHash]) => {
    let data;
    try {
      data = fs.readFileSync(path.join(directory, name));
    } catch (cause) {
      throw firmwareAssetError(`Cannot read ${name} in firmware asset directory ${directory}.`, cause);
    }
    if (crypto.createHash('sha256').update(data).digest('hex') !== expectedHash) {
      throw firmwareAssetError(`${name} does not match the audited TL-WR840N firmware build 201124.`);
    }
    return data.toString('utf8');
  });

  const ctx = {
    $: { extend: Object.assign },
    window: {},
    navigator: { appName: 'Netscape', appVersion: '5.0' },
    console,
    localStorage: {
      _data: {},
      setItem(k, v) { this._data[k] = String(v); },
      getItem(k) { return this._data[k]; },
      removeItem(k) { delete this._data[k]; }
    },
    CryptoJS: {
      MD5: (t) => ({ toString: () => crypto.createHash('md5').update(t).digest('hex') }),
      enc: { Utf8: { parse: (s) => Buffer.from(s, 'utf8') } },
      mode: { CBC: 'CBC' },
      pad: { Pkcs7: 'Pkcs7' },
      AES: {
        encrypt: (text, keyBuf, opt) => {
          const cipher = crypto.createCipheriv('aes-128-cbc', keyBuf, opt.iv);
          return {
            toString: () => Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]).toString('base64')
          };
        },
        decrypt: (b64, keyBuf, opt) => {
          const decipher = crypto.createDecipheriv('aes-128-cbc', keyBuf, opt.iv);
          return {
            toString: () => Buffer.concat([decipher.update(Buffer.from(b64, 'base64')), decipher.final()]).toString('utf8')
          };
        }
      }
    }
  };
  ctx.window = ctx;
  vm.createContext(ctx);
  vm.runInContext(sources.join('\n'), ctx);
  return ctx;
}

function unchunkBuffer(buf) {
  const parts = [];
  let pos = 0;
  const crlf = Buffer.from('\r\n');
  while (pos < buf.length) {
    const rn = buf.indexOf(crlf, pos);
    if (rn === -1) break;
    const len = parseInt(buf.subarray(pos, rn).toString('ascii').trim(), 16);
    if (isNaN(len) || len === 0) break;
    parts.push(buf.subarray(rn + 2, rn + 2 + len));
    pos = rn + 2 + len + 2;
  }
  return parts.length ? Buffer.concat(parts) : buf;
}

function parseRawHttpResponse(rawBuf) {
  const buf = Buffer.isBuffer(rawBuf) ? rawBuf : Buffer.from(String(rawBuf || ''), 'utf8');
  const sep = Buffer.from('\r\n\r\n');
  const idx = buf.indexOf(sep);
  if (idx === -1) return { statusCode: 0, headers: {}, body: buf.toString('utf8'), bodyBuffer: buf };
  const hdrPart = buf.subarray(0, idx).toString('latin1');
  let bodyBuf = buf.subarray(idx + 4);
  const lines = hdrPart.split('\r\n');
  const statusCode = parseInt((lines[0].split(' ')[1] || '0'), 10);
  const hdrs = {};
  for (let i = 1; i < lines.length; i++) {
    const c = lines[i].indexOf(':');
    if (c !== -1) {
      const k = lines[i].slice(0, c).trim().toLowerCase();
      const v = lines[i].slice(c + 1).trim();
      hdrs[k] = hdrs[k] ? `${hdrs[k]}; ${v}` : v;
    }
  }
  const isBinary = (hdrs['content-type'] || '').includes('octet-stream') || (hdrs['content-disposition'] || '').includes('attachment');
  const isChunked = (hdrs['transfer-encoding'] || '').toLowerCase().includes('chunked');
  if (isChunked) {
    bodyBuf = unchunkBuffer(bodyBuf);
  } else if (!isBinary && /^[0-9a-f]+\r\n/i.test(bodyBuf.subarray(0, 16).toString('latin1')) && bodyBuf[0] !== 0x3c) {
    bodyBuf = unchunkBuffer(bodyBuf);
  }
  const bodyStr = isBinary ? '' : bodyBuf.toString('utf8').trim();
  return { statusCode, headers: hdrs, body: bodyStr, bodyBuffer: bodyBuf };
}

function rawHttpRequest(hostname, method, reqPath, body, headers, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const socket = new net.Socket();
    let responseData = Buffer.alloc(0);

    socket.connect(80, hostname, () => {
      const bodyBuf = Buffer.from(body || '', 'utf8');
      let reqStr = `${method} ${reqPath} HTTP/1.1\r\n`;
      reqStr += `Host: ${hostname}\r\n`;
      reqStr += `User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36\r\n`;
      if (method === 'POST') {
        reqStr += `Origin: http://${hostname}\r\n`;
        reqStr += `Content-Type: text/plain\r\n`;
      }
      reqStr += `Connection: close\r\n`;
      if (headers) {
        for (const [k, v] of Object.entries(headers)) {
          reqStr += `${k}: ${v}\r\n`;
        }
      }
      if (method === 'POST') {
        reqStr += `Content-Length: ${bodyBuf.length}\r\n`;
      }
      reqStr += '\r\n';
      socket.write(reqStr);
      if (bodyBuf.length) socket.write(bodyBuf);
    });

    function finish() {
      if (socket.destroyed) return;
      socket.destroy();
      resolve(parseRawHttpResponse(responseData));
    }

    socket.on('data', chunk => {
      responseData = Buffer.concat([responseData, chunk]);
      const s = responseData.toString('binary');
      const idx = s.indexOf('\r\n\r\n');
      if (idx !== -1) {
        const h = s.slice(0, idx);
        const cl = h.match(/content-length:\s*(\d+)/i);
        if (cl && responseData.length >= idx + 4 + parseInt(cl[1], 10)) finish();
        if (s.includes('\r\n0\r\n\r\n')) finish();
      }
    });
    socket.on('end', finish);
    socket.on('error', reject);
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      reject(new Error(`Connection timeout to router ${hostname} after ${timeoutMs}ms`));
    });
  });
}

/**
 * Persistent HTTP/1.1 keep-alive raw TCP connection.
 * Required by TP-Link TL-WR840N v6 GDPR firmware on cold/post-logout sessions:
 * httpd expects `POST /cgi_gdpr (login)` + `GET / (with Cookie)` + subsequent `POST /cgi_gdpr`
 * over a persistent keep-alive connection before committing the session AES context.
 */
class KeepAliveConnection {
  constructor(hostname, timeoutMs = 8000) {
    this.hostname = hostname;
    this.timeoutMs = timeoutMs;
    this.socket = null;
  }

  _ensureSocket() {
    return new Promise((resolve, reject) => {
      if (this.socket && !this.socket.destroyed && this.socket.writable) {
        this.socket.ref();
        return resolve(this.socket);
      }
      const sock = new net.Socket();
      const onErr = (err) => {
        sock.destroy();
        reject(err);
      };
      sock.once('error', onErr);
      sock.connect(80, this.hostname, () => {
        sock.off('error', onErr);
        sock.on('error', () => {
          if (this.socket === sock) this.socket = null;
        });
        sock.on('close', () => {
          if (this.socket === sock) this.socket = null;
        });
        this.socket = sock;
        resolve(sock);
      });
    });
  }

  async request(method, reqPath, body, headers) {
    let sock;
    try {
      sock = await this._ensureSocket();
    } catch (err) {
      throw err;
    }

    return new Promise((resolve, reject) => {
      let responseData = Buffer.alloc(0);
      let settled = false;

      const bodyBuf = Buffer.from(body || '', 'utf8');
      let reqStr = `${method} ${reqPath} HTTP/1.1\r\n`;
      reqStr += `Host: ${this.hostname}\r\n`;
      reqStr += `User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36\r\n`;
      reqStr += `Accept: */*\r\n`;
      if (method === 'POST') {
        reqStr += `Origin: http://${this.hostname}\r\n`;
        reqStr += `Content-Type: text/plain\r\n`;
      }
      reqStr += `Connection: keep-alive\r\n`;
      if (headers) {
        for (const [k, v] of Object.entries(headers)) {
          reqStr += `${k}: ${v}\r\n`;
        }
      }
      if (method === 'POST') {
        reqStr += `Content-Length: ${bodyBuf.length}\r\n`;
      }
      reqStr += '\r\n';

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        this.close();
        reject(new Error(`Connection timeout to router ${this.hostname} after ${this.timeoutMs}ms`));
      }, this.timeoutMs);

      const cleanup = () => {
        clearTimeout(timer);
        sock.off('data', onData);
        sock.off('end', onEnd);
        sock.off('error', onError);
      };

      const finish = (forceClose = false) => {
        if (settled) return;
        settled = true;
        cleanup();
        const parsed = parseRawHttpResponse(responseData);
        if (forceClose || (parsed.headers.connection || '').toLowerCase() === 'close') {
          this.close();
        } else if (this.socket && !this.socket.destroyed) {
          this.socket.unref();
        }
        resolve(parsed);
      };

      const onData = (chunk) => {
        responseData = Buffer.concat([responseData, chunk]);
        const s = responseData.toString('binary');
        const idx = s.indexOf('\r\n\r\n');
        if (idx === -1) return;
        const h = s.slice(0, idx);
        const bodyRaw = s.slice(idx + 4);
        const cl = h.match(/content-length:\s*(\d+)/i);
        const isChunked = /transfer-encoding:\s*chunked/i.test(h);
        if (cl && responseData.length >= idx + 4 + parseInt(cl[1], 10)) {
          finish(false);
        } else if (isChunked && (bodyRaw.includes('\r\n0\r\n\r\n') || bodyRaw.startsWith('0\r\n\r\n') || bodyRaw.includes('</html>'))) {
          finish(false);
        }
      };

      const onEnd = () => finish(true);
      const onError = (err) => {
        if (settled) return;
        settled = true;
        cleanup();
        this.close();
        reject(err);
      };

      sock.on('data', onData);
      sock.once('end', onEnd);
      sock.once('error', onError);
      sock.write(reqStr);
      if (bodyBuf.length) sock.write(bodyBuf);
    });
  }

  close() {
    if (this.socket) {
      this.socket.destroy();
      this.socket = null;
    }
  }
}

function parseOidBlocks(text) {
  const blocks = [];
  let cur = null;
  let errorCode = 0;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const mErr = line.match(/^\[error\](\d+)/);
    if (mErr) {
      errorCode = parseInt(mErr[1], 10);
      continue;
    }
    const mHdr = line.match(/^\[([^\]]+)\](\d+)$/);
    if (mHdr) {
      cur = { stack: mHdr[1], index: parseInt(mHdr[2], 10), data: {} };
      blocks.push(cur);
      continue;
    }
    if (cur && line.includes('=')) {
      const eq = line.indexOf('=');
      cur.data[line.slice(0, eq)] = line.slice(eq + 1);
    }
  }
  return { blocks, errorCode };
}

/**
 * Probe a router without authentication to verify GDPR CGI compatibility.
 */
async function probeRouter(host, timeoutMs = 5000) {
  const t0 = Date.now();
  const root = await rawHttpRequest(host, 'GET', '/', null, { Referer: `http://${host}/` }, timeoutMs);
  const modelDesc = (root.body.match(/var modelDesc="([^"]+)"/) || [])[1] || 'Unknown';
  const usernameIsAdmin = (root.body.match(/var usernameIsAdmin=(\d+)/) || [])[1] || null;

  const parm = await rawHttpRequest(
    host,
    'POST',
    '/cgi?8',
    '[/cgi/getParm#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n',
    { Referer: `http://${host}/` },
    timeoutMs
  );
  const hasRsa = parm.body.includes('var nn=') && parm.body.includes('var ee=') && parm.body.includes('var seq=');
  const rsaBits = hasRsa ? ((parm.body.match(/var nn="([0-9A-Fa-f]+)"/) || ['', ''])[1].length * 4) : 0;

  return {
    host,
    reachable: root.statusCode === 200,
    gdprCompatible: hasRsa,
    modelDesc: modelDesc.trim(),
    rsaBits,
    usernameIsAdmin: usernameIsAdmin !== null ? usernameIsAdmin === '1' : null,
    latencyMs: Date.now() - t0
  };
}

class TPLinkGDPRClient {
  constructor({
    host = '192.168.0.1',
    username = 'admin',
    password = '',
    timeoutMs = 8000,
    firmwareAssetDir = process.env.TPLINK_FIRMWARE_ASSET_DIR
  } = {}) {
    if (!password) {
      throw new Error('Router password is required. Provide via --pass, TPLINK_PASS env, or config.json.');
    }
    this.host = host;
    this.username = username;
    this.password = password;
    this.timeoutMs = timeoutMs;
    this.firmwareAssetDir = firmwareAssetDir ? path.resolve(firmwareAssetDir) : undefined;
    this.ctx = null;
    this.enc = null;
    this.cookie = null;
    this.conn = new KeepAliveConnection(this.host, this.timeoutMs);
  }

  async login() {
    this.ctx ??= createEncryptorContext(this.firmwareAssetDir);
    this.conn.close();
    const parm = await this.conn.request(
      'POST',
      '/cgi?8',
      '[/cgi/getParm#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n',
      { Referer: `http://${this.host}/` }
    );
    if (!parm.body.includes('var nn=')) {
      throw new Error(`Router at ${this.host} did not return GDPR RSA parameters from /cgi?8.`);
    }

    const nn = parm.body.match(/var nn="([0-9A-Fa-f]+)"/)[1];
    const ee = parm.body.match(/var ee="([0-9A-Fa-f]+)"/)[1];
    const seq = parseInt(parm.body.match(/var seq="?([0-9]+)"?/)[1], 10);

    this.enc = this.ctx.$.encrypt.encryptManager.genEncryptor();
    this.enc.setRSAKey(nn, ee);
    this.enc.setSeq(seq);
    this.enc.setHash(this.username, this.password);
    this.enc.genAESKey();

    const loginPayload = `8\r\n[/cgi/login#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\nusername=${this.username}\r\npassword=${this.password}\r\n`;
    const encRes = this.enc.AESEncrypt(loginPayload, 1);

    const resp = await this.conn.request(
      'POST',
      '/cgi_gdpr',
      `sign=${encRes.sign}\r\ndata=${encRes.data}\r\n`,
      { Referer: `http://${this.host}/` }
    );

    if (!resp.headers['set-cookie'] || resp.headers['set-cookie'].includes('deleted')) {
      throw new Error(`Authentication rejected by ${this.host} (HTTP ${resp.statusCode}). Check username/password.`);
    }

    const decLogin = this.enc.AESDecrypt(resp.body);
    if (!decLogin.includes('$.ret=0')) {
      throw new Error(`Login failed on ${this.host}: ${decLogin.replace(/\r?\n/g, ' ').trim()}`);
    }

    this.cookie = resp.headers['set-cookie'].split(';')[0];

    // Commit GDPR session AES context on cold/post-logout routers via authenticated GET / over the same keep-alive socket.
    await this.conn.request('GET', '/', null, {
      Cookie: this.cookie,
      Referer: `http://${this.host}/`
    });

    return this.cookie;
  }

  /**
   * Execute one or more encrypted CGI actions in a single batched POST /cgi_gdpr request.
   * Requires Origin + Referer + Cookie headers to satisfy firmware CSRF guard.
   */
  async call(actions) {
    if (!this.cookie || !this.enc) {
      throw new Error('Not authenticated. Call client.login() first.');
    }

    const actHeader = actions.map(a => String(a.act)).join('&');
    let payload = actHeader + '\r\n';

    actions.forEach((a, idx) => {
      const stack = a.stack || '0,0,0,0,0,0';
      const pStack = a.pStack || '0,0,0,0,0,0';
      let attrStr = '';
      let attrCount = 0;

      if (Array.isArray(a.attrs) && a.attrs.length > 0) {
        attrStr = a.attrs.join('\r\n') + '\r\n';
        attrCount = a.attrs.length;
      } else if (a.attrs && typeof a.attrs === 'object') {
        const entries = Object.entries(a.attrs);
        attrStr = entries.map(([k, v]) => `${k}=${v}`).join('\r\n') + (entries.length ? '\r\n' : '');
        attrCount = entries.length;
      }
      payload += `[${a.oid}#${stack}#${pStack}]${idx},${attrCount}\r\n${attrStr}`;
    });

    const encRes = this.enc.AESEncrypt(payload, 0);
    const resp = await this.conn.request(
      'POST',
      '/cgi_gdpr',
      `sign=${encRes.sign}\r\ndata=${encRes.data}\r\n`,
      {
        Cookie: this.cookie,
        Referer: `http://${this.host}/mainFrame.htm`
      }
    );

    if (resp.statusCode !== 200) {
      throw new Error(`GDPR CGI request failed on ${this.host} (HTTP ${resp.statusCode}). Session may be locked or expired.`);
    }

    // Some firmware CGI actions (like /cgi/logout) return plaintext instead of AES ciphertext.
    let plain = resp.body;
    if (!plain.startsWith('[error]') && !plain.startsWith('[cgi]')) {
      plain = this._tryDecrypt(resp.body);
    }
    return { raw: plain, ...parseOidBlocks(plain) };
  }

  async logout() {
    if (!this.cookie || !this.enc) return;
    try {
      await this.call([{ act: ACT.CGI, oid: '/cgi/logout' }]);
    } catch (_) {}
    this.cookie = null;
    this.close();
  }

  close() {
    if (this.conn) this.conn.close();
  }

  async getFullStatus() {
    const t0 = Date.now();
    const res1 = await this.call([
      { act: ACT.GET, oid: 'IGD_DEV_INFO', attrs: ['modelName', 'hardwareVersion', 'softwareVersion', 'upTime'] },
      { act: ACT.GET, oid: 'MULTIMODE', attrs: ['mode', 'router_IPInterfaceIPAddress', 'router_IPInterfaceSubnetMask'] },
      { act: ACT.GL, oid: 'LAN_WLAN', attrs: ['status', 'SSID', 'BSSID', 'channel', 'SSIDAdvertisementEnabled', 'totalAssociations', 'X_TP_Bandwidth', 'beaconType'] },
      { act: ACT.GL, oid: 'WAN_IP_CONN', attrs: ['name', 'connectionStatus', 'externalIPAddress', 'defaultGateway', 'DNSServers', 'MACAddress', 'enable'] },
      { act: ACT.GL, oid: 'LAN_HOST_ENTRY' },
      { act: ACT.GL, oid: 'ARP_ENTRY' }
    ]);

    const device = res1.blocks.find(b => b.index === 0)?.data || {};
    const multimode = res1.blocks.find(b => b.index === 1)?.data || {};
    const wlans = res1.blocks.filter(b => b.index === 2);
    const wans = res1.blocks.filter(b => b.index === 3).map(b => ({ stack: b.stack, ...b.data }));
    const dhcpClients = res1.blocks.filter(b => b.index === 4).map(b => ({
      ip: b.data.IPAddress,
      mac: b.data.MACAddress,
      hostname: b.data.hostName || '',
      connectionType: b.data.X_TP_ConnType === '0' ? 'LAN' : b.data.X_TP_ConnType === '1' ? 'Wi-Fi' : 'Other',
      leaseRemainingSec: parseInt(b.data.leaseTimeRemaining || '0', 10)
    }));
    const arpTable = res1.blocks.filter(b => b.index === 5).map(b => ({
      ip: intToIp(b.data.ip),
      mac: b.data.mac,
      flag: b.data.flag
    }));

    const wlanStack = wlans[0]?.stack || '1,1,0,0,0,0';
    const res2 = await this.call([
      { act: ACT.GET, oid: 'LAN_WLAN_WDSBRIDGE', stack: wlanStack },
      { act: ACT.GS, oid: 'LAN_WLAN_ASSOC_DEV', pStack: wlanStack },
      { act: ACT.GL, oid: 'UPNP_PORTMAPPING' }
    ]);

    const wdsRaw = res2.blocks.find(b => b.index === 0)?.data || {};
    const wifiStations = res2.blocks.filter(b => b.index === 1).map(b => ({
      mac: b.data.associatedDeviceMACAddress,
      txPackets: parseInt(b.data.X_TP_TotalPacketsSent || '0', 10),
      rxPackets: parseInt(b.data.X_TP_TotalPacketsReceived || '0', 10)
    }));
    const upnpMappings = res2.blocks.filter(b => b.index === 2).map(b => ({
      protocol: b.data.portMappingProtocol,
      externalPort: b.data.externalPort,
      internalClient: b.data.internalClient,
      internalPort: b.data.internalPort,
      description: b.data.portMappingDescription || ''
    }));

    return {
      host: this.host,
      latencyMs: Date.now() - t0,
      device: {
        model: device.modelName || 'TL-WR840N',
        hardwareVersion: device.hardwareVersion || '-',
        firmwareVersion: device.softwareVersion || '-',
        uptimeSeconds: parseInt(device.upTime || '0', 10)
      },
      mode: multimode.mode || '-',
      lan: {
        ip: multimode.router_IPInterfaceIPAddress || this.host,
        netmask: multimode.router_IPInterfaceSubnetMask || '255.255.255.0'
      },
      wlans: wlans.map(w => ({ stack: w.stack, ...w.data })),
      wispBridge: {
        enabled: wdsRaw.bridgeEnable === '1',
        statusCode: wdsRaw.bridegStatus ?? wdsRaw.bridgeStatus ?? '-',
        connected: (wdsRaw.bridegStatus ?? wdsRaw.bridgeStatus) === '2',
        targetSsid: wdsRaw.bridgeSSID || '',
        targetBssid: wdsRaw.bridgeBSSID || '',
        authMode: wdsRaw.bridgeAuthMode || ''
      },
      wans: wans.filter(w => w.enable === '1' || (w.externalIPAddress && w.externalIPAddress !== '0.0.0.0')),
      dhcpClients,
      wifiStations,
      arpTable,
      upnpMappings
    };
  }

  async scanWifi(triggerScan = true) {
    const wlanRes = await this.call([{ act: ACT.GL, oid: 'LAN_WLAN', attrs: ['SSID'] }]);
    const wlanStack = wlanRes.blocks[0]?.stack || '1,1,0,0,0,0';
    if (triggerScan) {
      try {
        await this.call([{ act: ACT.OP, oid: 'ACT_WLAN_SCAN', stack: wlanStack }]);
        await new Promise(r => setTimeout(r, 2000));
      } catch (_) {}
    }
    const bss = await this.call([{ act: ACT.GS, oid: 'LAN_WLAN_BSSDESC_ENTRY', pStack: wlanStack }]);
    return bss.blocks
      .map(b => ({
        ssid: b.data.SSID || '',
        bssid: b.data.BSSID || '',
        channel: parseInt(b.data.channel || '0', 10),
        rssiPercent: parseInt(b.data.RSSI || '0', 10),
        encrypted: b.data.securityEnable === '1'
      }))
      .sort((a, b) => b.rssiPercent - a.rssiPercent);
  }

  /**
   * Perform an authenticated GET request to a firmware CGI stream endpoint
   * (e.g. /cgi/updateWlThroughput, /cgi/lanMac, /cgi/log, /cgi/route, /cgi/conf.bin).
   */
  async rawAuthGet(reqPath) {
    if (!this.cookie || !this.enc) {
      throw new Error('Not authenticated. Call client.login() first.');
    }
    const resp = await this.conn.request('GET', reqPath, null, {
      Cookie: this.cookie,
      Referer: `http://${this.host}/mainFrame.htm`
    });
    if (resp.statusCode !== 200) {
      throw new Error(`GET ${reqPath} failed on ${this.host} (HTTP ${resp.statusCode})`);
    }
    return resp;
  }

  _tryDecrypt(text) {
    if (!text) return '';
    try {
      return this.enc.AESDecrypt(text);
    } catch (_) {
      return text;
    }
  }

  /**
   * Poll GET /cgi/updateWlThroughput?_=<ts> twice separated by sampleMs to compute live Wi-Fi RX/TX rates.
   */
  async getWifiThroughput(sampleMs = 1000) {
    const parsePair = (raw) => {
      const m = String(raw || '').trim().match(/^(\d+):(\d+)$/);
      if (!m) throw new Error(`Unexpected /cgi/updateWlThroughput response: "${raw}"`);
      return { rx: parseInt(m[1], 10), tx: parseInt(m[2], 10) };
    };
    const t0 = Date.now();
    const s1 = parsePair((await this.rawAuthGet(`/cgi/updateWlThroughput?_=${Date.now()}`)).body);
    const waitMs = Math.max(200, Number(sampleMs) || 1000);
    await new Promise(r => setTimeout(r, waitMs));
    const s2 = parsePair((await this.rawAuthGet(`/cgi/updateWlThroughput?_=${Date.now()}`)).body);
    const elapsedSec = Math.max(0.1, (Date.now() - t0) / 1000);
    const deltaRx = Math.max(0, s2.rx - s1.rx);
    const deltaTx = Math.max(0, s2.tx - s1.tx);
    return {
      host: this.host,
      elapsedSec: Number(elapsedSec.toFixed(3)),
      rxTotal: s2.rx,
      txTotal: s2.tx,
      deltaRx,
      deltaTx,
      rxPerSec: Math.round(deltaRx / elapsedSec),
      txPerSec: Math.round(deltaTx / elapsedSec)
    };
  }

  /**
   * Fetch active LAN client MAC addresses via encrypted ACT_CGI /cgi/lanMac.
   */
  async getLanMacs(max = 10) {
    const n = Math.min(10, Math.max(1, parseInt(max, 10) || 10));
    const res = await this.call([{ act: ACT.CGI, oid: '/cgi/lanMac', attrs: { num: String(n) } }]);
    const matches = res.raw.match(/([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}/g);
    return matches ? [...new Set(matches.map(m => m.toUpperCase()))] : [];
  }

  /**
   * Fetch and AES-decrypt live system logs via GET /cgi/log?_=<ts>.
   */
  async getSystemLogs() {
    const resp = await this.rawAuthGet(`/cgi/log?_=${Date.now()}`);
    return this._tryDecrypt(resp.body);
  }

  /**
   * Fetch and AES-decrypt live kernel routing table via GET /cgi/route?_=<ts>.
   */
  async getKernelRoutes() {
    const resp = await this.rawAuthGet(`/cgi/route?_=${Date.now()}`);
    return this._tryDecrypt(resp.body);
  }

  /**
   * Download raw binary router configuration backup via GET /cgi/conf.bin.
   */
  async downloadConfigBackup() {
    const resp = await this.rawAuthGet('/cgi/conf.bin');
    return resp.bodyBuffer;
  }

  _normalizeMac(mac) {
    const clean = String(mac || '').trim().toUpperCase().replace(/-/g, ':');
    if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(clean)) {
      throw new Error(`Invalid MAC address "${mac}". Expected AA:BB:CC:DD:EE:FF.`);
    }
    return clean;
  }

  /**
   * List active non-parental 1-Click Firewall client block rules (FIREWALL + INTERNAL_HOST + RULE).
   */
  async listBlockedClients() {
    const res = await this.call([
      { act: ACT.GET, oid: 'FIREWALL' },
      { act: ACT.GL, oid: 'INTERNAL_HOST' },
      { act: ACT.GL, oid: 'RULE' }
    ]);
    const fw = res.blocks.find(b => b.index === 0)?.data || {};
    const hosts = res.blocks.filter(b => b.index === 1);
    const rules = res.blocks.filter(b => b.index === 2);
    const hostByName = new Map(hosts.map(h => [h.data.entryName, { stack: h.stack, ...h.data }]));

    const blocked = rules
      .filter(r => r.data.isParentCtrl === '0' && r.data.action === '1')
      .map(r => {
        const h = hostByName.get(r.data.internalHostRef);
        return {
          ruleStack: r.stack,
          ruleName: r.data.ruleName,
          enable: r.data.enable === '1',
          internalHostRef: r.data.internalHostRef,
          hostStack: h?.stack || null,
          mac: h?.mac || null,
          refCnt: h?.refCnt || '0'
        };
      });

    return {
      host: this.host,
      firewallEnabled: fw.enable === '1',
      defaultAction: fw.defaultAction === '1' ? 'BLOCK' : 'ALLOW',
      blocked
    };
  }

  /**
   * 1-Click Block a LAN or Wi-Fi client MAC using firmware FIREWALL + INTERNAL_HOST + RULE schema.
   * Note: Over HTTP /cgi_gdpr, `isParentCtrl` must be omitted on ACT_ADD (firmware defaults to "0").
   */
  async blockClient(mac, label = '') {
    const normMac = this._normalizeMac(mac);
    const suffix = normMac.replace(/:/g, '').slice(-4);
    const stamp = Date.now().toString(16).slice(-4).toUpperCase();
    const safePrefix = String(label || '').replace(/[^A-Za-z0-9_]/g, '').slice(0, 6);
    const hostEntryName = (safePrefix ? `B_${safePrefix}_${suffix}` : `BLK_${suffix}_${stamp}`).slice(0, 15);
    const ruleName = `RL_${suffix}_${stamp}`.slice(0, 15);

    const snap = await this.listBlockedClients();
    if (snap.firewallEnabled && snap.defaultAction === 'BLOCK') {
      throw new Error('Router firewall is currently in Default-BLOCK (whitelist) mode (defaultAction=1). Switch FIREWALL.defaultAction=0 (Default-ALLOW) before using blockClient().');
    }
    if (!snap.firewallEnabled) {
      const fwRes = await this.call([{ act: ACT.SET, oid: 'FIREWALL', attrs: { enable: '1', defaultAction: '0' } }]);
      if (fwRes.errorCode !== 0) throw new Error(`Failed to enable FIREWALL: ERR:${fwRes.errorCode}`);
    }

    const existing = snap.blocked.find(b => (b.mac || '').toUpperCase() === normMac && b.enable);
    if (existing) {
      return { host: this.host, mac: normMac, status: 'ALREADY_BLOCKED', ...existing };
    }

    const allHosts = (await this.call([{ act: ACT.GL, oid: 'INTERNAL_HOST' }])).blocks;
    let hostObj = allHosts.find(b => b.data.isParentCtrl === '0' && b.data.type === '1' && (b.data.mac || '').toUpperCase() === normMac);
    let entryName = hostObj?.data.entryName;

    if (!hostObj) {
      const addHost = await this.call([{
        act: ACT.ADD,
        oid: 'INTERNAL_HOST',
        attrs: { entryName: hostEntryName, type: '1', mac: normMac, portStart: '1', portEnd: '65535' }
      }]);
      if (addHost.errorCode !== 0) throw new Error(`ACT_ADD INTERNAL_HOST failed: ERR:${addHost.errorCode}`);
      entryName = hostEntryName;
    }

    const addRule = await this.call([{
      act: ACT.ADD,
      oid: 'RULE',
      attrs: {
        ruleName,
        enable: '1',
        action: '1',
        direction: '1',
        protocol: '3',
        internalHostRef: entryName,
        externalHostRef: '',
        scheduleRef: ''
      }
    }]);
    if (addRule.errorCode !== 0) throw new Error(`ACT_ADD RULE failed: ERR:${addRule.errorCode}`);

    return {
      host: this.host,
      mac: normMac,
      status: 'BLOCKED',
      entryName,
      ruleName,
      ruleStack: addRule.blocks[0]?.stack || null
    };
  }

  /**
   * 1-Click Unblock a MAC: deletes matching RULE first (clearing refCnt), then deletes INTERNAL_HOST.
   */
  async unblockClient(mac, { disableFirewall = false } = {}) {
    const normMac = this._normalizeMac(mac);
    const res = await this.call([
      { act: ACT.GL, oid: 'INTERNAL_HOST' },
      { act: ACT.GL, oid: 'RULE' }
    ]);
    const hosts = res.blocks.filter(b => b.index === 0 && b.data.isParentCtrl === '0' && b.data.type === '1' && (b.data.mac || '').toUpperCase() === normMac);
    const hostNames = new Set(hosts.map(h => h.data.entryName));
    const rules = res.blocks.filter(b => b.index === 1 && b.data.isParentCtrl === '0' && b.data.action === '1' && hostNames.has(b.data.internalHostRef));

    let deletedRules = 0;
    for (const r of rules) {
      const dr = await this.call([{ act: ACT.DEL, oid: 'RULE', stack: r.stack }]);
      if (dr.errorCode !== 0) throw new Error(`ACT_DEL RULE ${r.stack} failed: ERR:${dr.errorCode}`);
      deletedRules++;
    }

    let deletedHosts = 0;
    for (const h of hosts) {
      const dh = await this.call([{ act: ACT.DEL, oid: 'INTERNAL_HOST', stack: h.stack }]);
      if (dh.errorCode !== 0) throw new Error(`ACT_DEL INTERNAL_HOST ${h.stack} failed: ERR:${dh.errorCode}`);
      deletedHosts++;
    }

    if (disableFirewall) {
      const fwOff = await this.call([{ act: ACT.SET, oid: 'FIREWALL', attrs: { enable: '0' } }]);
      if (fwOff.errorCode !== 0) throw new Error(`Failed to disable FIREWALL: ERR:${fwOff.errorCode}`);
    }

    return { host: this.host, mac: normMac, deletedRules, deletedHosts, firewallDisabled: Boolean(disableFirewall) };
  }

  /**
   * Read physical LAN switch port link state and speed via LAN_ETH_INTF.
   */
  async getLanPorts() {
    const res = await this.call([{ act: ACT.GL, oid: 'LAN_ETH_INTF' }]);
    if (res.errorCode !== 0) throw new Error(`LAN_ETH_INTF query failed: ERR:${res.errorCode}`);
    return res.blocks.map(b => ({
      stack: b.stack,
      ifName: b.data.__ifName || '-',
      enable: b.data.enable === '1',
      status: b.data.status || 'Unknown',
      maxBitRate: b.data.maxBitRate || '-',
      duplexMode: b.data.duplexMode || '-',
      mac: b.data.MACAddress || '-'
    }));
  }

  /**
   * Execute router-originated ICMP ping diagnostic via IPPING_DIAG (RTT returned in microseconds).
   */
  async runPingDiag(targetHost, count = 3, timeoutMs = 1000) {
    if (!targetHost) throw new Error('Target host/IP is required for IPPING_DIAG.');
    const reps = Math.min(20, Math.max(1, parseInt(count, 10) || 3));
    const to = Math.min(10000, Math.max(100, parseInt(timeoutMs, 10) || 1000));
    const setRes = await this.call([{
      act: ACT.SET,
      oid: 'IPPING_DIAG',
      attrs: {
        diagnosticsState: 'Requested',
        host: String(targetHost).trim(),
        numberOfRepetitions: String(reps),
        timeout: String(to),
        dataBlockSize: '32'
      }
    }]);
    if (setRes.errorCode !== 0) throw new Error(`IPPING_DIAG SET failed: ERR:${setRes.errorCode}`);

    let diag = {};
    for (let attempt = 0; attempt < 15; attempt++) {
      await new Promise(r => setTimeout(r, 500));
      const r = await this.call([{ act: ACT.GET, oid: 'IPPING_DIAG' }]);
      diag = r.blocks[0]?.data || {};
      if (diag.diagnosticsState && diag.diagnosticsState !== 'Requested') break;
    }

    return {
      router: this.host,
      target: String(targetHost).trim(),
      state: diag.diagnosticsState || 'Unknown',
      sent: reps,
      success: parseInt(diag.successCount || '0', 10),
      failed: parseInt(diag.failureCount || '0', 10),
      minUs: parseInt(diag.minimumResponseTime || '0', 10),
      avgUs: parseInt(diag.averageResponseTime || '0', 10),
      maxUs: parseInt(diag.maximumResponseTime || '0', 10)
    };
  }

  /**
   * Trigger NTP synchronization (ACT_NTP_REQUEST) and return updated TIME object.
   */
  async syncNtpTime() {
    const opRes = await this.call([{ act: ACT.OP, oid: 'ACT_NTP_REQUEST' }]);
    const tRes = await this.call([{ act: ACT.GET, oid: 'TIME' }]);
    const d = tRes.blocks[0]?.data || {};
    return {
      host: this.host,
      ok: opRes.errorCode === 0,
      status: d.__status || '-',
      currentLocalTime: d.currentLocalTime || '-',
      localTimeZone: d.localTimeZone || '-',
      localTimeZoneName: d.localTimeZoneName || '-',
      ntpServers: [d.NTPServer1, d.NTPServer2, d.NTPServer3, d.NTPServer4, d.NTPServer5].filter(Boolean)
    };
  }

  /**
   * List active URL keywords in URL_CFG (200 slots managed via EXTERNAL_HOST).
   */
  async listBlockedUrls() {
    const res = await this.call([
      { act: ACT.GL, oid: 'EXTERNAL_HOST' },
      { act: ACT.GL, oid: 'URL_CFG' }
    ]);
    const extHosts = res.blocks.filter(b => b.index === 0);
    const extUrlHost = extHosts.find(b => b.data.type === '2') || extHosts[0];
    const urlSlots = res.blocks
      .filter(b => b.index === 1 && (b.data.urlAddr || '').trim() !== '')
      .map(b => ({ stack: b.stack, refCnt: b.data.refCnt || '0', urlAddr: b.data.urlAddr.trim() }));

    return {
      host: this.host,
      externalHostStack: extUrlHost?.stack || '1,0,0,0,0,0',
      externalHostName: extUrlHost?.data.entryName || 'childUrl1',
      urlCount: urlSlots.length,
      urls: urlSlots
    };
  }

  async _mutateUrlKeyword(keyword, addFlag) {
    const clean = String(keyword || '').trim();
    if (!clean || clean.length > 31) {
      throw new Error('URL keyword must be 1..31 non-empty characters.');
    }
    const before = await this.listBlockedUrls();
    const res = await this.call([{
      act: ACT.SET,
      oid: 'EXTERNAL_HOST',
      stack: before.externalHostStack,
      attrs: { type: '2', addUrl: addFlag, tmpUrl: clean }
    }]);
    if (res.errorCode !== 0) throw new Error(`EXTERNAL_HOST URL update failed: ERR:${res.errorCode}`);
    const after = await this.listBlockedUrls();
    return { host: this.host, keyword: clean, action: addFlag === '1' ? 'ADDED' : 'REMOVED', ...after };
  }

  /**
   * Add a URL/domain keyword to the router's 200-slot URL filter via EXTERNAL_HOST.addUrl=1.
   */
  async addBlockedUrl(keyword) {
    return this._mutateUrlKeyword(keyword, '1');
  }

  /**
   * Remove a URL/domain keyword from the router's 200-slot URL filter via EXTERNAL_HOST.addUrl=0.
   */
  async removeBlockedUrl(keyword) {
    return this._mutateUrlKeyword(keyword, '0');
  }
}

module.exports = {
  ACT,
  TPLinkGDPRClient,
  probeRouter,
  intToIp,
  parseOidBlocks,
  unchunkBuffer,
  parseRawHttpResponse
};
