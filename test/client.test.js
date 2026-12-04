'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const { mkdtempSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');

const {
  ACT,
  TPLinkGDPRClient,
  intToIp,
  parseOidBlocks,
  unchunkBuffer,
  parseRawHttpResponse
} = require('../lib/client');

test('intToIp converts 32-bit unsigned ints to IPv4 strings', () => {
  assert.equal(intToIp(3232235521), '192.168.0.1');
  assert.equal(intToIp('3232235770'), '192.168.0.250');
  assert.equal(intToIp(0), '0.0.0.0');
  assert.equal(intToIp('bad'), 'bad');
  assert.equal(intToIp(undefined), '-');
});

test('parseOidBlocks parses multi-block responses and trailing error codes', () => {
  const sample = [
    '[1,0,0,0,0,0]0',
    'modelName=TL-WR840N',
    'upTime=120',
    '[1,1,0,0,0,0]1',
    'SSID=TestAP',
    'X_TP_Key=a=b=c',
    '[error]0'
  ].join('\r\n');

  const parsed = parseOidBlocks(sample);
  assert.equal(parsed.errorCode, 0);
  assert.equal(parsed.blocks.length, 2);
  assert.equal(parsed.blocks[0].stack, '1,0,0,0,0,0');
  assert.equal(parsed.blocks[0].index, 0);
  assert.equal(parsed.blocks[0].data.modelName, 'TL-WR840N');
  assert.equal(parsed.blocks[1].data.X_TP_Key, 'a=b=c');

  const errParsed = parseOidBlocks('[error]9001\r\n');
  assert.equal(errParsed.errorCode, 9001);
  assert.equal(errParsed.blocks.length, 0);
});

test('unchunkBuffer & parseRawHttpResponse decode chunked text and binary bodies', () => {
  const chunked = Buffer.from('5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n');
  assert.equal(unchunkBuffer(chunked).toString('utf8'), 'hello world');

  const rawTextResp = Buffer.from(
    'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSet-Cookie: JSESSIONID=abc123; Path=/\r\n\r\n7\r\n[cgi]0\n\r\n0\r\n\r\n'
  );
  const parsedText = parseRawHttpResponse(rawTextResp);
  assert.equal(parsedText.statusCode, 200);
  assert.equal(parsedText.headers['set-cookie'], 'JSESSIONID=abc123; Path=/');
  assert.equal(parsedText.body, '[cgi]0');

  const binaryPayload = Buffer.from([0x00, 0xff, 0x13, 0x37, 0x80, 0xde, 0xad, 0xbe]);
  const rawBinResp = Buffer.concat([
    Buffer.from('HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 8\r\n\r\n'),
    binaryPayload
  ]);
  const parsedBin = parseRawHttpResponse(rawBinResp);
  assert.equal(parsedBin.statusCode, 200);
  assert.equal(parsedBin.body, '');
  assert.ok(parsedBin.bodyBuffer.equals(binaryPayload));
});

test('TPLinkGDPRClient constructor & MAC normalization validate inputs strictly', () => {
  assert.throws(() => new TPLinkGDPRClient({ host: '192.168.0.1' }), /password is required/i);

  const client = new TPLinkGDPRClient({ host: '192.168.0.1', password: 'demo' });
  assert.equal(client._normalizeMac('aa-bb-cc-dd-ee-ff'), 'AA:BB:CC:DD:EE:FF');
  assert.equal(client._normalizeMac('00:11:22:33:44:55'), '00:11:22:33:44:55');
  assert.throws(() => client._normalizeMac('invalid-mac'), /Invalid MAC/i);
  assert.equal(ACT.GET, 1);
  assert.equal(ACT.OP, 7);
});

test('login reports missing configuration before contacting the router', async () => {
  const client = new TPLinkGDPRClient({ password: 'mock-password', firmwareAssetDir: '' });
  client.conn.request = () => assert.fail('Login should not open a connection without assets');

  await assert.rejects(client.login(), {
    code: 'TPLINK_FIRMWARE_ASSETS',
    message: /firmwareAssetDir or TPLINK_FIRMWARE_ASSET_DIR/
  });
});

test('login rejects missing and modified local assets before loading them', async (t) => {
  const directory = mkdtempSync(path.join(tmpdir(), 'tplink-sdk-test-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const client = new TPLinkGDPRClient({ password: 'mock-password', firmwareAssetDir: directory });
  client.conn.request = () => assert.fail('Login should not open a connection with invalid assets');

  await assert.rejects(client.login(), {
    code: 'TPLINK_FIRMWARE_ASSETS',
    message: /Cannot read encrypt\.js/
  });

  writeFileSync(path.join(directory, 'encrypt.js'), 'throw new Error("Unexpected evaluation");');
  await assert.rejects(client.login(), {
    code: 'TPLINK_FIRMWARE_ASSETS',
    message: /encrypt\.js does not match/
  });
  assert.equal(client.ctx, null);
});

test('client uses the environment default and accepts an explicit directory', (t) => {
  const key = 'TPLINK_FIRMWARE_ASSET_DIR';
  const original = process.env[key];
  t.after(() => {
    if (original === undefined) delete process.env[key];
    else process.env[key] = original;
  });
  process.env[key] = 'firmware-from-environment';

  const defaults = new TPLinkGDPRClient({ password: 'mock-password' });
  assert.equal(defaults.firmwareAssetDir, path.resolve(process.env[key]));

  const configured = new TPLinkGDPRClient({
    password: 'mock-password', firmwareAssetDir: 'firmware-from-options'
  });
  assert.equal(configured.firmwareAssetDir, path.resolve('firmware-from-options'));
});

const externalAssetDir = process.env.TPLINK_SDK_TEST_ASSET_DIR;

test('login and status work against a mocked connection with the verified local assets', {
  skip: !externalAssetDir && 'Provide TPLINK_SDK_TEST_ASSET_DIR to test vendor compatibility offline'
}, async () => {
  const client = new TPLinkGDPRClient({ password: 'mock-password', firmwareAssetDir: externalAssetDir });
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 512 });
  const { n, e } = publicKey.export({ format: 'jwk' });
  const asHex = value => Buffer.from(value, 'base64url').toString('hex');

  const replies = [
    ['POST', '/cgi?8', () => ({ body: `var nn="${asHex(n)}";var ee="${asHex(e)}";var seq="42";` })],
    ['POST', '/cgi_gdpr', () => ({
      statusCode: 200,
      headers: { 'set-cookie': 'JSESSIONID=mock-session; Path=/' },
      body: client.enc.AESEncrypt('$.ret=0;', 0).data
    })],
    ['GET', '/', () => ({ statusCode: 200 })],
    ['POST', '/cgi_gdpr', () => ({ statusCode: 200, body: '[error]0\r\n[1,0,0,0,0,0]0\r\nmodelName=Mock Router' })],
    ['POST', '/cgi_gdpr', () => ({ statusCode: 200, body: '[error]0' })]
  ];
  client.conn.request = async (method, resource) => {
    assert.ok(replies.length, 'Only the expected mock requests are allowed');
    const [expectedMethod, expectedResource, respond] = replies.shift();
    assert.equal(method, expectedMethod);
    assert.equal(resource, expectedResource);
    return respond();
  };

  assert.equal(await client.login(), 'JSESSIONID=mock-session');
  const status = await client.getFullStatus();
  assert.equal(status.device.model, 'Mock Router');
  assert.equal(replies.length, 0);
  client.close();
});

