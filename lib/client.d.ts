export const ACT: {
  readonly GET: 1;
  readonly SET: 2;
  readonly ADD: 3;
  readonly DEL: 4;
  readonly GL: 5;
  readonly GS: 6;
  readonly OP: 7;
  readonly CGI: 8;
};

export interface ProbeResult {
  host: string;
  reachable: boolean;
  gdprCompatible: boolean;
  modelDesc: string;
  rsaBits: number;
  usernameIsAdmin: boolean | null;
  latencyMs: number;
}

export interface OidAction {
  act: number;
  oid: string;
  stack?: string;
  pStack?: string;
  attrs?: string[] | Record<string, string | number>;
}

export interface OidBlock {
  stack: string;
  index: number;
  data: Record<string, string>;
}

export interface CallResult {
  raw: string;
  blocks: OidBlock[];
  errorCode: number;
}

export interface HttpResponse {
  statusCode: number;
  headers: Record<string, string>;
  body: string;
  bodyBuffer: Buffer;
}

export interface ThroughputResult {
  host: string;
  elapsedSec: number;
  rxTotal: number;
  txTotal: number;
  deltaRx: number;
  deltaTx: number;
  rxPerSec: number;
  txPerSec: number;
}

export interface BlockedClientRule {
  ruleStack: string;
  ruleName: string;
  enable: boolean;
  internalHostRef: string;
  hostStack: string | null;
  mac: string | null;
  refCnt: string;
}

export interface BlockedClientsList {
  host: string;
  firewallEnabled: boolean;
  defaultAction: 'ALLOW' | 'BLOCK';
  blocked: BlockedClientRule[];
}

export interface LanPortInfo {
  stack: string;
  ifName: string;
  enable: boolean;
  status: string;
  maxBitRate: string;
  duplexMode: string;
  mac: string;
}

export interface PingDiagResult {
  router: string;
  target: string;
  state: string;
  sent: number;
  success: number;
  failed: number;
  minUs: number;
  avgUs: number;
  maxUs: number;
}

export interface NtpSyncResult {
  host: string;
  ok: boolean;
  status: string;
  currentLocalTime: string;
  localTimeZone: string;
  localTimeZoneName: string;
  ntpServers: string[];
}

export interface BlockedUrlSlot {
  stack: string;
  refCnt: string;
  urlAddr: string;
}

export interface BlockedUrlsResult {
  host: string;
  externalHostStack: string;
  externalHostName: string;
  urlCount: number;
  urls: BlockedUrlSlot[];
  keyword?: string;
  action?: 'ADDED' | 'REMOVED';
}

export interface ClientOptions {
  host?: string;
  username?: string;
  password: string;
  timeoutMs?: number;
  /** Local directory with the two audited firmware assets. Defaults to TPLINK_FIRMWARE_ASSET_DIR. */
  firmwareAssetDir?: string;
}

export class TPLinkGDPRClient {
  host: string;
  username: string;
  timeoutMs: number;
  cookie: string | null;

  constructor(options: ClientOptions);
  login(): Promise<string>;
  call(actions: OidAction[]): Promise<CallResult>;
  rawAuthGet(reqPath: string): Promise<HttpResponse>;
  logout(): Promise<void>;
  close(): void;
  getFullStatus(): Promise<Record<string, any>>;
  scanWifi(triggerScan?: boolean): Promise<Array<{ ssid: string; bssid: string; channel: number; rssiPercent: number; encrypted: boolean }>>;
  getWifiThroughput(sampleMs?: number): Promise<ThroughputResult>;
  getLanMacs(max?: number): Promise<string[]>;
  getSystemLogs(): Promise<string>;
  getKernelRoutes(): Promise<string>;
  downloadConfigBackup(): Promise<Buffer>;
  listBlockedClients(): Promise<BlockedClientsList>;
  blockClient(mac: string, label?: string): Promise<{ host: string; mac: string; status: string; entryName?: string; ruleName?: string; ruleStack?: string | null }>;
  unblockClient(mac: string, options?: { disableFirewall?: boolean }): Promise<{ host: string; mac: string; deletedRules: number; deletedHosts: number; firewallDisabled: boolean }>;
  getLanPorts(): Promise<LanPortInfo[]>;
  runPingDiag(targetHost: string, count?: number, timeoutMs?: number): Promise<PingDiagResult>;
  syncNtpTime(): Promise<NtpSyncResult>;
  listBlockedUrls(): Promise<BlockedUrlsResult>;
  addBlockedUrl(keyword: string): Promise<BlockedUrlsResult>;
  removeBlockedUrl(keyword: string): Promise<BlockedUrlsResult>;
}

export function probeRouter(host: string, timeoutMs?: number): Promise<ProbeResult>;
export function intToIp(num: number | string): string;
export function parseOidBlocks(text: string): { blocks: OidBlock[]; errorCode: number };
export function unchunkBuffer(buf: Buffer): Buffer;
export function parseRawHttpResponse(rawBuf: Buffer | string): HttpResponse;
