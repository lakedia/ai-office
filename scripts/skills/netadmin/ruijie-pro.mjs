// Skill NetAdmin: Ruijie Professional (Local RG-SC6705-SP / RGOS OpenAPI & Ruijie Cloud OpenAPI)
// MODE STRICTLY READ-ONLY: hanya memanggil endpoint autentikasi token & query status/inventaris (get*).
// Tidak pernah mengirim perintah ubah konfigurasi apa pun ke perangkat.
//
// Dua mode otomatis berdasarkan konfigurasi .env:
// 1. Mode Lokal RG-SC6705-SP / RGOS OpenAPI (jika RUIJIE_APP_NAME & RUIJIE_API_KEY diisi):
//    - POST /web/init.lua/common.system.register/getAppToken (MD5 encrykey + timestamp + appName)
//    - POST /web/init.lua/ac.ap.ap/getApPermit (read-only inventaris & status semua AP, klien STA, trafik, firmware)
// 2. Mode Ruijie Cloud OpenAPI (jika RUIJIE_APP_ID & RUIJIE_APP_SECRET atau RUIJIE_ACCESS_TOKEN diisi):
//    - OAuth2 /service/api/oauth20/client/access_token + /service/api/maint/devices, group & alarm
import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import { httpReq, safeJson, worstStatus } from '../../lib/net.mjs';
import { assertReadOnlyRuijieRequest } from '../../lib/readonly-guard.mjs';

const DEFAULT_RUIJIE_HOST = 'cloud-as.ruijienetworks.com';

export function parseRuijieHost(rawHost, fallbackPort = 443) {
  const cleaned = String(rawHost || DEFAULT_RUIJIE_HOST).trim();
  if (!cleaned) {
    return { proto: 'https', host: DEFAULT_RUIJIE_HOST, port: Number(fallbackPort) || 443, basePath: '' };
  }
  const hasScheme = /^https?:\/\//i.test(cleaned);
  try {
    const u = new URL(hasScheme ? cleaned : `https://${cleaned}`);
    const proto = u.protocol === 'http:' ? 'http' : 'https';
    const port = u.port ? Number(u.port) : Number(fallbackPort) || (proto === 'http' ? 80 : 443);
    const basePath = u.pathname && u.pathname !== '/' ? u.pathname.replace(/\/+$/, '') : '';
    return { proto, host: u.hostname, port, basePath };
  } catch {
    return { proto: 'https', host: cleaned.replace(/\/+$/, ''), port: Number(fallbackPort) || 443, basePath: '' };
  }
}

/* ---------- Raw HTTP helper (tahan status line spasi ganda RGOS: "HTTP/1.1  200 OK") ---------- */

function decodeChunkedBody(buf) {
  let out = '';
  let i = 0;
  while (i < buf.length) {
    const crlf = buf.indexOf('\r\n', i);
    if (crlf === -1) break;
    const sizeHex = buf.slice(i, crlf).split(';')[0].trim();
    const size = parseInt(sizeHex, 16);
    if (!size || Number.isNaN(size)) break;
    out += buf.slice(crlf + 2, crlf + 2 + size);
    i = crlf + 2 + size + 2;
  }
  return out;
}

export function parseRawHttpResponse(raw = '') {
  const idx = raw.indexOf('\r\n\r\n');
  const hdrBlock = idx >= 0 ? raw.slice(0, idx) : raw;
  let body = idx >= 0 ? raw.slice(idx + 4) : '';
  const lines = hdrBlock.split('\r\n');
  const statusLine = lines[0] || '';
  const statusMatch = statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})/i);
  const statusCode = statusMatch ? Number(statusMatch[1]) : 0;
  const headers = {};
  for (let i = 1; i < lines.length; i++) {
    const col = lines[i].indexOf(':');
    if (col > 0) {
      headers[lines[i].slice(0, col).trim().toLowerCase()] = lines[i].slice(col + 1).trim();
    }
  }
  if (/chunked/i.test(headers['transfer-encoding'] || '')) {
    body = decodeChunkedBody(body);
  }
  return { statusCode, headers, body: body.trim() };
}

function rawHttpPost({ proto = 'https', host, port, reqPath, formBody = '', extraHeaders = {}, insecure = true, timeoutMs = 10000 }) {
  assertReadOnlyRuijieRequest({ mode: 'local', method: 'POST', reqPath });
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const onConnect = () => {
      const reqStr = [
        `POST ${reqPath} HTTP/1.1`,
        `Host: ${host}:${port}`,
        'Accept: */*',
        'Content-Type: application/x-www-form-urlencoded',
        `Content-Length: ${Buffer.byteLength(formBody)}`,
        ...Object.entries(extraHeaders).map(([k, v]) => `${k}: ${v}`),
        'Connection: close',
        '',
        '',
      ].join('\r\n');
      sock.write(reqStr + formBody);
    };
    const sock =
      proto === 'http'
        ? net.connect({ host, port: Number(port) }, onConnect)
        : tls.connect({ host, port: Number(port), rejectUnauthorized: !insecure }, onConnect);

    let raw = '';
    sock.setTimeout(timeoutMs);
    sock.on('data', (chunk) => {
      raw += chunk.toString('utf8');
    });
    sock.on('timeout', () => {
      sock.destroy();
      const err = new Error('ETIMEDOUT');
      err.code = 'ETIMEDOUT';
      reject(err);
    });
    sock.on('error', reject);
    sock.on('end', () => {
      const parsed = parseRawHttpResponse(raw);
      resolve({ ...parsed, latency: Date.now() - t0, data: safeJson(parsed.body, null) });
    });
  });
}

/* ---------- Helper bersama ---------- */

function toNum(v) {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  const m = String(v).match(/-?\d+(?:\.\d+)?/);
  if (!m) return null;
  const n = Number(m[0]);
  return Number.isFinite(n) ? n : null;
}

function formatDuration(sec) {
  const s = toNum(sec);
  if (s === null || s < 0) return '-';
  const days = Math.floor(s / 86400);
  const hrs = Math.floor((s % 86400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  if (days > 0) return `${days}d ${hrs}h`;
  if (hrs > 0) return `${hrs}h ${mins}m`;
  return `${mins}m`;
}

function formatKbps(kbps) {
  if (kbps >= 1000) return `${(kbps / 1000).toFixed(2)} Mbps`;
  return `${Math.round(kbps)} Kbps`;
}

/* ---------- Mode 1: Local RG-SC6705-SP / RGOS OpenAPI ---------- */

export function buildLocalTokenPayload({ appName, apiKey, timestamp = String(Date.now()) }) {
  const ts = String(timestamp);
  const secrecyKey = crypto.createHash('md5').update(`${apiKey}${ts}${appName}`).digest('hex');
  return { appName, timestamp: ts, secrecyKey };
}

export function normalizeLocalApList(payload) {
  const list = Array.isArray(payload?.data?.list) ? payload.data.list : Array.isArray(payload?.list) ? payload.list : [];
  const totalCount = toNum(payload?.data?.totalCount ?? payload?.totalCount) ?? list.length;
  const aps = list
    .filter((a) => a && typeof a === 'object')
    .map((a) => {
      const state = String(a.state || '').trim();
      const online = /^run$/i.test(state);
      const freeMem = toNum(a.freememory_percent);
      const memUsed = freeMem !== null && freeMem > 0 ? Math.max(0, 100 - freeMem) : null;
      return {
        sn: String(a.sn || '').trim() || null,
        mac: String(a.mac || '').trim() || null,
        name: String(a.apname || a.name || a.sn || 'AP').trim(),
        model: String(a.model || '').trim() || null,
        group: String(a.apgroup || '').trim() || null,
        ip: String(a.ip || '').trim() || null,
        state: state || 'Unknown',
        online,
        staCount: toNum(a.stanum) ?? 0,
        staLimit: toNum(a.staLimit) ?? 0,
        cpu: toNum(a.cpu_percent),
        freeMem,
        memUsed,
        onlineTime: toNum(a.onlineTime),
        offlineCount: toNum(a.offlineCount) ?? 0,
        upKbps: toNum(a.upflow_kbps) ?? 0,
        downKbps: toNum(a.downflow_kbps) ?? 0,
        version: String(a.softwareVersion || '').trim() || null,
        capwap: String(a.capwapbackup || '').trim() || null,
      };
    });
  return { aps, totalCount };
}

export function analyzeLocalAps(aps = []) {
  const total = aps.length;
  const onlineList = aps.filter((a) => a.online);
  const offlineList = aps.filter((a) => !a.online);
  const totalSta = aps.reduce((sum, a) => sum + (a.staCount || 0), 0);
  const totalUpKbps = aps.reduce((sum, a) => sum + (a.upKbps || 0), 0);
  const totalDownKbps = aps.reduce((sum, a) => sum + (a.downKbps || 0), 0);

  const busiestAp = aps.length ? [...aps].sort((a, b) => b.staCount - a.staCount)[0] : null;
  const nearLimitAps = aps.filter((a) => a.staLimit > 0 && a.staCount / a.staLimit >= 0.85);
  const flappingAps = aps.filter((a) => a.offlineCount > 0);
  const recentRebootAps = onlineList.filter((a) => a.onlineTime !== null && a.onlineTime < 3600);

  const cpuReported = aps.filter((a) => a.cpu !== null && a.cpu > 0);
  const highCpuAps = cpuReported.filter((a) => a.cpu >= 85);
  const maxCpu = cpuReported.length ? Math.max(...cpuReported.map((a) => a.cpu)) : null;

  const memReported = aps.filter((a) => a.memUsed !== null);
  const highMemAps = memReported.filter((a) => a.memUsed >= 85);
  const maxMemUsed = memReported.length ? Math.max(...memReported.map((a) => a.memUsed)) : null;

  const uptimes = onlineList.map((a) => a.onlineTime).filter((n) => n !== null && n >= 0);
  const minUptime = uptimes.length ? Math.min(...uptimes) : null;
  const maxUptime = uptimes.length ? Math.max(...uptimes) : null;

  const groups = new Map();
  const models = new Map();
  const versionsByModel = new Map();
  for (const a of aps) {
    if (a.group) groups.set(a.group, (groups.get(a.group) || 0) + 1);
    const mKey = a.model || 'Unknown';
    models.set(mKey, (models.get(mKey) || 0) + 1);
    if (a.version) {
      if (!versionsByModel.has(mKey)) versionsByModel.set(mKey, new Set());
      versionsByModel.get(mKey).add(a.version);
    }
  }

  const firmwareDrift = [];
  for (const [mKey, vers] of versionsByModel.entries()) {
    if (vers.size > 1) firmwareDrift.push(`${mKey} (${vers.size} versi)`);
  }

  return {
    total,
    online: onlineList.length,
    offline: offlineList.length,
    offlineNames: offlineList.map((a) => (a.ip ? `${a.name} (${a.ip}, ${a.state})` : `${a.name} (${a.state})`)),
    totalSta,
    totalUpKbps,
    totalDownKbps,
    busiestAp,
    nearLimitAps,
    flappingAps,
    recentRebootAps,
    maxCpu,
    highCpuAps,
    maxMemUsed,
    highMemAps,
    minUptime,
    maxUptime,
    groups: [...groups.entries()].map(([g, c]) => `${g} (${c})`),
    models: [...models.entries()].map(([m, c]) => `${m}×${c}`),
    firmwareDrift,
  };
}

async function runLocalRuijieAudit({ conn, appName, apiKey, insecure, skillMeta }) {
  // 1. Read-only token acquisition
  const payload = buildLocalTokenPayload({ appName, apiKey });
  const tokRes = await rawHttpPost({
    ...conn,
    reqPath: `${conn.basePath}/web/init.lua/common.system.register/getAppToken`,
    formBody: `params=${encodeURIComponent(JSON.stringify(payload))}`,
    insecure,
  });

  const latency = tokRes.latency || 0;
  const token = tokRes.data?.code === 0 ? tokRes.data?.data?.token : null;

  if (!token) {
    const reason = tokRes.data?.msg || `HTTP ${tokRes.statusCode}`;
    const codeInfo = tokRes.data?.code !== undefined ? ` (code ${tokRes.data.code})` : '';
    return {
      ...skillMeta,
      status: 'warn',
      skor: 35,
      latency,
      ringkas: `OpenAPI lokal ditolak (${latency} ms): ${String(reason).slice(0, 48)}`,
      detail: `Ruijie RG-SC6705-SP (${conn.host}:${conn.port}) merespons HTTP ${tokRes.statusCode} (${latency} ms), namun getAppToken gagal${codeInfo}: ${reason}.`,
      checks: [
        { area: 'Konektivitas HTTPS', status: 'ok', ringkas: `${conn.host}:${conn.port} merespons HTTP ${tokRes.statusCode} (${latency} ms)` },
        { area: 'Otorisasi OpenAPI', status: 'warn', ringkas: `Gagal ambil token${codeInfo}: ${reason}` },
      ],
      menunggu: ['Periksa RUIJIE_APP_NAME & RUIJIE_API_KEY di menu System > Open API Ruijie'],
      mendesak: [],
      rekomendasi: ['Verifikasi App Name dan API Key (encrykey) pada menu Open API perangkat Ruijie (NetAdmin)'],
      angka: [{ label: 'Ruijie', nilai: 'Cek API' }],
    };
  }

  // 2. Read-only AP inventory & telemetry (paginasi 1-based inclusive: startNum=1&endNum=100, dst.)
  const hdrs = { Cookie: `Token=${token};`, Token: token };
  const allAps = [];
  const seenKeys = new Set();
  let startNum = 1;
  let totalCount = null;
  const pageSize = 100;

  for (let page = 0; page < 10; page++) {
    const endNum = startNum + pageSize - 1;
    const apRes = await rawHttpPost({
      ...conn,
      reqPath: `${conn.basePath}/web/init.lua/ac.ap.ap/getApPermit?Token=${encodeURIComponent(token)}`,
      formBody: `startNum=${startNum}&endNum=${endNum}`,
      extraHeaders: hdrs,
      insecure,
    });
    if (apRes.statusCode !== 200 || !apRes.data || Number(apRes.data.code) !== 0) {
      if (page === 0) {
        const reason = apRes.data?.msg || `HTTP ${apRes.statusCode}`;
        return {
          ...skillMeta,
          status: 'warn',
          skor: 45,
          latency,
          ringkas: `Token OK, gagal baca daftar AP: ${String(reason).slice(0, 44)}`,
          detail: `Autentikasi OpenAPI Ruijie (${conn.host}:${conn.port}) berhasil, namun query getApPermit gagal: ${reason}.`,
          checks: [
            { area: 'Konektivitas & Token', status: 'ok', ringkas: `OpenAPI lokal terautentikasi (${latency} ms)` },
            { area: 'Inventaris AP', status: 'warn', ringkas: `Query getApPermit gagal: ${reason}` },
          ],
          menunggu: ['Periksa izin baca OpenAPI untuk aplikasi monitoring di perangkat Ruijie'],
          mendesak: [],
          rekomendasi: ['Pastikan App Name OpenAPI memiliki izin read-only untuk modul AP di RG-SC6705-SP (NetAdmin)'],
          angka: [{ label: 'Ruijie', nilai: 'Izin API' }],
        };
      }
      break;
    }

    const { aps, totalCount: tc } = normalizeLocalApList(apRes.data);
    if (totalCount === null) totalCount = tc;
    let added = 0;
    for (const ap of aps) {
      const dedupKey = ap.sn || ap.mac || `${ap.name}:${ap.ip}`;
      if (!seenKeys.has(dedupKey)) {
        seenKeys.add(dedupKey);
        allAps.push(ap);
        added++;
      }
    }
    if (added === 0 || (totalCount !== null && allAps.length >= totalCount)) break;
    startNum += aps.length;
  }

  const stats = analyzeLocalAps(allAps);

  let skor = 100;
  const checks = [
    {
      area: 'Konektivitas & OpenAPI',
      status: 'ok',
      ringkas: `RG-SC6705-SP OpenAPI read-only sehat (${conn.host}:${conn.port}, ${latency} ms)`,
    },
  ];
  const menunggu = [];
  const mendesak = [];
  const rekomendasi = [];

  // A. Status AP Online / Offline
  if (stats.total === 0) {
    skor -= 15;
    checks.push({ area: 'Status Access Point', status: 'warn', ringkas: '0 AP terdeteksi pada controller' });
    menunggu.push('Verifikasi AP yang terdaftar pada controller Ruijie RG-SC6705-SP');
  } else if (stats.offline > 0) {
    const allDown = stats.online === 0;
    skor -= allDown ? 45 : Math.min(30, stats.offline * 10);
    const sample = stats.offlineNames.slice(0, 3).join(', ');
    checks.push({
      area: 'Status Access Point',
      status: allDown ? 'error' : 'warn',
      ringkas: `${stats.online}/${stats.total} AP Run · OFFLINE (${stats.offline}): ${sample}${stats.offline > 3 ? ', …' : ''}`,
    });
    mendesak.push(`Ruijie: ${stats.offline} AP offline (${sample})`);
    rekomendasi.push(`Periksa PoE, kabel uplink & CAPWAP AP Ruijie yang offline (${sample}) (NetAdmin)`);
  } else {
    checks.push({
      area: 'Status Access Point',
      status: 'ok',
      ringkas: `${stats.online}/${stats.total} AP aktif (Run) · ${stats.models.slice(0, 4).join(', ')}`,
    });
  }

  // B. Beban Klien Wireless (STA) & Kapasitas
  const busiestTxt = stats.busiestAp
    ? ` · terpadat: ${stats.busiestAp.name} (${stats.busiestAp.staCount}${stats.busiestAp.staLimit ? `/${stats.busiestAp.staLimit}` : ''} STA)`
    : '';
  if (stats.nearLimitAps.length > 0) {
    skor -= 10;
    const names = stats.nearLimitAps.map((a) => `${a.name} (${a.staCount}/${a.staLimit})`).join(', ');
    checks.push({
      area: 'Klien Wireless (STA)',
      status: 'warn',
      ringkas: `${stats.totalSta} klien aktif · mendekati batas STA: ${names}`,
    });
    menunggu.push(`Beban klien tinggi di AP Ruijie: ${names}`);
    rekomendasi.push(`Evaluasi load balancing/kapasitas AP Ruijie yang mendekati batas klien (${names}) (NetAdmin)`);
  } else {
    checks.push({
      area: 'Klien Wireless (STA)',
      status: 'ok',
      ringkas: `${stats.totalSta} klien aktif${busiestTxt}`,
    });
  }

  // C. Trafik Wireless
  checks.push({
    area: 'Trafik Wireless',
    status: 'ok',
    ringkas: `Down ${formatKbps(stats.totalDownKbps)} · Up ${formatKbps(stats.totalUpKbps)} (agregat ${stats.online} AP)`,
  });

  // D. Stabilitas & Uptime AP
  const uptimeRange =
    stats.minUptime !== null
      ? stats.minUptime === stats.maxUptime
        ? `uptime ${formatDuration(stats.minUptime)}`
        : `uptime ${formatDuration(stats.minUptime)}–${formatDuration(stats.maxUptime)}`
      : '';
  if (stats.flappingAps.length > 0 || stats.recentRebootAps.length > 0) {
    skor -= 5;
    const notes = [];
    if (stats.flappingAps.length > 0) {
      notes.push(`riwayat putus: ${stats.flappingAps.slice(0, 3).map((a) => `${a.name} (${a.offlineCount}×)`).join(', ')}`);
    }
    if (stats.recentRebootAps.length > 0) {
      notes.push(`baru online <1j: ${stats.recentRebootAps.slice(0, 3).map((a) => `${a.name} (${formatDuration(a.onlineTime)})`).join(', ')}`);
    }
    checks.push({ area: 'Stabilitas & Uptime', status: 'warn', ringkas: `${uptimeRange ? `${uptimeRange} · ` : ''}${notes.join('; ')}` });
    menunggu.push(`Cek stabilitas AP Ruijie (${notes[0]})`);
  } else {
    checks.push({
      area: 'Stabilitas & Uptime',
      status: 'ok',
      ringkas: `Stabil (0 offlineCount${uptimeRange ? `, ${uptimeRange}` : ''})`,
    });
  }

  // E. Resource AP (jika dilaporkan)
  if (stats.highCpuAps.length > 0 || stats.highMemAps.length > 0) {
    skor -= 10;
    const parts = [];
    if (stats.highCpuAps.length) parts.push(`CPU tinggi: ${stats.highCpuAps.map((a) => `${a.name} ${a.cpu}%`).join(', ')}`);
    if (stats.highMemAps.length) parts.push(`RAM tinggi: ${stats.highMemAps.map((a) => `${a.name} ${a.memUsed}%`).join(', ')}`);
    checks.push({ area: 'Resource AP', status: 'warn', ringkas: parts.join('; ') });
    menunggu.push(`Pantau resource AP Ruijie (${parts[0]})`);
  } else if (stats.maxCpu !== null || stats.maxMemUsed !== null) {
    const parts = [];
    if (stats.maxCpu !== null) parts.push(`CPU maks ${stats.maxCpu}%`);
    if (stats.maxMemUsed !== null) parts.push(`RAM maks ${stats.maxMemUsed}%`);
    checks.push({ area: 'Resource AP', status: 'ok', ringkas: parts.join(', ') });
  }

  // F. Grup AP & Konsistensi Firmware
  const groupTxt = stats.groups.length ? `Grup: ${stats.groups.join(', ')}` : '';
  if (stats.firmwareDrift.length > 0) {
    skor -= 5;
    checks.push({
      area: 'Grup & Firmware AP',
      status: 'warn',
      ringkas: `${groupTxt ? `${groupTxt} · ` : ''}firmware tidak seragam pada: ${stats.firmwareDrift.join(', ')}`,
    });
    menunggu.push(`Seragamkan firmware AP Ruijie (${stats.firmwareDrift[0]})`);
    rekomendasi.push(`Rencanakan penyeragaman firmware AP Ruijie per model (${stats.firmwareDrift.join(', ')}) di maintenance window (NetAdmin)`);
  } else {
    checks.push({
      area: 'Grup & Firmware AP',
      status: 'ok',
      ringkas: `${groupTxt ? `${groupTxt} · ` : ''}firmware seragam per model`,
    });
  }

  skor = Math.max(0, Math.min(100, skor));
  const status = worstStatus(checks.map((c) => (c.status === 'info' ? 'ok' : c.status)));

  return {
    ...skillMeta,
    status,
    skor,
    latency,
    ringkas:
      status === 'error'
        ? `Gangguan kritis (skor ${skor}/100, ${stats.online}/${stats.total} AP Run, ${stats.totalSta} STA, ${latency} ms)`
        : status === 'warn'
          ? `Perlu perhatian: skor ${skor}/100 (${stats.online}/${stats.total} AP Run, ${stats.totalSta} STA, ${latency} ms)`
          : `Sehat (skor ${skor}/100: ${stats.online}/${stats.total} AP Run, ${stats.totalSta} STA, ${latency} ms)`,
    detail: `RG-SC6705-SP (${conn.host}:${conn.port}) · ${stats.online}/${stats.total} AP Run · ${stats.totalSta} klien STA · Down ${formatKbps(stats.totalDownKbps)} / Up ${formatKbps(stats.totalUpKbps)} · ${stats.groups.join(', ')} · ${latency} ms.`,
    checks,
    menunggu,
    mendesak,
    rekomendasi,
    angka: [{ label: 'Ruijie AP', nilai: `${stats.online}/${stats.total} UP (${stats.totalSta} STA)` }],
  };
}

/* ---------- Mode 2: Ruijie Cloud OpenAPI ---------- */

export function extractAccessToken(payload) {
  if (!payload || typeof payload !== 'object') {
    return { token: null, code: null, msg: 'Respons JSON tidak valid' };
  }
  const token =
    payload.access_token ||
    payload.accessToken ||
    payload.data?.access_token ||
    payload.data?.accessToken ||
    payload.result?.access_token ||
    null;
  const rawCode = payload.code ?? payload.errorCode ?? payload.errcode ?? null;
  const code = rawCode === null || rawCode === undefined ? null : Number(rawCode);
  const msg = payload.msg || payload.message || payload.error_description || payload.error || '';
  if (token && (code === null || code === 0 || Number.isNaN(code))) {
    return { token: String(token), code: code ?? 0, msg: String(msg || 'OK') };
  }
  return { token: null, code, msg: String(msg || 'Token tidak tersedia') };
}

function isDeviceOnline(d) {
  const raw = d.onlineStatus ?? d.online_status ?? d.status ?? d.state ?? d.online;
  if (typeof raw === 'boolean') return raw;
  if (typeof raw === 'number') return raw === 1;
  const s = String(raw || '').trim().toUpperCase();
  if (!s) return null;
  if (['ON', 'ONLINE', 'UP', 'RUN', '1', 'TRUE', 'NORMAL', 'CONNECTED'].includes(s)) return true;
  if (['OFF', 'OFFLINE', 'DOWN', 'QUIT', '0', 'FALSE', 'NEVER_ONLINE', 'DISCONNECTED'].includes(s)) return false;
  return null;
}

function extractArray(payload, keys) {
  if (Array.isArray(payload)) return payload;
  if (!payload || typeof payload !== 'object') return [];
  for (const k of keys) {
    if (Array.isArray(payload[k])) return payload[k];
  }
  if (payload.data && typeof payload.data === 'object') {
    if (Array.isArray(payload.data)) return payload.data;
    for (const k of keys) {
      if (Array.isArray(payload.data[k])) return payload.data[k];
    }
  }
  if (payload.result && typeof payload.result === 'object') {
    if (Array.isArray(payload.result)) return payload.result;
    for (const k of keys) {
      if (Array.isArray(payload.result[k])) return payload.result[k];
    }
  }
  return [];
}

export function normalizeRuijieDevices(payload) {
  const rawList = extractArray(payload, ['deviceList', 'devices', 'list', 'records', 'rows', 'items']);
  return rawList
    .filter((d) => d && typeof d === 'object')
    .map((d) => ({
      sn: String(d.sn || d.serialNumber || d.deviceSn || '').trim() || null,
      name: String(d.name || d.aliasName || d.deviceName || d.hostName || d.sn || 'Ruijie').trim(),
      model: String(d.productClass || d.deviceModel || d.model || d.devModel || d.productType || '').trim() || null,
      type: String(d.commonType || d.productType || d.deviceType || d.type || '').trim() || null,
      online: isDeviceOnline(d),
      rawStatus: String(d.onlineStatus ?? d.online_status ?? d.status ?? d.state ?? '').trim() || null,
      cpu: toNum(d.cpu ?? d.cpuUsage ?? d.cpuRate ?? d.cpuUtilization),
      memory: toNum(d.memory ?? d.memUsage ?? d.memoryUsage ?? d.memRate ?? d.memUtilization),
      temp: toNum(d.temperature ?? d.temp ?? d.devTemp),
      version: String(d.softwareVersion || d.firmwareVersion || d.version || d.softVersion || '').trim() || null,
      uptime: d.uptime ?? d.onlineTime ?? d.upTime ?? null,
      staCount: toNum(d.staCount ?? d.clientCount ?? d.onlineStaNum ?? d.userCount ?? d.totalClients),
      ip: String(d.localIp || d.manageIp || d.ip || d.privateIp || '').trim() || null,
      groupName: String(d.groupName || d.buildingName || d.networkName || '').trim() || null,
      groupId: d.groupId ?? d.buildingId ?? null,
    }));
}

export function extractRuijieGroups(payload) {
  const groups = [];
  const walk = (node) => {
    if (!node) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    if (typeof node !== 'object') return;
    const id = node.groupId ?? node.id ?? node.buildingId ?? null;
    const name = node.name ?? node.groupName ?? node.buildingName ?? null;
    if (id !== null || name) {
      groups.push({ id: id !== null ? String(id) : null, name: String(name || id) });
    }
    const children = node.subGroups || node.children || node.childList || node.groups || node.groupList || [];
    if (Array.isArray(children)) {
      for (const ch of children) walk(ch);
    }
  };
  if (payload?.data) walk(payload.data);
  else walk(payload?.groupList || payload?.groups || payload);
  return groups;
}

export function normalizeRuijieAlarms(payload) {
  const rawList = extractArray(payload, ['alarmList', 'alarms', 'list', 'records', 'rows', 'items']);
  return rawList
    .filter((a) => a && typeof a === 'object')
    .map((a) => {
      const sevRaw = String(a.alarmLevel ?? a.severity ?? a.level ?? a.type ?? '').trim().toLowerCase();
      let severity = 'info';
      if (/^(1|critical|fatal|emergency|high|error)$/i.test(sevRaw)) severity = 'critical';
      else if (/^(2|major|warn|warning|medium)$/i.test(sevRaw)) severity = 'warn';
      const resolved = a.cleared === true || a.status === 'CLEARED' || a.status === 'RESOLVED' || a.isRead === true;
      return {
        severity,
        resolved,
        title: String(a.alarmName || a.title || a.content || a.description || a.msg || 'Alarm Ruijie').trim(),
        device: String(a.deviceName || a.sn || a.serialNumber || '').trim() || null,
        time: String(a.alarmTime || a.createTime || a.timestamp || '').trim() || null,
      };
    });
}

export function analyzeRuijieDevices(devices = [], { targetSn = null, targetModel = null } = {}) {
  let scoped = devices;
  if (targetSn) {
    const snLow = targetSn.toLowerCase();
    const matched = scoped.filter((d) => (d.sn || '').toLowerCase() === snLow);
    if (matched.length) scoped = matched;
  }
  if (targetModel) {
    const modLow = targetModel.toLowerCase();
    const matched = scoped.filter((d) => (d.model || '').toLowerCase().includes(modLow));
    if (matched.length) scoped = matched;
  }

  const total = scoped.length;
  const onlineList = scoped.filter((d) => d.online === true);
  const offlineList = scoped.filter((d) => d.online === false);
  const unknownList = scoped.filter((d) => d.online === null);

  const highCpu = scoped.filter((d) => d.cpu !== null && d.cpu >= 85);
  const critCpu = scoped.filter((d) => d.cpu !== null && d.cpu >= 95);
  const highMem = scoped.filter((d) => d.memory !== null && d.memory >= 85);
  const critMem = scoped.filter((d) => d.memory !== null && d.memory >= 95);
  const highTemp = scoped.filter((d) => d.temp !== null && d.temp >= 75);
  const critTemp = scoped.filter((d) => d.temp !== null && d.temp >= 85);

  const cpuVals = scoped.map((d) => d.cpu).filter((n) => n !== null);
  const memVals = scoped.map((d) => d.memory).filter((n) => n !== null);
  const tempVals = scoped.map((d) => d.temp).filter((n) => n !== null);
  const maxCpu = cpuVals.length ? Math.max(...cpuVals) : null;
  const maxMem = memVals.length ? Math.max(...memVals) : null;
  const maxTemp = tempVals.length ? Math.max(...tempVals) : null;

  const staVals = scoped.map((d) => d.staCount).filter((n) => n !== null);
  const totalClients = staVals.length ? staVals.reduce((sum, n) => sum + n, 0) : null;

  const models = new Map();
  const versionsByModel = new Map();
  for (const d of scoped) {
    const mKey = d.model || 'Unknown';
    models.set(mKey, (models.get(mKey) || 0) + 1);
    if (d.version) {
      if (!versionsByModel.has(mKey)) versionsByModel.set(mKey, new Set());
      versionsByModel.get(mKey).add(d.version);
    }
  }

  const firmwareDrift = [];
  for (const [mKey, vers] of versionsByModel.entries()) {
    if (vers.size > 1) firmwareDrift.push(`${mKey} (${vers.size} versi berbeda)`);
  }

  const controllers = scoped.filter((d) => /sc6705|ac|ws\d/i.test(`${d.model || ''} ${d.type || ''}`));

  return {
    scoped,
    total,
    online: onlineList.length,
    offline: offlineList.length,
    unknown: unknownList.length,
    offlineNames: offlineList.map((d) => (d.model ? `${d.name} (${d.model})` : d.name)),
    highCpu,
    critCpu,
    highMem,
    critMem,
    highTemp,
    critTemp,
    maxCpu,
    maxMem,
    maxTemp,
    totalClients,
    models: [...models.entries()].map(([model, count]) => `${model}×${count}`),
    firmwareDrift,
    controllers,
  };
}

export function analyzeRuijieAlarms(alarms = []) {
  const active = alarms.filter((a) => !a.resolved);
  const critical = active.filter((a) => a.severity === 'critical');
  const warning = active.filter((a) => a.severity === 'warn');
  return {
    total: alarms.length,
    activeCount: active.length,
    criticalCount: critical.length,
    warningCount: warning.length,
    topMessages: [...critical, ...warning, ...active]
      .slice(0, 3)
      .map((a) => (a.device ? `${a.device}: ${a.title}` : a.title)),
  };
}

async function apiJson({ proto, host, port, basePath, reqPath, method = 'GET', bodyObj = null, insecure = false, timeoutMs = 10000 }) {
  assertReadOnlyRuijieRequest({ mode: 'cloud', method, reqPath });
  const body = bodyObj ? JSON.stringify(bodyObj) : '';
  const headers = {
    Accept: 'application/json',
    ...(body ? { 'Content-Type': 'application/json' } : {}),
  };
  const t0 = Date.now();
  const res = await httpReq({
    proto,
    host,
    port,
    reqPath: `${basePath}${reqPath}`,
    method,
    headers,
    body,
    insecure,
    timeoutMs,
  });
  return {
    statusCode: res.statusCode,
    latency: Date.now() - t0,
    data: safeJson(res.body, null),
    raw: res.body,
  };
}

async function fetchRuijieCloudToken({ conn, appId, appSecret, insecure }) {
  const res = await apiJson({
    ...conn,
    reqPath: '/service/api/oauth20/client/access_token',
    method: 'POST',
    bodyObj: { appid: appId, secret: appSecret },
    insecure,
  });
  const parsed = extractAccessToken(res.data);
  if (parsed.token) return { ...parsed, statusCode: res.statusCode, latency: res.latency };

  if (res.statusCode === 200 || res.statusCode === 400) {
    const q = `appid=${encodeURIComponent(appId)}&secret=${encodeURIComponent(appSecret)}`;
    const res2 = await apiJson({
      ...conn,
      reqPath: `/service/api/oauth20/client/access_token?${q}`,
      method: 'POST',
      bodyObj: { appId, appSecret },
      insecure,
    });
    const parsed2 = extractAccessToken(res2.data);
    if (parsed2.token) return { ...parsed2, statusCode: res2.statusCode, latency: res2.latency };
    if (parsed2.msg && parsed2.msg !== 'Respons JSON tidak valid') {
      return { ...parsed2, statusCode: res2.statusCode, latency: res2.latency };
    }
  }
  return { ...parsed, statusCode: res.statusCode, latency: res.latency };
}

async function fetchFirstOk({ conn, paths, insecure }) {
  let last = null;
  for (const reqPath of paths) {
    try {
      const res = await apiJson({ ...conn, reqPath, method: 'GET', insecure });
      last = res;
      if (res.statusCode === 200 && res.data && (res.data.code === undefined || Number(res.data.code) === 0)) {
        return res;
      }
    } catch (err) {
      last = { statusCode: 0, error: err };
    }
  }
  return last;
}

async function runCloudRuijieAudit({ conn, appId, appSecret, presetToken, groupId, targetSn, targetModel, insecure, skillMeta }) {
  let token = presetToken || null;
  let latency = 0;

  if (!token) {
    const auth = await fetchRuijieCloudToken({ conn, appId, appSecret, insecure });
    latency = auth.latency || 0;
    if (!auth.token) {
      const reason = auth.msg || `HTTP ${auth.statusCode}`;
      const codeInfo = auth.code !== null && auth.code !== undefined ? ` (code ${auth.code})` : '';
      return {
        ...skillMeta,
        status: 'warn',
        skor: 35,
        latency,
        ringkas: `OAuth2 Ruijie ditolak (${latency} ms): ${reason.slice(0, 48)}`,
        detail: `Ruijie Cloud (${conn.host}) merespons HTTP ${auth.statusCode} (${latency} ms), namun autentikasi OpenAPI gagal${codeInfo}: ${reason}.`,
        checks: [
          { area: 'Konektivitas Cloud', status: 'ok', ringkas: `${conn.host} merespons HTTP ${auth.statusCode} (${latency} ms)` },
          { area: 'Otorisasi OpenAPI', status: 'warn', ringkas: `Gagal ambil access_token${codeInfo}: ${reason}` },
        ],
        menunggu: ['Periksa RUIJIE_APP_ID, RUIJIE_APP_SECRET & status aktivasi OpenAPI akun Ruijie Cloud'],
        mendesak: [],
        rekomendasi: [`Verifikasi RUIJIE_APP_ID, RUIJIE_APP_SECRET, dan region RUIJIE_HOST (${conn.host}) di Ruijie Cloud OpenAPI (NetAdmin)`],
        angka: [{ label: 'Ruijie', nilai: 'Cek API' }],
      };
    }
    token = auth.token;
  }

  const tokQ = `access_token=${encodeURIComponent(token)}`;
  const grpQ = groupId ? `&group_id=${encodeURIComponent(groupId)}&groupId=${encodeURIComponent(groupId)}` : '';
  const snQ = targetSn ? `&sn=${encodeURIComponent(targetSn)}` : '';

  const tData = Date.now();
  const [devRes, grpRes, alarmRes, staRes] = await Promise.all([
    fetchFirstOk({
      conn,
      insecure,
      paths: [
        `/service/api/maint/devices?${tokQ}&page=1&per_page=100${grpQ}${snQ}`,
        `/service/api/maint/device/list?${tokQ}&pageIndex=1&pageSize=100${grpQ}${snQ}`,
        `/service/api/device/list?${tokQ}&pageIndex=1&pageSize=100${grpQ}${snQ}`,
      ],
    }),
    fetchFirstOk({
      conn,
      insecure,
      paths: [`/service/api/group/single/tree?depth=BUILDING&${tokQ}`, `/service/api/group/tree?${tokQ}`],
    }),
    fetchFirstOk({
      conn,
      insecure,
      paths: [
        `/service/api/alarm/list?${tokQ}&pageIndex=1&pageSize=50${grpQ}`,
        `/service/api/maint/alarms?${tokQ}&page=1&per_page=50${grpQ}`,
      ],
    }),
    fetchFirstOk({
      conn,
      insecure,
      paths: [`/service/api/sta/list?${tokQ}&pageIndex=1&pageSize=100${grpQ}`],
    }),
  ]);
  if (!latency) latency = Date.now() - tData;

  const devCode = devRes?.data?.code;
  const devPermDenied =
    devRes &&
    (devRes.statusCode === 401 ||
      devRes.statusCode === 403 ||
      (devCode !== undefined && Number(devCode) !== 0));

  if (!devRes || devRes.statusCode === 0 || devPermDenied) {
    const msg = devRes?.data?.msg || devRes?.data?.message || `HTTP ${devRes?.statusCode || 0}`;
    return {
      ...skillMeta,
      status: 'warn',
      skor: 45,
      latency,
      ringkas: `Token OK, izin endpoint perangkat ditolak: ${String(msg).slice(0, 44)}`,
      detail: `OAuth2 Ruijie Cloud (${conn.host}) berhasil, namun query daftar perangkat gagal: ${msg}.`,
      checks: [
        { area: 'Konektivitas & OAuth2', status: 'ok', ringkas: `Ruijie Cloud ${conn.host} terautentikasi (${latency} ms)` },
        { area: 'Inventaris Perangkat', status: 'warn', ringkas: `Endpoint perangkat ditolak/gagal: ${msg}` },
      ],
      menunggu: ['Pastikan AppID Ruijie Cloud memiliki izin read modul Device/Maint'],
      mendesak: [],
      rekomendasi: ['Aktifkan izin modul Device/Maint pada AppID Ruijie Cloud (NetAdmin)'],
      angka: [{ label: 'Ruijie', nilai: 'Izin API' }],
    };
  }

  const rawDevices = normalizeRuijieDevices(devRes.data);
  const devStats = analyzeRuijieDevices(rawDevices, { targetSn, targetModel });
  const groups = grpRes?.statusCode === 200 ? extractRuijieGroups(grpRes.data) : [];
  const alarms = alarmRes?.statusCode === 200 ? normalizeRuijieAlarms(alarmRes.data) : null;
  const alarmStats = alarms ? analyzeRuijieAlarms(alarms) : null;

  let totalClients = devStats.totalClients;
  if (totalClients === null && staRes?.statusCode === 200 && staRes.data) {
    const staList = extractArray(staRes.data, ['staList', 'list', 'clients', 'records']);
    totalClients = toNum(staRes.data.total ?? staRes.data.totalCount ?? staRes.data.data?.total) ?? staList.length;
  }

  let skor = 100;
  const checks = [{ area: 'Konektivitas & OAuth2', status: 'ok', ringkas: `Ruijie Cloud OpenAPI sehat (${conn.host}, ${latency} ms)` }];
  const menunggu = [];
  const mendesak = [];
  const rekomendasi = [];

  if (devStats.total === 0) {
    skor -= 15;
    checks.push({ area: 'Inventaris Perangkat', status: 'warn', ringkas: '0 perangkat ditemukan' });
    menunggu.push('Periksa RUIJIE_GROUP_ID / RUIJIE_SN di akun Ruijie Cloud');
  } else if (devStats.offline > 0) {
    const offlineAll = devStats.online === 0;
    skor -= offlineAll ? 45 : Math.min(30, devStats.offline * 10);
    const sampleOff = devStats.offlineNames.slice(0, 3).join(', ');
    checks.push({
      area: 'Inventaris Perangkat',
      status: offlineAll ? 'error' : 'warn',
      ringkas: `${devStats.online}/${devStats.total} perangkat online · OFFLINE (${devStats.offline}): ${sampleOff}`,
    });
    mendesak.push(`Ruijie: ${devStats.offline} perangkat offline (${sampleOff})`);
    rekomendasi.push(`Periksa uplink & power perangkat Ruijie offline (${sampleOff}) (NetAdmin)`);
  } else {
    checks.push({
      area: 'Inventaris Perangkat',
      status: 'ok',
      ringkas: `${devStats.online}/${devStats.total} perangkat online · ${devStats.models.slice(0, 4).join(', ')}`,
    });
  }

  if (devStats.maxCpu !== null || devStats.maxMem !== null || devStats.maxTemp !== null) {
    const metricParts = [];
    if (devStats.maxCpu !== null) metricParts.push(`CPU maks ${devStats.maxCpu}%`);
    if (devStats.maxMem !== null) metricParts.push(`RAM maks ${devStats.maxMem}%`);
    if (devStats.maxTemp !== null) metricParts.push(`Suhu maks ${devStats.maxTemp}°C`);
    const isCrit = devStats.critCpu.length > 0 || devStats.critMem.length > 0 || devStats.critTemp.length > 0;
    const isWarn = devStats.highCpu.length > 0 || devStats.highMem.length > 0 || devStats.highTemp.length > 0;
    if (isCrit) {
      skor -= 20;
      checks.push({ area: 'Resource & Kesehatan', status: 'error', ringkas: `Beban/suhu kritis: ${metricParts.join(', ')}` });
      mendesak.push(`Ruijie resource/suhu kritis (${metricParts.join(', ')})`);
    } else if (isWarn) {
      skor -= 10;
      checks.push({ area: 'Resource & Kesehatan', status: 'warn', ringkas: `Beban/suhu tinggi: ${metricParts.join(', ')}` });
      menunggu.push(`Pantau beban/suhu Ruijie (${metricParts.join(', ')})`);
    } else {
      checks.push({ area: 'Resource & Kesehatan', status: 'ok', ringkas: metricParts.join(', ') });
    }
  }

  if (devStats.firmwareDrift.length > 0) {
    skor -= 5;
    checks.push({ area: 'Firmware & Versi', status: 'warn', ringkas: `Versi tidak seragam: ${devStats.firmwareDrift.slice(0, 3).join('; ')}` });
    menunggu.push(`Seragamkan firmware Ruijie (${devStats.firmwareDrift[0]})`);
  }

  if (groups.length > 0 || totalClients !== null) {
    const infoParts = [];
    if (groups.length > 0) infoParts.push(`${groups.length} grup/site`);
    if (totalClients !== null) infoParts.push(`${totalClients} klien (STA) aktif`);
    checks.push({ area: 'Site & Klien Aktif', status: 'ok', ringkas: infoParts.join(' · ') });
  }

  if (alarmStats) {
    if (alarmStats.criticalCount > 0) {
      skor -= 15;
      checks.push({ area: 'Alarm Cloud', status: 'error', ringkas: `${alarmStats.criticalCount} alarm kritis (${alarmStats.topMessages.join('; ')})` });
      mendesak.push(`Ruijie Cloud: ${alarmStats.criticalCount} alarm kritis aktif`);
    } else if (alarmStats.warningCount > 0) {
      skor -= 5;
      checks.push({ area: 'Alarm Cloud', status: 'warn', ringkas: `${alarmStats.warningCount} alarm warning aktif` });
      menunggu.push(`Tinjau ${alarmStats.warningCount} alarm warning di Ruijie Cloud`);
    } else {
      checks.push({ area: 'Alarm Cloud', status: 'ok', ringkas: 'Tidak ada alarm aktif' });
    }
  }

  skor = Math.max(0, Math.min(100, skor));
  const status = worstStatus(checks.map((c) => (c.status === 'info' ? 'ok' : c.status)));
  const clientShort = totalClients !== null ? `, ${totalClients} klien` : '';

  return {
    ...skillMeta,
    status,
    skor,
    latency,
    ringkas:
      status === 'error'
        ? `Gangguan kritis (skor ${skor}/100, ${devStats.online}/${devStats.total} online, ${latency} ms)`
        : status === 'warn'
          ? `Perlu perhatian: skor ${skor}/100 (${devStats.online}/${devStats.total} online${clientShort}, ${latency} ms)`
          : `Sehat (skor ${skor}/100: ${devStats.online}/${devStats.total} online${clientShort}, ${latency} ms)`,
    detail: `Ruijie Cloud (${conn.host}) · ${devStats.online}/${devStats.total} perangkat online${totalClients !== null ? ` · ${totalClients} klien` : ''} · ${latency} ms.`,
    checks,
    menunggu,
    mendesak,
    rekomendasi,
    angka: [{ label: 'Ruijie', nilai: `${devStats.online}/${devStats.total} UP` }],
  };
}

export const ruijieProSkill = {
  id: 'ruijie-pro',
  agen: 'netadmin',
  nama: 'Ruijie Professional',
  perangkat: 'Ruijie',
  deskripsi:
    'Audit read-only Ruijie RG-SC6705-SP (Local OpenAPI) & Ruijie Cloud: status AP online/offline, klien STA, trafik, uptime, grup & firmware',

  async run() {
    const appName = process.env.RUIJIE_APP_NAME?.trim();
    const apiKey = process.env.RUIJIE_API_KEY?.trim();
    const appId = process.env.RUIJIE_APP_ID?.trim();
    const appSecret = process.env.RUIJIE_APP_SECRET?.trim();
    const presetToken = process.env.RUIJIE_ACCESS_TOKEN?.trim();
    const hasLocal = Boolean(appName && apiKey && process.env.RUIJIE_HOST?.trim());
    const hasCloud = Boolean(presetToken || (appId && appSecret));

    const skillMeta = { id: this.id, nama: this.nama, perangkat: this.perangkat };

    if (!hasLocal && !hasCloud) {
      return {
        ...skillMeta,
        status: 'unconfigured',
        skor: null,
        latency: null,
        ringkas: 'Belum dikonfigurasi di .env',
        detail:
          'Isi RUIJIE_HOST, RUIJIE_PORT, RUIJIE_APP_NAME, dan RUIJIE_API_KEY (mode lokal RG-SC6705-SP) atau RUIJIE_APP_ID & RUIJIE_APP_SECRET (Cloud) di file .env.',
        checks: [{ area: 'Konfigurasi', status: 'info', ringkas: 'Kredensial Ruijie OpenAPI belum diisi di .env' }],
        menunggu: ['Isi kredensial Ruijie OpenAPI di file .env'],
        mendesak: [],
        rekomendasi: ['Isi RUIJIE_HOST, RUIJIE_PORT, RUIJIE_APP_NAME & RUIJIE_API_KEY di .env untuk audit read-only Ruijie RG-SC6705-SP (NetAdmin)'],
        angka: [],
      };
    }

    const defaultPort = hasLocal ? 4430 : 443;
    const conn = parseRuijieHost(process.env.RUIJIE_HOST, process.env.RUIJIE_PORT || defaultPort);
    const insecure = process.env.RUIJIE_INSECURE_TLS ? process.env.RUIJIE_INSECURE_TLS !== '0' : hasLocal;

    try {
      if (hasLocal) {
        return await runLocalRuijieAudit({ conn, appName, apiKey, insecure, skillMeta });
      }
      return await runCloudRuijieAudit({
        conn,
        appId,
        appSecret,
        presetToken,
        groupId: process.env.RUIJIE_GROUP_ID?.trim() || null,
        targetSn: process.env.RUIJIE_SN?.trim() || null,
        targetModel: process.env.RUIJIE_MODEL_FILTER?.trim() || null,
        insecure,
        skillMeta,
      });
    } catch (err) {
      const code = err?.code || err?.message || 'ERROR';
      return {
        ...skillMeta,
        status: 'error',
        skor: 0,
        latency: null,
        ringkas: `Tidak terjangkau (${code})`,
        detail: `Gagal menghubungi Ruijie OpenAPI di ${conn.host}:${conn.port} (${code}). Periksa rute jaringan, port, atau firewall.`,
        checks: [{ area: 'Konektivitas', status: 'error', ringkas: `Gagal terhubung ke ${conn.host}:${conn.port} (${code})` }],
        menunggu: ['Periksa konektivitas jaringan menuju controller Ruijie'],
        mendesak: [`Ruijie (${conn.host}:${conn.port}) tidak terjangkau (${code})`],
        rekomendasi: [`Periksa konektivitas LAN/VLAN & status HTTPS:${conn.port} pada perangkat Ruijie (${code}) (NetAdmin)`],
        angka: [{ label: 'Ruijie', nilai: 'Offline' }],
      };
    }
  },
};
