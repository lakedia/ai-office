// Helper bersama untuk seluruh modul skill agen (tanpa dependensi eksternal).
// Kredensial hanya dibaca dari .env dan tidak pernah ditulis ke log/laporan.
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { assertReadOnlyHttp } from './readonly-guard.mjs';

export function loadEnv(file) {
  if (!fs.existsSync(file)) return;
  for (const raw of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim();
    const v = line.slice(eq + 1).trim().replace(/^['"]|['"]$/g, '');
    if (!(k in process.env)) process.env[k] = v;
  }
}

export const xmlEscape = (s) =>
  String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');

export const tagText = (xml, tag) => {
  const m = xml.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'i'));
  return m ? m[1].trim() : null;
};

export const tagBlocks = (xml, tag) => {
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, 'gi');
  const out = [];
  let m;
  while ((m = re.exec(xml)) !== null) out.push(m[1]);
  return out;
};

export const countTags = (xml, tag) => (xml.match(new RegExp(`<${tag}(?:\\s|>)`, 'gi')) || []).length;

export function httpReq({
  proto = 'https',
  host,
  port,
  reqPath,
  method = 'GET',
  headers = {},
  body = '',
  insecure = true,
  timeoutMs = 8000,
}) {
  assertReadOnlyHttp({ method, reqPath, allowPost: true, device: 'HTTP Client' });
  const mod = proto === 'http' ? http : https;
  return new Promise((resolve, reject) => {
    const opts = {
      hostname: host,
      port: Number(port),
      path: reqPath,
      method,
      timeout: timeoutMs,
      headers: body ? { ...headers, 'Content-Length': Buffer.byteLength(body) } : headers,
    };
    if (proto !== 'http') opts.rejectUnauthorized = !insecure;
    const req = mod.request(opts, (res) => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => (data += chunk));
      res.on('end', () => resolve({ statusCode: res.statusCode ?? 0, body: data }));
    });
    req.on('timeout', () => req.destroy(new Error('ETIMEDOUT')));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

export function tcpProbe(host, port, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const sock = net.createConnection({ host, port: Number(port) });
    let banner = '';
    const done = (ok, err) => {
      sock.destroy();
      if (ok) resolve({ latency: Date.now() - t0, banner: banner.trim().slice(0, 80) });
      else reject(err);
    };
    sock.setTimeout(timeoutMs);
    sock.on('connect', () => {
      setTimeout(() => done(true), 400);
    });
    sock.on('data', (d) => {
      banner += d.toString('utf8');
      if (banner.includes('\n')) done(true);
    });
    sock.on('timeout', () => done(false, new Error('ETIMEDOUT')));
    sock.on('error', (e) => done(false, e));
  });
}

export function safeJson(str, fallback = null) {
  try {
    return JSON.parse(str);
  } catch {
    return fallback;
  }
}

export const statusRank = { ok: 0, unconfigured: 1, warn: 2, error: 3 };

export function worstStatus(statuses) {
  let worst = 'ok';
  for (const s of statuses) {
    if ((statusRank[s] ?? 0) > (statusRank[worst] ?? 0)) worst = s;
  }
  return worst;
}

export const statusLabel = (s) =>
  s === 'ok' ? 'OK' : s === 'warn' ? 'Perlu Izin/Cek' : s === 'error' ? 'Gangguan' : 'Belum Diisi';

export const statusBadge = (s) =>
  s === 'ok' ? 'OK' : s === 'warn' ? 'PERLU TINDAKAN' : s === 'error' ? 'GANGGUAN' : 'BELUM DIKONFIGURASI';

export function nowStamp(d = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  const jam = `${pad(d.getHours())}.${pad(d.getMinutes())}`;
  const tgl = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  return { jam, tgl, stamp: `${tgl} ${jam} WIB` };
}
