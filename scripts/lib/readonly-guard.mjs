// Penjaga keras mode READ-ONLY untuk seluruh akses perangkat jaringan.
// Setiap driver (Sophos, MikroTik, Core Switch, Cisco, Ruijie) WAJIB melewati validasi ini
// sebelum paket/perintah dikirim ke perangkat. Pelanggaran langsung melempar READ_ONLY_VIOLATION.

function violation(device, detail) {
  const err = new Error(`[READ-ONLY GUARD] Akses tulis/ubah diblokir pada ${device}: ${detail}`);
  err.code = 'READ_ONLY_VIOLATION';
  err.device = device;
  return err;
}

/**
 * Validasi metode HTTP dasar: selalu blokir PUT, PATCH, DELETE.
 * POST hanya diizinkan jika `allowPost: true` (khusus RPC read-only seperti XML <Get> atau ambil token).
 */
export function assertReadOnlyHttp({ method = 'GET', reqPath = '', allowPost = false, device = 'HTTP' } = {}) {
  const m = String(method || 'GET').trim().toUpperCase();
  if (m === 'GET' || m === 'HEAD' || m === 'OPTIONS') return true;
  if (m === 'POST' && allowPost) return true;
  throw violation(device, `HTTP ${m} tidak diizinkan pada ${reqPath || '(unknown path)'}`);
}

/**
 * Validasi XML API Sophos Firewall:
 * Hanya boleh berisi <Login> + <Get>; blokir total <Set>, <Remove>, <Delete>, <Add>, <Update>, <Operation>.
 */
export function assertReadOnlySophosXml(reqXml = '') {
  const xml = String(reqXml || '');
  if (!/<Get\b/i.test(xml)) {
    throw violation('Sophos', 'Payload XML wajib menggunakan operasi <Get>');
  }
  const forbidden = /<(Set|Remove|Delete|Add|Update|Operation|Reboot|Shutdown)\b/i;
  const hit = xml.match(forbidden);
  if (hit) {
    throw violation('Sophos', `Tag mutasi XML <${hit[1]}> dilarang dalam mode read-only`);
  }
  return true;
}

/**
 * Validasi perintah RouterOS Native API (MikroTik):
 * Allowlist ketat: hanya `/login`, `/quit`, atau path yang diakhiri `/print`, `/get`, `/getall`,
 * atau `/monitor` (wajib dengan `=once=`). Semua perintah mutasi (/set, /add, /remove, /reboot, dll.) diblokir.
 */
export function assertReadOnlyMikrotikCommand(words = []) {
  if (!Array.isArray(words) || words.length === 0) {
    throw violation('MikroTik', 'Perintah RouterOS kosong');
  }
  const cmd = String(words[0] || '').trim().toLowerCase();
  if (cmd === '/login' || cmd === '/quit') return true;

  if (/^\/[a-z0-9/_-]+\/(print|get|getall)$/.test(cmd)) {
    return true;
  }
  if (/^\/[a-z0-9/_-]+\/monitor$/.test(cmd)) {
    const hasOnce = words.slice(1).some((w) => String(w).toLowerCase().startsWith('=once'));
    if (hasOnce) return true;
    throw violation('MikroTik', `Perintah ${cmd} wajib menggunakan =once= agar tidak streaming/mengubah sesi`);
  }
  throw violation('MikroTik', `Perintah RouterOS "${words[0]}" tidak termasuk allowlist read-only (/print, /get)`);
}

/**
 * Validasi perintah CLI SSH (Core Switch Dell OS10 / Cisco / RGOS):
 * Allowlist ketat: hanya perintah tunggal yang diawali `show ` tanpa chaining/redirect/injeksi.
 */
export function assertReadOnlyCliCommand(cmd = '', device = 'SSH CLI') {
  const trimmed = String(cmd || '').trim();
  if (!trimmed) {
    throw violation(device, 'Perintah CLI kosong');
  }
  if (/[\r\n;`$[\]]/.test(trimmed)) {
    throw violation(device, `Karakter chaining/ekspansi dilarang pada perintah CLI: "${trimmed}"`);
  }
  if (/(?:>|>>|\|\s*(?:redirect|save|tee|copy|write)\b)/i.test(trimmed)) {
    throw violation(device, `Redirect/tulis output dilarang pada perintah CLI: "${trimmed}"`);
  }
  if (!/^show\s+[a-z0-9._:/ -]+$/i.test(trimmed)) {
    throw violation(device, `Hanya perintah "show ..." yang diizinkan (ditolak: "${trimmed}")`);
  }
  const forbiddenKeywords = /\b(configure|conf|write|copy|delete|erase|reload|reboot|shutdown|commit|rollback|clear|debug|set)\b/i;
  if (forbiddenKeywords.test(trimmed)) {
    throw violation(device, `Kata kunci mutasi/kontrol dilarang pada perintah CLI: "${trimmed}"`);
  }
  return true;
}

/**
 * Validasi request Cisco RESTCONF:
 * Hanya GET pada subtree `/restconf/data/` (bukan `/restconf/operations/` atau metode tulis).
 */
export function assertReadOnlyCiscoRestconf({ method = 'GET', reqPath = '' } = {}) {
  assertReadOnlyHttp({ method, reqPath, allowPost: false, device: 'Cisco RESTCONF' });
  const cleanPath = String(reqPath || '').split('?')[0];
  if (!cleanPath.startsWith('/restconf/data/')) {
    throw violation('Cisco RESTCONF', `Path "${cleanPath}" wajib berada di bawah /restconf/data/`);
  }
  return true;
}

const RUIJIE_LOCAL_EXACT_ALLOWLIST = new Set([
  '/web/init.lua/common.system.register/getAppToken',
  '/web/init.lua/ac.ap.ap/getApPermit',
]);

const RUIJIE_MUTATION_RE =
  /(set|add|del|delete|remove|modify|update|edit|save|write|config|reboot|reset|restart|shutdown|exec|webdo|agenttowebconfig|shell|cmd|cli|upgrade|upload|import|export|restore|backup|clear)/i;

/**
 * Validasi request Ruijie OpenAPI (Mode Lokal RG-SC6705-SP & Mode Cloud):
 * - Lokal: hanya allowlist endpoint get* read-only & getAppToken; blokir webdo/agentToWebConfig/set/add/del/config.
 * - Cloud: POST hanya untuk `/service/api/oauth20/client/access_token`, selain itu wajib GET.
 */
export function assertReadOnlyRuijieRequest({ mode = 'local', method = 'GET', reqPath = '' } = {}) {
  const cleanPath = String(reqPath || '').split('?')[0];
  const m = String(method || 'GET').trim().toUpperCase();

  if (mode === 'local') {
    assertReadOnlyHttp({ method: m, reqPath: cleanPath, allowPost: true, device: 'Ruijie Local OpenAPI' });
    if (RUIJIE_LOCAL_EXACT_ALLOWLIST.has(cleanPath)) return true;
    if (
      /^\/web\/init\.lua\/[a-z0-9_.]+\/get[A-Za-z0-9_]+$/.test(cleanPath) &&
      !RUIJIE_MUTATION_RE.test(cleanPath)
    ) {
      return true;
    }
    throw violation('Ruijie Local OpenAPI', `Endpoint "${cleanPath}" tidak termasuk allowlist read-only`);
  }

  // Mode Cloud OpenAPI
  const isOAuthToken = cleanPath.endsWith('/service/api/oauth20/client/access_token');
  assertReadOnlyHttp({ method: m, reqPath: cleanPath, allowPost: isOAuthToken, device: 'Ruijie Cloud OpenAPI' });
  if (!isOAuthToken && RUIJIE_MUTATION_RE.test(cleanPath)) {
    throw violation('Ruijie Cloud OpenAPI', `Endpoint "${cleanPath}" mengandung operasi non-read-only`);
  }
  return true;
}
