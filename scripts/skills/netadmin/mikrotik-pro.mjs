// Skill NetAdmin: MikroTik RouterOS Professional (REST API v7+)
// Inspeksi menyeluruh read-only: resource (CPU/RAM/HDD/uptime), health (suhu/voltase),
// interface & flapping, routing & default GW, firewall & hardening IP services,
// DHCP leases, VPN/PPP/WireGuard, serta scan log error/brute-force.
import { httpReq, safeJson, worstStatus } from '../../lib/net.mjs';

const INSECURE_SERVICES = new Set(['telnet', 'ftp', 'www', 'api']);

async function restGet({ proto, host, port, reqPath, auth, insecure, timeoutMs = 8000 }) {
  const t0 = Date.now();
  const res = await httpReq({
    proto,
    host,
    port,
    reqPath,
    method: 'GET',
    headers: { Authorization: auth, Accept: 'application/json' },
    insecure,
    timeoutMs,
  });
  return {
    statusCode: res.statusCode,
    latency: Date.now() - t0,
    data: res.statusCode === 200 ? safeJson(res.body, null) : null,
    raw: res.body,
  };
}

export const mikrotikProSkill = {
  id: 'mikrotik-pro',
  agen: 'netadmin',
  nama: 'MikroTik Professional',
  perangkat: 'MikroTik',
  deskripsi: 'Audit menyeluruh MikroTik RouterOS (REST API): CPU/RAM/HDD, suhu, interface, routing, firewall/services, DHCP, VPN & log keamanan',

  async run() {
    const host = process.env.MIKROTIK_HOST?.trim();
    const port = Number(process.env.MIKROTIK_PORT || 443);
    const proto = (process.env.MIKROTIK_PROTO || 'https').trim().toLowerCase();
    const user = process.env.MIKROTIK_USER?.trim();
    const pass = process.env.MIKROTIK_PASS?.trim();
    const insecure = process.env.MIKROTIK_INSECURE_TLS !== '0';

    if (!host || !user || !pass) {
      return {
        id: this.id,
        nama: this.nama,
        perangkat: this.perangkat,
        status: 'unconfigured',
        skor: null,
        latency: null,
        ringkas: 'Belum dikonfigurasi di .env',
        detail: 'Isi MIKROTIK_HOST, MIKROTIK_USER, dan MIKROTIK_PASS di file .env untuk mengaktifkan audit MikroTik Professional.',
        checks: [{ area: 'Konfigurasi', status: 'info', ringkas: 'Kredensial REST API belum diisi di .env' }],
        menunggu: ['Isi IP, username & password MikroTik di file .env'],
        mendesak: [],
        rekomendasi: ['Isi kredensial read-only MikroTik di .env dan aktifkan www-ssl/REST API di RouterOS (NetAdmin)'],
        angka: [],
      };
    }

    const auth = `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}`;
    const req = (reqPath) => restGet({ proto, host, port, reqPath, auth, insecure });

    try {
      // 1. Probe utama: /rest/system/resource
      const resRes = await req('/rest/system/resource');
      const latency = resRes.latency;

      if (resRes.statusCode === 401 || resRes.statusCode === 403) {
        return {
          id: this.id,
          nama: this.nama,
          perangkat: this.perangkat,
          status: 'warn',
          skor: 35,
          latency,
          ringkas: `Auth/izin ditolak (HTTP ${resRes.statusCode}, ${latency} ms)`,
          detail: `MikroTik merespons HTTP ${resRes.statusCode} (${latency} ms). Periksa username/password atau policy read+rest-api.`,
          checks: [
            { area: 'Konektivitas REST API', status: 'ok', ringkas: `Merespons HTTP ${resRes.statusCode} (${latency} ms)` },
            { area: 'Autentikasi', status: 'warn', ringkas: 'Kredensial atau hak akses rest-api ditolak' },
          ],
          menunggu: ['Periksa kredensial & hak akses rest-api/read untuk akun monitoring MikroTik'],
          mendesak: [`Auth MikroTik gagal (HTTP ${resRes.statusCode})`],
          rekomendasi: ['Pastikan user monitoring MikroTik memiliki policy read & rest-api/api di RouterOS (NetAdmin)'],
          angka: [{ label: 'MikroTik', nilai: 'Auth Gagal' }],
        };
      }

      if (resRes.statusCode !== 200 || !resRes.data) {
        return {
          id: this.id,
          nama: this.nama,
          perangkat: this.perangkat,
          status: 'warn',
          skor: 40,
          latency,
          ringkas: `Merespons HTTP ${resRes.statusCode} (${latency} ms), REST API belum siap`,
          detail: `MikroTik terjangkau (${latency} ms), tetapi endpoint /rest/system/resource mengembalikan HTTP ${resRes.statusCode}.`,
          checks: [{ area: 'REST API', status: 'warn', ringkas: `HTTP ${resRes.statusCode} — pastikan RouterOS v7+ & www-ssl aktif` }],
          menunggu: ['Aktifkan layanan www-ssl (RouterOS v7+) atau sesuaikan MIKROTIK_PROTO/MIKROTIK_PORT di .env'],
          mendesak: [],
          rekomendasi: ['Aktifkan RouterOS REST API (www-ssl) dan batasi akses hanya dari IP monitoring (NetAdmin)'],
          angka: [{ label: 'MikroTik', nilai: `HTTP ${resRes.statusCode}` }],
        };
      }

      // 2. Kueri paralel seluruh modul profesional (best-effort per endpoint)
      const [idRes, healthRes, ifaceRes, routeRes, fwRes, natRes, svcRes, dhcpRes, pppRes, wgRes, logRes] =
        await Promise.allSettled([
          req('/rest/system/identity'),
          req('/rest/system/health'),
          req('/rest/interface'),
          req('/rest/ip/route'),
          req('/rest/ip/firewall/filter'),
          req('/rest/ip/firewall/nat'),
          req('/rest/ip/service'),
          req('/rest/ip/dhcp-server/lease'),
          req('/rest/ppp/active'),
          req('/rest/interface/wireguard'),
          req('/rest/log'),
        ]);

      const pick = (r) => (r.status === 'fulfilled' && r.value.statusCode === 200 ? r.value.data : null);
      const info = resRes.data;
      const identity = pick(idRes)?.name || info['board-name'] || 'MikroTik';
      const health = pick(healthRes);
      const ifaces = pick(ifaceRes);
      const routes = pick(routeRes);
      const fwRules = pick(fwRes);
      const natRules = pick(natRes);
      const services = pick(svcRes);
      const leases = pick(dhcpRes);
      const pppActive = pick(pppRes);
      const wireguard = pick(wgRes);
      const logs = pick(logRes);

      const checks = [];
      const mendesak = [];
      const menunggu = [];
      const rekomendasi = [];
      let skor = 100;

      // A. System Resource (CPU, RAM, Storage, Uptime)
      const cpu = Number(info['cpu-load'] ?? NaN);
      const freeMem = Number(info['free-memory'] ?? 0);
      const totMem = Number(info['total-memory'] ?? 0);
      const memPct = totMem > 0 ? Math.round(((totMem - freeMem) / totMem) * 100) : null;
      const freeHdd = Number(info['free-hdd-space'] ?? 0);
      const totHdd = Number(info['total-hdd-space'] ?? 0);
      const hddPct = totHdd > 0 ? Math.round(((totHdd - freeHdd) / totHdd) * 100) : null;
      const uptime = info.uptime || '-';
      const version = info.version || 'RouterOS';

      const cpuCrit = !Number.isNaN(cpu) && cpu >= 90;
      const cpuWarn = !Number.isNaN(cpu) && cpu >= 75;
      const memCrit = memPct !== null && memPct >= 90;
      const memWarn = memPct !== null && memPct >= 80;
      const hddWarn = hddPct !== null && hddPct >= 85;

      if (cpuCrit || memCrit) {
        skor -= 30;
        checks.push({
          area: 'Resource & Beban',
          status: 'error',
          ringkas: `${identity} (${version}): CPU ${cpu}%, RAM ${memPct ?? '-'}%, Disk ${hddPct ?? '-'}%, uptime ${uptime}`,
        });
        mendesak.push(`MikroTik ${identity} beban kritis (CPU ${cpu}%, RAM ${memPct ?? '-'}%)`);
        rekomendasi.push('Segera audit Torch trafik, queue & koneksi aktif di MikroTik karena CPU/RAM kritis (NetAdmin)');
      } else if (cpuWarn || memWarn || hddWarn) {
        skor -= 15;
        checks.push({
          area: 'Resource & Beban',
          status: 'warn',
          ringkas: `${identity} (${version}): CPU ${cpu}%, RAM ${memPct ?? '-'}%, Disk ${hddPct ?? '-'}%, uptime ${uptime}`,
        });
        menunggu.push(`Pantau utilisasi MikroTik ${identity} (CPU ${cpu}%, RAM ${memPct ?? '-'}%, Disk ${hddPct ?? '-'}%)`);
        rekomendasi.push('Evaluasi beban queue/firewall & bersihkan file log/backup lama di storage MikroTik (NetAdmin)');
      } else {
        checks.push({
          area: 'Resource & Beban',
          status: 'ok',
          ringkas: `${identity} (${version}): CPU ${Number.isNaN(cpu) ? '-' : `${cpu}%`}, RAM ${memPct ?? '-'}%, Disk ${hddPct ?? '-'}%, uptime ${uptime}`,
        });
      }

      // B. Hardware Health (Suhu & Voltase)
      if (Array.isArray(health) && health.length > 0) {
        const tempItem = health.find((h) => /temp/i.test(h.name || ''));
        const voltItem = health.find((h) => /volt/i.test(h.name || ''));
        const temp = tempItem ? Number(tempItem.value) : null;
        if (temp !== null && !Number.isNaN(temp) && temp >= 65) {
          skor -= 15;
          checks.push({ area: 'Hardware Health', status: 'warn', ringkas: `Suhu tinggi ${temp}°C${voltItem ? `, ${voltItem.value}V` : ''}` });
          mendesak.push(`Suhu perangkat MikroTik tinggi (${temp}°C)`);
          rekomendasi.push('Periksa pendinginan/fan rak server karena suhu MikroTik melebihi ambang 65°C (NetAdmin)');
        } else {
          checks.push({
            area: 'Hardware Health',
            status: 'ok',
            ringkas: `${temp !== null ? `Suhu ${temp}°C` : 'Sensor OK'}${voltItem ? `, ${voltItem.value}V` : ''}`,
          });
        }
      }

      // C. Interface & Link Stability
      if (Array.isArray(ifaces)) {
        const enabled = ifaces.filter((i) => i.disabled !== 'true' && i.disabled !== true);
        const running = enabled.filter((i) => i.running === 'true' || i.running === true);
        const downEnabled = enabled.length - running.length;
        const flapping = enabled.filter((i) => Number(i['link-downs'] ?? 0) >= 20);
        if (flapping.length > 0) {
          skor -= 10;
          checks.push({
            area: 'Interface & Link',
            status: 'warn',
            ringkas: `${running.length}/${enabled.length} running (${downEnabled} link down, ${flapping.length} port flapping)`,
          });
          menunggu.push(`Cek kabel/SFP pada ${flapping.length} port MikroTik dengan link-downs tinggi`);
          rekomendasi.push('Inspeksi fisik kabel/SFP & speed duplex pada port MikroTik yang sering flapping (NetAdmin)');
        } else if (downEnabled > 0) {
          checks.push({
            area: 'Interface & Link',
            status: 'ok',
            ringkas: `${running.length}/${enabled.length} port enabled aktif (${downEnabled} port standby/unplugged)`,
          });
        } else {
          checks.push({ area: 'Interface & Link', status: 'ok', ringkas: `${running.length}/${enabled.length} port aktif, stabil` });
        }
      }

      // D. Routing & Default Gateway
      if (Array.isArray(routes)) {
        const activeRoutes = routes.filter((r) => r.active === 'true' || r.active === true);
        const hasDefaultGw = activeRoutes.some((r) => r['dst-address'] === '0.0.0.0/0');
        if (!hasDefaultGw) {
          skor -= 20;
          checks.push({ area: 'Routing', status: 'error', ringkas: `${activeRoutes.length}/${routes.length} route aktif — TIDAK ADA default gateway 0.0.0.0/0` });
          mendesak.push('MikroTik tidak memiliki default route 0.0.0.0/0 aktif');
          rekomendasi.push('Periksa routing table & gateway uplink MikroTik karena default route 0.0.0.0/0 tidak aktif (NetAdmin)');
        } else {
          checks.push({ area: 'Routing', status: 'ok', ringkas: `${activeRoutes.length}/${routes.length} route aktif (default GW OK)` });
        }
      }

      // E. Firewall & Hardening Service
      const openInsecure = Array.isArray(services)
        ? services
            .filter((s) => s.disabled !== 'true' && s.disabled !== true && INSECURE_SERVICES.has(String(s.name || '').toLowerCase()))
            .map((s) => s.name)
        : [];
      const fwCount = Array.isArray(fwRules) ? fwRules.length : 0;
      const natCount = Array.isArray(natRules) ? natRules.length : 0;
      const hasInputDrop =
        Array.isArray(fwRules) &&
        fwRules.some(
          (r) =>
            (r.disabled !== 'true' && r.disabled !== true) &&
            r.chain === 'input' &&
            (r.action === 'drop' || r.action === 'reject')
        );

      if (openInsecure.length > 0 || (Array.isArray(fwRules) && !hasInputDrop)) {
        skor -= 15;
        const notes = [];
        if (openInsecure.length) notes.push(`service rawan aktif: ${openInsecure.join(', ')}`);
        if (Array.isArray(fwRules) && !hasInputDrop) notes.push('belum ada rule drop chain input');
        checks.push({ area: 'Firewall & Hardening', status: 'warn', ringkas: `${fwCount} filter, ${natCount} NAT · ${notes.join('; ')}` });
        menunggu.push(`Hardening MikroTik: ${notes.join(' & ')}`);
        rekomendasi.push(`Hardening MikroTik: nonaktifkan service tak terenkripsi (${openInsecure.join(', ') || 'telnet/ftp/www'}) & pastikan firewall input drop aktif (NetAdmin)`);
      } else {
        checks.push({ area: 'Firewall & Hardening', status: 'ok', ringkas: `${fwCount} filter (input drop OK), ${natCount} NAT, service terenkripsi` });
      }

      // F. DHCP & VPN
      const boundLeases = Array.isArray(leases) ? leases.filter((l) => l.status === 'bound').length : null;
      const pppCount = Array.isArray(pppActive) ? pppActive.length : 0;
      const wgCount = Array.isArray(wireguard) ? wireguard.length : 0;
      checks.push({
        area: 'DHCP & VPN',
        status: 'ok',
        ringkas: `${boundLeases !== null ? `${boundLeases} DHCP bound` : 'DHCP N/A'}, ${pppCount} PPP aktif, ${wgCount} WireGuard`,
      });

      // G. Security & Error Log Scan
      if (Array.isArray(logs) && logs.length > 0) {
        const recent = logs.slice(-80);
        const loginFails = recent.filter((l) => /login failure|failed login|authentication failed/i.test(l.message || '')).length;
        const critLogs = recent.filter((l) => /critical|error/i.test(l.topics || '')).length;
        if (loginFails >= 5) {
          skor -= 15;
          checks.push({ area: 'Audit Log Keamanan', status: 'warn', ringkas: `${loginFails} percobaan login gagal & ${critLogs} error pada 80 log terakhir` });
          mendesak.push(`MikroTik: terdeteksi ${loginFails} percobaan login gagal terbaru`);
          rekomendasi.push('Audit potensi brute-force di MikroTik: batasi IP manajemen via Address List & nonaktifkan akses publik SSH/Winbox (NetAdmin)');
        } else if (critLogs > 0) {
          skor -= 5;
          checks.push({ area: 'Audit Log Keamanan', status: 'warn', ringkas: `${critLogs} log error/critical terbaru (${loginFails} login gagal)` });
          menunggu.push(`Tinjau ${critLogs} entri log error/critical terbaru di MikroTik`);
        } else {
          checks.push({ area: 'Audit Log Keamanan', status: 'ok', ringkas: `80 log terakhir bersih (${loginFails} login gagal)` });
        }
      }

      skor = Math.max(0, Math.min(100, skor));
      const status = worstStatus(checks.map((c) => (c.status === 'info' ? 'ok' : c.status)));

      return {
        id: this.id,
        nama: this.nama,
        perangkat: this.perangkat,
        status,
        skor,
        latency,
        ringkas:
          status === 'error'
            ? `Gangguan/beban kritis (skor ${skor}/100, CPU ${cpu}%, RAM ${memPct ?? '-'}%)`
            : status === 'warn'
              ? `Perlu hardening/cek (skor ${skor}/100, CPU ${cpu}%, RAM ${memPct ?? '-'}%, ${latency} ms)`
              : `Sehat (skor ${skor}/100: CPU ${Number.isNaN(cpu) ? '-' : `${cpu}%`}, RAM ${memPct ?? '-'}%, ${latency} ms)`,
        detail: `${identity} (${version}, uptime ${uptime}) · CPU ${Number.isNaN(cpu) ? '-' : `${cpu}%`} · RAM ${memPct ?? '-'}% · Disk ${hddPct ?? '-'}% · ${fwCount} FW/${natCount} NAT · ${latency} ms.`,
        checks,
        menunggu,
        mendesak,
        rekomendasi,
        angka: [{ label: 'MikroTik', nilai: `${skor}/100` }],
      };
    } catch (err) {
      const code = err?.code || err?.message || 'ERROR';
      return {
        id: this.id,
        nama: this.nama,
        perangkat: this.perangkat,
        status: 'error',
        skor: 0,
        latency: null,
        ringkas: `Offline/gagal (${code})`,
        detail: `Gagal menghubungi MikroTik (${code}). Periksa IP, port (${port}), protokol (${proto}), atau rute jaringan.`,
        checks: [{ area: 'Konektivitas', status: 'error', ringkas: `Gagal terhubung (${code})` }],
        menunggu: ['Pastikan konektivitas LAN/VPN dan layanan REST API MikroTik aktif'],
        mendesak: [`MikroTik tidak terjangkau (${code})`],
        rekomendasi: [`Verifikasi konektivitas LAN/VPN dan status service www-ssl/http pada MikroTik (${code}) (NetAdmin)`],
        angka: [{ label: 'MikroTik', nilai: 'Offline' }],
      };
    }
  },
};
