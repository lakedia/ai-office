// Skill NetAdmin: Sophos Firewall Professional (SFOS XML API)
// Inspeksi menyeluruh read-only: konektivitas API, interface, gateway WAN/failover,
// audit keamanan firewall rule, NAT, VPN (IPsec & SSL), static routing, DNS & sertifikat.
import { countTags, httpReq, tagBlocks, tagText, worstStatus, xmlEscape } from '../../lib/net.mjs';

async function querySophos({ host, port, user, pass, insecure, entities, timeoutMs = 10000 }) {
  const getXml = entities.map((e) => `<${e}/>`).join('');
  const reqXml = `<Request><Login><Username>${xmlEscape(user)}</Username><Password>${xmlEscape(pass)}</Password></Login><Get>${getXml}</Get></Request>`;
  const t0 = Date.now();
  const res = await httpReq({
    proto: 'https',
    host,
    port,
    reqPath: '/webconsole/APIController',
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: `reqxml=${encodeURIComponent(reqXml)}`,
    insecure,
    timeoutMs,
  });
  return { ...res, latency: Date.now() - t0 };
}

function analyzeFirewallRules(xml) {
  const rules = tagBlocks(xml, 'FirewallRule');
  let active = 0;
  let disabled = 0;
  let permissiveAny = 0;
  let noLogging = 0;

  for (const r of rules) {
    const status = (tagText(r, 'Status') || 'Enable').toLowerCase();
    const isEnabled = status === 'enable' || status === 'enabled' || status === 'on';
    if (!isEnabled) {
      disabled++;
      continue;
    }
    active++;

    const action = (tagText(r, 'Action') || '').toLowerCase();
    const logTraffic = (tagText(r, 'LogTraffic') || '').toLowerCase();
    if (logTraffic === 'disable' || logTraffic === 'disabled' || logTraffic === 'off') noLogging++;

    // Deteksi rule Accept yang terlalu terbuka (Source/Destination/Service Any)
    const srcZones = tagText(r, 'SourceZones') || '';
    const dstZones = tagText(r, 'DestinationZones') || '';
    const hasAnySrc = !/<SourceNetworks>/i.test(r) || /<Network>\s*Any\s*<\/Network>/i.test(r);
    const hasAnyDst = !/<DestinationNetworks>/i.test(r) || /<Network>\s*Any\s*<\/Network>/i.test(r);
    const hasAnySvc = !/<Services>/i.test(r) || /<Service>\s*Any\s*<\/Service>/i.test(r);
    if (action === 'accept' && hasAnySrc && hasAnyDst && hasAnySvc && (/WAN/i.test(srcZones) || /Any/i.test(dstZones))) {
      permissiveAny++;
    }
  }

  return { total: rules.length, active, disabled, permissiveAny, noLogging };
}

function analyzeInterfaces(xml) {
  const ifaces = tagBlocks(xml, 'Interface');
  let disabled = 0;
  let wanCount = 0;
  for (const b of ifaces) {
    const st = (tagText(b, 'Status') || '').toLowerCase();
    const zone = (tagText(b, 'NetworkZone') || '').toUpperCase();
    if (st === 'disabled' || st === 'down') disabled++;
    if (zone === 'WAN') wanCount++;
  }
  return { total: ifaces.length, active: Math.max(0, ifaces.length - disabled), disabled, wanCount };
}

function analyzeGateways(xml) {
  const gws = tagBlocks(xml, 'Gateway');
  let down = 0;
  for (const g of gws) {
    const st = (tagText(g, 'GatewayStatus') || tagText(g, 'Status') || '').toLowerCase();
    if (st === 'down' || st === 'inactive' || st === 'dead') down++;
  }
  return { total: gws.length, up: Math.max(0, gws.length - down), down };
}

function analyzeVpn(xml) {
  const ipsec = tagBlocks(xml, 'IPSecConnection');
  const ssl = tagBlocks(xml, 'VPNSSLTunnelAccess').length + tagBlocks(xml, 'SSLVPNPolicy').length;
  let ipsecInactive = 0;
  for (const c of ipsec) {
    const act = (tagText(c, 'ActionOnVPN') || tagText(c, 'Status') || '').toLowerCase();
    if (act === 'disable' || act === 'disabled' || act === 'inactive') ipsecInactive++;
  }
  return { ipsecTotal: ipsec.length, ipsecActive: Math.max(0, ipsec.length - ipsecInactive), ipsecInactive, sslPolicies: ssl };
}

export const sophosProSkill = {
  id: 'sophos-pro',
  agen: 'netadmin',
  nama: 'Sophos Professional',
  perangkat: 'Sophos',
  deskripsi: 'Audit menyeluruh Sophos Firewall (XML API): interface, WAN gateway, firewall policy, NAT, VPN, routing & sertifikat',

  async run() {
    const host = process.env.SOPHOS_HOST?.trim();
    const port = Number(process.env.SOPHOS_PORT || 4444);
    const user = process.env.SOPHOS_USER?.trim();
    const pass = process.env.SOPHOS_PASS?.trim();
    const insecure = process.env.SOPHOS_INSECURE_TLS !== '0';

    if (!host || !user || !pass) {
      return {
        id: this.id,
        nama: this.nama,
        perangkat: this.perangkat,
        status: 'unconfigured',
        skor: null,
        latency: null,
        ringkas: 'Belum dikonfigurasi di .env',
        detail: 'Isi SOPHOS_HOST, SOPHOS_USER, dan SOPHOS_PASS di file .env untuk mengaktifkan audit Sophos Professional.',
        checks: [{ area: 'Konfigurasi', status: 'info', ringkas: 'Kredensial XML API belum diisi di .env' }],
        menunggu: ['Lengkapi konfigurasi Sophos (SOPHOS_HOST/USER/PASS) di file .env'],
        mendesak: [],
        rekomendasi: ['Lengkapi kredensial read-only Sophos di .env agar audit Sophos Professional berjalan (NetAdmin)'],
        angka: [],
      };
    }

    try {
      // Batch 1: Core firewall health & auth validation
      const core = await querySophos({
        host,
        port,
        user,
        pass,
        insecure,
        entities: ['Interface', 'GatewayConfiguration', 'FirewallRule', 'NATRule'],
      });
      const latency = core.latency;
      const xml = core.body || '';
      const loginStatus = tagText(xml, 'status') || '';
      const statusMatch = xml.match(/<Status[^>]*code="([^"]+)"[^>]*>([^<]*)<\/Status>/i);
      const apiCode = statusMatch?.[1] ?? '';
      const apiMsg = (statusMatch?.[2] ?? '').trim();

      if (!/Authentication Successful/i.test(loginStatus)) {
        const alasan = apiMsg || loginStatus || `HTTP ${core.statusCode}`;
        const isPerm = /not permitted|allowed|API|Access/i.test(alasan) || apiCode === '529';
        return {
          id: this.id,
          nama: this.nama,
          perangkat: this.perangkat,
          status: 'warn',
          skor: 35,
          latency,
          ringkas: `API ditolak (${latency} ms): ${alasan.slice(0, 48)}`,
          detail: `Sophos merespons HTTP ${core.statusCode} (${latency} ms), namun XML API menolak permintaan: ${alasan}.`,
          checks: [
            { area: 'Konektivitas HTTPS', status: 'ok', ringkas: `Merespons HTTP ${core.statusCode} (${latency} ms)` },
            { area: 'Otorisasi XML API', status: 'warn', ringkas: `Ditolak (${apiCode || 'API'}): ${alasan}` },
          ],
          menunggu: [
            isPerm
              ? 'Aktifkan XML API Sophos & masukkan IP mesin monitoring di Backup & firmware > API'
              : 'Verifikasi username/password & profil read-only akun monitoring Sophos',
          ],
          mendesak: [`API Sophos ditolak: ${alasan.slice(0, 55)}`],
          rekomendasi: [
            'Aktifkan XML API Configuration + Allowed IP & hak read-only akun monitoring di Sophos (NetAdmin)',
          ],
          angka: [{ label: 'Sophos', nilai: 'API Ditolak' }],
        };
      }

      // Batch 2: Extended security, VPN, routing, DNS & certificates (best-effort agar versi SFOS beda tetap aman)
      let extXml = '';
      let extOk = false;
      try {
        const ext = await querySophos({
          host,
          port,
          user,
          pass,
          insecure,
          entities: ['IPSecConnection', 'SSLVPNPolicy', 'UnicastRoute', 'DNS', 'Certificate'],
          timeoutMs: 10000,
        });
        extXml = ext.body || '';
        extOk = /Authentication Successful/i.test(tagText(extXml, 'status') || '');
      } catch {
        extOk = false;
      }

      const ifaces = analyzeInterfaces(xml);
      const gws = analyzeGateways(xml);
      const fw = analyzeFirewallRules(xml);
      const natCount = countTags(xml, 'NATRule');
      const vpn = extOk ? analyzeVpn(extXml) : null;
      const routeCount = extOk ? countTags(extXml, 'UnicastRoute') : null;
      const certCount = extOk ? countTags(extXml, 'Certificate') : null;
      const dnsConfigured = extOk ? /<DNS/i.test(extXml) : null;

      const checks = [];
      const mendesak = [];
      const menunggu = [];
      const rekomendasi = [];
      let skor = 100;

      // 1. API Latency
      if (latency > 1500) {
        skor -= 10;
        checks.push({ area: 'API & Respons', status: 'warn', ringkas: `Latensi tinggi (${latency} ms)` });
        menunggu.push(`Pantau latensi WebAdmin/API Sophos (${latency} ms)`);
      } else {
        checks.push({ area: 'API & Respons', status: 'ok', ringkas: `XML API sehat (${latency} ms)` });
      }

      // 2. WAN Gateway & Failover
      if (gws.down > 0) {
        skor -= 35;
        checks.push({ area: 'Gateway WAN', status: 'error', ringkas: `${gws.down}/${gws.total} gateway DOWN` });
        mendesak.push(`Sophos: ${gws.down} dari ${gws.total} gateway WAN berstatus Down`);
        rekomendasi.push('Tanggulangi WAN Sophos: cek link ISP, verifikasi failover gateway & log firewall (NetAdmin)');
      } else {
        checks.push({ area: 'Gateway WAN', status: 'ok', ringkas: `${gws.up}/${gws.total} gateway aktif` });
      }

      // 3. Interface & Port
      if (ifaces.disabled > 0) {
        skor -= 5;
        checks.push({ area: 'Interface', status: 'warn', ringkas: `${ifaces.active}/${ifaces.total} aktif (${ifaces.disabled} nonaktif, ${ifaces.wanCount} WAN)` });
        menunggu.push(`Audit ${ifaces.disabled} interface nonaktif di Sophos untuk memastikan memang sengaja dimatikan`);
      } else {
        checks.push({ area: 'Interface', status: 'ok', ringkas: `${ifaces.active}/${ifaces.total} aktif (${ifaces.wanCount} WAN)` });
      }

      // 4. Firewall Policy Security Audit
      if (fw.permissiveAny > 0) {
        skor -= 15;
        checks.push({
          area: 'Audit Firewall Policy',
          status: 'warn',
          ringkas: `${fw.active}/${fw.total} aktif, ditemukan ${fw.permissiveAny} rule Any-Any permisif`,
        });
        menunggu.push(`Perketat ${fw.permissiveAny} firewall rule Any-Any di Sophos (prinsip least-privilege)`);
        rekomendasi.push(`Audit keamanan Sophos: persempit ${fw.permissiveAny} rule Accept Any-Any & aktifkan IPS/logging (NetAdmin)`);
      } else if (fw.noLogging > 0) {
        skor -= 5;
        checks.push({
          area: 'Audit Firewall Policy',
          status: 'warn',
          ringkas: `${fw.active}/${fw.total} rule aktif (${fw.noLogging} tanpa logging), ${natCount} NAT`,
        });
        menunggu.push(`Aktifkan LogTraffic pada ${fw.noLogging} firewall rule Sophos agar jejak insiden lengkap`);
      } else {
        checks.push({
          area: 'Audit Firewall Policy',
          status: 'ok',
          ringkas: `${fw.active}/${fw.total} rule aktif (logging OK), ${natCount} NAT`,
        });
      }

      // 5. VPN, Routing, Certs (Extended)
      if (extOk && vpn) {
        if (vpn.ipsecInactive > 0) {
          skor -= 10;
          checks.push({
            area: 'VPN (IPsec & SSL)',
            status: 'warn',
            ringkas: `IPsec ${vpn.ipsecActive}/${vpn.ipsecTotal} aktif (${vpn.ipsecInactive} nonaktif), ${vpn.sslPolicies} SSL policy`,
          });
          menunggu.push(`Cek ${vpn.ipsecInactive} tunnel IPsec Sophos yang tidak aktif`);
        } else {
          checks.push({
            area: 'VPN (IPsec & SSL)',
            status: 'ok',
            ringkas: `IPsec ${vpn.ipsecActive}/${vpn.ipsecTotal} aktif, ${vpn.sslPolicies} SSL policy`,
          });
        }
        checks.push({
          area: 'Routing, DNS & Cert',
          status: 'ok',
          ringkas: `${routeCount} static route, ${certCount} sertifikat, DNS ${dnsConfigured ? 'terkonfigurasi' : 'default'}`,
        });
      } else {
        checks.push({
          area: 'Audit Lanjutan (VPN/Route)',
          status: 'info',
          ringkas: 'Sebagian entitas lanjutan tidak tersedia pada profil API saat ini',
        });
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
            ? `${gws.down} gateway DOWN (skor ${skor}/100, ${latency} ms)`
            : status === 'warn'
              ? `Perlu perhatian: skor ${skor}/100 (${ifaces.active}/${ifaces.total} iface, ${fw.active} rule, ${latency} ms)`
              : `Sehat (skor ${skor}/100: ${ifaces.active} iface, ${gws.up} GW, ${fw.active} rule, ${natCount} NAT, ${latency} ms)`,
        detail: `XML API OK (${latency} ms) · Interface ${ifaces.active}/${ifaces.total} · Gateway ${gws.up}/${gws.total} · Firewall ${fw.active}/${fw.total} (${fw.permissiveAny} Any-Any) · NAT ${natCount}${vpn ? ` · IPsec ${vpn.ipsecActive}/${vpn.ipsecTotal}` : ''}.`,
        checks,
        menunggu,
        mendesak,
        rekomendasi,
        angka: [{ label: 'Sophos', nilai: `${skor}/100` }],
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
        detail: `Tidak dapat menghubungi Sophos XML API (${code}). Periksa jalur LAN/VPN dan port manajemen.`,
        checks: [{ area: 'Konektivitas HTTPS', status: 'error', ringkas: `Gagal terhubung (${code})` }],
        menunggu: ['Pastikan koneksi LAN/VPN menuju segmen manajemen Sophos aktif'],
        mendesak: [`Sophos tidak terjangkau (${code})`],
        rekomendasi: [`Periksa rute jaringan/VPN dan layanan WebAdmin Sophos karena koneksi gagal (${code}) (NetAdmin)`],
        angka: [{ label: 'Sophos', nilai: 'Offline' }],
      };
    }
  },
};
