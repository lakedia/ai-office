// Skill NetAdmin: Sophos Firewall Professional (SFOS XML API)
// Inspeksi menyeluruh read-only: konektivitas API, interface, gateway WAN/failover,
// SD-WAN backup, NAT Dual-WAN, eksposur WAN/ACL, firewall policy & shadowing,
// VPN (IPsec & SSL), static routing, DNS & sertifikat.
import { httpReq, tagBlocks, tagText, worstStatus, xmlEscape } from '../../lib/net.mjs';
import { assertReadOnlyHttp, assertReadOnlySophosXml } from '../../lib/readonly-guard.mjs';

const isErrorBlock = (b) => /<Status\s+code=/i.test(b) || /No\. of records Zero/i.test(b);

function isPublicIpv4(ip) {
  const m = String(ip || '').trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b, c, d] = m.slice(1).map(Number);
  if ([a, b, c, d].some((n) => n > 255)) return false;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a >= 224) return false;
  return true;
}

async function querySophos({ host, port, user, pass, insecure, entities, timeoutMs = 15000 }) {
  const getXml = entities.map((e) => `<${e}/>`).join('');
  const reqXml = `<Request><Login><Username>${xmlEscape(user)}</Username><Password>${xmlEscape(pass)}</Password></Login><Get>${getXml}</Get></Request>`;
  assertReadOnlySophosXml(reqXml);
  assertReadOnlyHttp({ method: 'POST', reqPath: '/webconsole/APIController', allowPost: true, device: 'Sophos XML API' });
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

export function analyzeFirewallRules(xml) {
  const rules = tagBlocks(xml, 'FirewallRule').filter((r) => !isErrorBlock(r));
  let active = 0;
  let disabled = 0;
  let permissiveAny = 0;
  let noLogging = 0;
  const broadZoneRules = [];
  const shadowedRules = [];
  const seenWanAnySources = new Map();

  for (const r of rules) {
    const status = (tagText(r, 'Status') || 'Enable').toLowerCase();
    const isEnabled = status === 'enable' || status === 'enabled' || status === 'on';
    if (!isEnabled) {
      disabled++;
      continue;
    }
    active++;

    const name = tagText(r, 'Name') || 'Unnamed';
    const action = (tagText(r, 'Action') || '').toLowerCase();
    const logTraffic = (tagText(r, 'LogTraffic') || '').toLowerCase();
    if (logTraffic === 'disable' || logTraffic === 'disabled' || logTraffic === 'off') noLogging++;

    // Deteksi rule Accept yang terlalu terbuka (Source/Destination/Service Any)
    const srcZones = tagText(r, 'SourceZones') || '';
    const dstZones = tagText(r, 'DestinationZones') || '';
    const hasAnySrcZone = !srcZones || /<Zone>\s*Any\s*<\/Zone>/i.test(srcZones);
    const hasAnyDstZone = !dstZones || /<Zone>\s*Any\s*<\/Zone>/i.test(dstZones);
    const hasAnySrc = !/<SourceNetworks>/i.test(r) || /<Network>\s*Any\s*<\/Network>/i.test(r);
    const hasAnyDst = !/<DestinationNetworks>/i.test(r) || /<Network>\s*Any\s*<\/Network>/i.test(r);
    const hasAnySvc = !/<Services>/i.test(r) || /<Service>\s*Any\s*<\/Service>/i.test(r);

    if (action === 'accept' && hasAnySrc && hasAnyDst && hasAnySvc && (/WAN/i.test(srcZones) || /Any/i.test(dstZones))) {
      permissiveAny++;
    }

    if (action === 'accept' && hasAnySrcZone && hasAnyDstZone) {
      broadZoneRules.push(name);
    }

    // Deteksi shadowing: rule atas WAN(Any) dengan SourceNetwork sama menutup rule di bawahnya
    if (action === 'accept' && /WAN/i.test(dstZones) && hasAnyDst && hasAnySvc && !hasAnySrc) {
      const srcBlock = tagText(r, 'SourceNetworks') || '';
      const srcNets = tagBlocks(srcBlock, 'Network').map((n) => n.trim()).filter(Boolean);
      for (const net of srcNets) {
        const key = net.toLowerCase();
        if (seenWanAnySources.has(key)) {
          shadowedRules.push(`${name} tertutup ${seenWanAnySources.get(key)} (${net})`);
        } else {
          seenWanAnySources.set(key, name);
        }
      }
    }
  }

  return {
    total: rules.length,
    active,
    disabled,
    permissiveAny,
    noLogging,
    broadZoneRules,
    shadowedRules,
  };
}

export function analyzeInterfaces(xml) {
  // Hanya ambil blok <Interface> definisi port asli (punya <Hardware> atau <NetworkZone>),
  // bukan tag referensi <Interface>Port2</Interface> di dalam Gateway/NATRule.
  const ifaces = tagBlocks(xml, 'Interface').filter(
    (b) => !isErrorBlock(b) && (/<Hardware>/i.test(b) || /<NetworkZone>/i.test(b))
  );
  let assignedTotal = 0;
  let assignedActive = 0;
  let spareDisabled = 0;
  let wanCount = 0;
  let lanCount = 0;
  const downNames = [];

  for (const b of ifaces) {
    const name = tagText(b, 'Name') || tagText(b, 'Hardware') || 'unknown';
    const st = (tagText(b, 'Status') || '').toLowerCase();
    const zoneRaw = (tagText(b, 'NetworkZone') || '').trim();
    const zone = zoneRaw.toUpperCase();
    const isUnassigned = !zone || zone === 'NONE' || zone === 'UNASSIGNED';
    const isDown =
      st === 'disabled' ||
      st === 'down' ||
      st.includes('unplugged') ||
      st.includes('disconnected');

    if (isUnassigned) {
      if (isDown) spareDisabled++;
      continue;
    }

    assignedTotal++;
    if (zone === 'WAN') wanCount++;
    if (zone === 'LAN') lanCount++;

    if (isDown) {
      downNames.push(name);
    } else {
      assignedActive++;
    }
  }

  return {
    total: ifaces.length,
    assignedTotal,
    active: assignedActive,
    disabled: downNames.length,
    downNames,
    spareDisabled,
    wanCount,
    lanCount,
  };
}

export function analyzeGateways(xml) {
  const gwConf = tagText(xml, 'GatewayConfiguration') || xml;
  const timeoutRaw = tagText(gwConf, 'GatewayFailoverTimeout');
  const failoverTimeout = timeoutRaw !== null && /^\d+$/.test(timeoutRaw) ? Number(timeoutRaw) : null;

  const gws = tagBlocks(gwConf, 'Gateway').filter((g) => !isErrorBlock(g) && /<Name>/i.test(g));
  let down = 0;
  let activeCount = 0;
  const selfPingGateways = [];

  for (const g of gws) {
    const name = tagText(g, 'Name') || 'Gateway';
    const gwIp = (tagText(g, 'IPAddress') || '').trim();
    const type = (tagText(g, 'Type') || '').toLowerCase();
    const st = (tagText(g, 'GatewayStatus') || tagText(g, 'Status') || '').toLowerCase();
    if (st === 'down' || st === 'inactive' || st === 'dead') down++;
    if (type === 'active') activeCount++;

    // Cek FailOverRules: apakah hanya ping IP next-hop gateway sendiri (tidak cek internet publik)?
    const failRulesXml = tagText(g, 'FailOverRules') || '';
    const rules = tagBlocks(failRulesXml, 'Rule');
    const probeIps = rules.map((r) => (tagText(r, 'IPAddress') || '').trim()).filter(Boolean);
    if (gwIp && (probeIps.length === 0 || probeIps.every((ip) => ip === gwIp))) {
      selfPingGateways.push(name);
    }
  }

  return {
    total: gws.length,
    up: Math.max(0, gws.length - down),
    down,
    activeCount,
    failoverTimeout,
    selfPingGateways,
  };
}

export function analyzeSdWan(xml) {
  const routes = tagBlocks(xml, 'SDWANPolicyRoute').filter((r) => !isErrorBlock(r) && /<Name>/i.test(r));
  let active = 0;
  const noBackupRoutes = [];

  for (const r of routes) {
    const st = (tagText(r, 'Status') || '1').toLowerCase();
    const isEnabled = st === '1' || st === 'enable' || st === 'enabled' || st === 'on';
    if (!isEnabled) continue;
    active++;

    const name = tagText(r, 'Name') || 'SD-WAN';
    const primary = (tagText(r, 'Gateway') || '').trim();
    const backup = (tagText(r, 'BackupGateway') || '').trim();
    const linkSel = (tagText(r, 'LinkSelection') || '').toLowerCase();
    if (primary && !backup && (!linkSel || linkSel === 'selectgateways')) {
      noBackupRoutes.push(`${name} (${primary})`);
    }
  }

  return { total: routes.length, active, noBackupRoutes };
}

export function analyzeNatRules(xml) {
  const nats = tagBlocks(xml, 'NATRule').filter((n) => !isErrorBlock(n) && /<Name>/i.test(n));
  let active = 0;
  const pinnedSnatRules = [];

  for (const n of nats) {
    const st = (tagText(n, 'Status') || 'Enable').toLowerCase();
    const isEnabled = st === 'enable' || st === 'enabled' || st === 'on';
    if (!isEnabled) continue;
    active++;

    const name = tagText(n, 'Name') || 'NAT';
    const tSrc = (tagText(n, 'TranslatedSource') || '').trim();
    const tDst = (tagText(n, 'TranslatedDestination') || 'Original').trim();
    const outIf = (tagText(n, 'OutboundInterfaces') || '').trim();
    const isStaticIpSrc = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(tSrc);
    const isAnyOut = !outIf || /Any/i.test(outIf);

    if (isStaticIpSrc && isAnyOut && /^Original$/i.test(tDst)) {
      pinnedSnatRules.push(name);
    }
  }

  return { total: nats.length, active, pinnedSnatRules };
}

export function analyzeWanExposure(xml) {
  const zones = tagBlocks(xml, 'Zone').filter((z) => !isErrorBlock(z));
  const wanServices = [];

  for (const z of zones) {
    const name = (tagText(z, 'Name') || '').toUpperCase();
    const type = (tagText(z, 'Type') || '').toUpperCase();
    if (name !== 'WAN' && type !== 'WAN') continue;
    const access = tagText(z, 'ApplianceAccess') || z;
    for (const svc of ['HTTPS', 'SSH', 'SNMP']) {
      if (/^enable$/i.test(tagText(access, svc) || '')) {
        if (!wanServices.includes(svc)) wanServices.push(svc);
      }
    }
  }

  const acls = tagBlocks(xml, 'LocalServiceACL').filter((a) => !isErrorBlock(a) && /<RuleName>/i.test(a));
  const exposedAcls = [];
  for (const a of acls) {
    const action = (tagText(a, 'Action') || '').toLowerCase();
    if (action !== 'accept') continue;
    const ruleName = tagText(a, 'RuleName') || 'ACL';
    const srcZone = (tagText(a, 'SourceZone') || '').trim().toUpperCase();
    if (srcZone !== 'ANY' && srcZone !== 'WAN') continue;

    const svcBlock = tagText(a, 'Services') || a;
    const svcs = tagBlocks(svcBlock, 'Service')
      .map((s) => s.trim().toUpperCase())
      .filter((s) => ['HTTPS', 'SSH', 'SNMP'].includes(s));
    if (!svcs.length) continue;

    const hostsBlock = tagText(a, 'Hosts') || '';
    const hosts = tagBlocks(hostsBlock, 'Host').map((h) => h.trim()).filter(Boolean);
    exposedAcls.push(`${ruleName} (${svcs.join('/')} via ${srcZone}: ${hosts.slice(0, 2).join(', ') || 'Any'})`);
  }

  return { wanServices, exposedAcls };
}

export function analyzeRoutes(xml) {
  const routes = tagBlocks(xml, 'UnicastRoute').filter((r) => !isErrorBlock(r) && /<DestinationIP>/i.test(r));
  const anomalousRoutes = [];

  for (const r of routes) {
    const dest = (tagText(r, 'DestinationIP') || '').trim();
    const mask = (tagText(r, 'Netmask') || '').trim();
    const gw = (tagText(r, 'Gateway') || '').trim();
    const iface = (tagText(r, 'Interface') || '-').trim();
    if (!gw && isPublicIpv4(dest)) {
      anomalousRoutes.push(`${dest}/${mask || '?'} (${iface}, tanpa gateway)`);
    }
  }

  return { total: routes.length, anomalousRoutes };
}

export function analyzeVpn(xml) {
  const ipsec = [
    ...tagBlocks(xml, 'VPNIPSecConnection'),
    ...tagBlocks(xml, 'IPSecConnection'),
  ].filter((c) => !isErrorBlock(c) && (/<Name>/i.test(c) || /<ConnectionType>/i.test(c)));
  const ssl = [
    ...tagBlocks(xml, 'VPNSSLTunnelAccess'),
    ...tagBlocks(xml, 'SSLVPNPolicy'),
  ].filter((s) => !isErrorBlock(s) && /<Name>/i.test(s)).length;

  let ipsecInactive = 0;
  for (const c of ipsec) {
    const act = (tagText(c, 'ActionOnVPN') || tagText(c, 'Status') || '').toLowerCase();
    if (act === 'disable' || act === 'disabled' || act === 'inactive') ipsecInactive++;
  }
  return {
    ipsecTotal: ipsec.length,
    ipsecActive: Math.max(0, ipsec.length - ipsecInactive),
    ipsecInactive,
    sslPolicies: ssl,
  };
}

export const sophosProSkill = {
  id: 'sophos-pro',
  agen: 'netadmin',
  nama: 'Sophos Professional',
  perangkat: 'Sophos',
  deskripsi:
    'Audit menyeluruh Sophos Firewall (XML API): interface, Dual-WAN failover & SD-WAN, NAT, eksposur WAN/ACL, firewall policy & shadowing, VPN, routing & sertifikat',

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

      // Batch 2: Extended security, SD-WAN, Zone/ACL exposure, VPN, routing, DNS & certificates
      let extXml = '';
      let extOk = false;
      try {
        const ext = await querySophos({
          host,
          port,
          user,
          pass,
          insecure,
          entities: [
            'SDWANPolicyRoute',
            'Zone',
            'LocalServiceACL',
            'VPNIPSecConnection',
            'SSLVPNPolicy',
            'UnicastRoute',
            'DNS',
            'Certificate',
          ],
          timeoutMs: 15000,
        });
        extXml = ext.body || '';
        extOk = /Authentication Successful/i.test(tagText(extXml, 'status') || '');
      } catch {
        extOk = false;
      }

      const ifaces = analyzeInterfaces(xml);
      const gws = analyzeGateways(xml);
      const fw = analyzeFirewallRules(xml);
      const nats = analyzeNatRules(xml);
      const sdwan = extOk ? analyzeSdWan(extXml) : null;
      const wanExp = extOk ? analyzeWanExposure(extXml) : null;
      const routes = extOk ? analyzeRoutes(extXml) : null;
      const vpn = extOk ? analyzeVpn(extXml) : null;
      const certCount = extOk
        ? tagBlocks(extXml, 'Certificate').filter((c) => !isErrorBlock(c) && /<Name>/i.test(c)).length
        : null;
      const dnsConfigured = extOk ? /<DNS/i.test(extXml) : null;

      const checks = [];
      const mendesak = [];
      const menunggu = [];
      const rekomendasi = [];
      let skor = 100;

      // 1. API Latency (batch 4 entitas SFOS XML API normalnya 1.5–5 detik)
      const latencyWarnMs = Number(process.env.SOPHOS_LATENCY_WARN_MS || 8000);
      if (latency > latencyWarnMs) {
        skor -= 10;
        checks.push({ area: 'API & Respons', status: 'warn', ringkas: `Latensi tinggi (${latency} ms > ${latencyWarnMs} ms)` });
        menunggu.push(`Pantau latensi WebAdmin/API Sophos (${latency} ms)`);
      } else {
        checks.push({ area: 'API & Respons', status: 'ok', ringkas: `XML API sehat (${latency} ms)` });
      }

      // 2. WAN Gateway & Failover Readiness
      if (gws.down > 0) {
        skor -= 35;
        checks.push({ area: 'Gateway WAN', status: 'error', ringkas: `${gws.down}/${gws.total} gateway DOWN` });
        mendesak.push(`Sophos: ${gws.down} dari ${gws.total} gateway WAN berstatus Down`);
        rekomendasi.push('Tanggulangi WAN Sophos: cek link ISP, verifikasi failover gateway & log firewall (NetAdmin)');
      } else {
        checks.push({ area: 'Gateway WAN', status: 'ok', ringkas: `${gws.up}/${gws.total} gateway aktif` });
      }

      if (gws.total >= 2) {
        const failoverIssues = [];
        if (gws.selfPingGateways.length > 0) {
          failoverIssues.push(`healthcheck masih ping gateway ISP (${gws.selfPingGateways.join(', ')})`);
          rekomendasi.push('Ubah Failover Rule kedua WAN Sophos agar ping target internet publik (1.1.1.1 OR 8.8.8.8) (NetAdmin)');
        }
        if (gws.failoverTimeout !== null && gws.failoverTimeout > 30) {
          failoverIssues.push(`timeout failover ${gws.failoverTimeout}s (>30s)`);
          menunggu.push(`Turunkan GatewayFailoverTimeout Sophos dari ${gws.failoverTimeout}s ke 10–15s`);
        }
        if (sdwan && sdwan.noBackupRoutes.length > 0) {
          failoverIssues.push(`SD-WAN tanpa BackupGateway: ${sdwan.noBackupRoutes.join(', ')}`);
          rekomendasi.push(`Isi BackupGateway pada SD-WAN route Sophos (${sdwan.noBackupRoutes.join(', ')}) (NetAdmin)`);
        }
        if (nats.pinnedSnatRules.length > 0) {
          failoverIssues.push(`NAT hardcode IP statis tanpa filter WAN: ${nats.pinnedSnatRules.join(', ')}`);
          rekomendasi.push(`Ubah NAT ${nats.pinnedSnatRules.join(', ')} ke MASQ (atau batasi OutboundInterface) agar tahan failover Dual-WAN (NetAdmin)`);
        }

        if (failoverIssues.length > 0) {
          skor -= 15;
          checks.push({
            area: 'Dual-WAN Failover & SD-WAN',
            status: 'warn',
            ringkas: failoverIssues.join('; '),
          });
          menunggu.push(`Perbaiki kesiapan failover Dual-WAN Sophos (${failoverIssues.length} temuan)`);
        } else {
          checks.push({
            area: 'Dual-WAN Failover & SD-WAN',
            status: 'ok',
            ringkas: `Healthcheck eksternal OK, timeout ${gws.failoverTimeout ?? '-'}s, SD-WAN & NAT siap failover`,
          });
        }
      }

      // 3. Interface & Port (bedakan port produksi berzona vs port fisik cadangan/unassigned)
      const spareInfo = ifaces.spareDisabled > 0 ? `, ${ifaces.spareDisabled} port cadangan` : '';
      if (ifaces.disabled > 0) {
        skor -= 10;
        const daftarDown = ifaces.downNames.slice(0, 4).join(', ');
        checks.push({
          area: 'Interface',
          status: 'warn',
          ringkas: `${ifaces.active}/${ifaces.assignedTotal} aktif (${ifaces.disabled} down: ${daftarDown}; ${ifaces.wanCount} WAN${spareInfo})`,
        });
        menunggu.push(`Periksa interface Sophos nonaktif/down: ${daftarDown}`);
        rekomendasi.push(`Cek fisik/link interface Sophos yang down (${daftarDown}) (NetAdmin)`);
      } else {
        checks.push({
          area: 'Interface',
          status: 'ok',
          ringkas: `${ifaces.active}/${ifaces.assignedTotal} terpakai aktif (${ifaces.wanCount} WAN, ${ifaces.lanCount} LAN${spareInfo})`,
        });
      }

      // 4. Eksposur Manajemen di WAN (Zone WAN & LocalServiceACL)
      if (wanExp) {
        const expParts = [];
        if (wanExp.wanServices.length > 0) expParts.push(`Zone WAN buka ${wanExp.wanServices.join('/')}`);
        if (wanExp.exposedAcls.length > 0) expParts.push(`ACL: ${wanExp.exposedAcls.join('; ')}`);

        if (expParts.length > 0) {
          skor -= 15;
          checks.push({
            area: 'Keamanan Akses WAN',
            status: 'warn',
            ringkas: expParts.join(' · '),
          });
          mendesak.push(`Sophos: layanan manajemen terekspos di WAN (${expParts[0]})`);
          rekomendasi.push('Matikan SNMP di Zone WAN & hapus/persempit LocalServiceACL Allow GUI dari WAN di Sophos (NetAdmin)');
        } else {
          checks.push({
            area: 'Keamanan Akses WAN',
            status: 'ok',
            ringkas: 'HTTPS, SSH & SNMP tertutup di Zone WAN',
          });
        }
      }

      // 5. Firewall Policy Security Audit (Any-Any, Shadowing, Broad Zone, Logging)
      const fwIssues = [];
      if (fw.permissiveAny > 0) fwIssues.push(`${fw.permissiveAny} rule Any-Any permisif`);
      if (fw.shadowedRules.length > 0) fwIssues.push(`${fw.shadowedRules.length} rule shadowed (${fw.shadowedRules.slice(0, 2).join('; ')})`);
      if (fw.broadZoneRules.length > 0) fwIssues.push(`${fw.broadZoneRules.length} rule zone Any->Any (${fw.broadZoneRules.slice(0, 3).join(', ')})`);
      if (fw.noLogging > 0) fwIssues.push(`${fw.noLogging} tanpa logging`);

      if (fw.permissiveAny > 0) {
        skor -= 15;
        checks.push({ area: 'Audit Firewall Policy', status: 'warn', ringkas: `${fw.active}/${fw.total} aktif: ${fwIssues.join('; ')}` });
        menunggu.push(`Perketat ${fw.permissiveAny} firewall rule Any-Any di Sophos (prinsip least-privilege)`);
        rekomendasi.push(`Audit keamanan Sophos: persempit ${fw.permissiveAny} rule Accept Any-Any & aktifkan IPS/logging (NetAdmin)`);
      } else if (fw.shadowedRules.length > 0 || fw.broadZoneRules.length > 0) {
        skor -= 10;
        checks.push({ area: 'Audit Firewall Policy', status: 'warn', ringkas: `${fw.active}/${fw.total} aktif, ${nats.total} NAT: ${fwIssues.join('; ')}` });
        menunggu.push(`Rapikan firewall rule Sophos yang shadowed/terlalu lebar (${fw.shadowedRules.length} shadowed, ${fw.broadZoneRules.length} Any->Any)`);
        rekomendasi.push('Perbaiki urutan firewall rule Sophos yang ter-shadow & persempit rule zone Any->Any (NetAdmin)');
      } else if (fw.noLogging > 0) {
        skor -= 5;
        checks.push({
          area: 'Audit Firewall Policy',
          status: 'warn',
          ringkas: `${fw.active}/${fw.total} rule aktif (${fw.noLogging} tanpa logging), ${nats.total} NAT`,
        });
        menunggu.push(`Aktifkan LogTraffic pada ${fw.noLogging} firewall rule Sophos agar jejak insiden lengkap`);
      } else {
        checks.push({
          area: 'Audit Firewall Policy',
          status: 'ok',
          ringkas: `${fw.active}/${fw.total} rule aktif (logging OK, tanpa shadowing), ${nats.total} NAT`,
        });
      }

      // 6. VPN, Routing, Certs (Extended)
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

        if (routes && routes.anomalousRoutes.length > 0) {
          skor -= 5;
          checks.push({
            area: 'Routing, DNS & Cert',
            status: 'warn',
            ringkas: `Anomali static route publik tanpa gateway: ${routes.anomalousRoutes.join(', ')} (${routes.total} route, ${certCount} cert)`,
          });
          menunggu.push(`Verifikasi static route Sophos: ${routes.anomalousRoutes.join(', ')}`);
        } else {
          checks.push({
            area: 'Routing, DNS & Cert',
            status: 'ok',
            ringkas: `${routes?.total ?? 0} static route, ${certCount} sertifikat, DNS ${dnsConfigured ? 'terkonfigurasi' : 'default'}`,
          });
        }
      } else {
        checks.push({
          area: 'Audit Lanjutan (VPN/Route)',
          status: 'info',
          ringkas: 'Sebagian entitas lanjutan tidak tersedia pada profil API saat ini',
        });
      }

      skor = Math.max(0, Math.min(100, skor));
      const status = worstStatus(checks.map((c) => (c.status === 'info' ? 'ok' : c.status)));
      const warnCount = checks.filter((c) => c.status === 'warn').length;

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
              ? `Perlu perhatian: skor ${skor}/100 (${warnCount} temuan audit, ${ifaces.active}/${ifaces.assignedTotal} iface, ${latency} ms)`
              : `Sehat (skor ${skor}/100: ${ifaces.active}/${ifaces.assignedTotal} iface, ${gws.up} GW, ${fw.active} rule, ${nats.total} NAT, ${latency} ms)`,
        detail: `XML API OK (${latency} ms) · Interface ${ifaces.active}/${ifaces.assignedTotal} terpakai (${ifaces.spareDisabled} cadangan) · Gateway ${gws.up}/${gws.total} · Firewall ${fw.active}/${fw.total} (${fw.permissiveAny} Any-Any, ${fw.shadowedRules.length} shadow) · NAT ${nats.total}${vpn ? ` · IPsec ${vpn.ipsecActive}/${vpn.ipsecTotal}` : ''}.`,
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
