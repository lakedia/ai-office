// Skill NetAdmin: Core Switch Dell EMC OS10 Professional (SSH Read-Only Audit)
// Inspeksi menyeluruh read-only lewat SSH: konektivitas & banner SSHv2, versi & uptime OS10,
// hardware health (PSU, Fan, suhu NPU/ambient), interface & SVI VLAN, routing & default GW,
// audit Spanning Tree (STP Root Bridge per VLAN), serta deteksi LLDP neighbors.
import { spawn } from 'node:child_process';
import { tcpProbe, worstStatus } from '../../lib/net.mjs';
import { assertReadOnlyCliCommand } from '../../lib/readonly-guard.mjs';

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

export function parseOs10Version(text = '') {
  const osVersion = text.match(/OS Version:\s*([^\r\n]+)/i)?.[1]?.trim() || null;
  const buildTime = text.match(/Build Time:\s*([^\r\n]+)/i)?.[1]?.trim() || null;
  const buildYear = buildTime ? Number(buildTime.match(/^(\d{4})/)?.[1] || NaN) : null;
  const systemType = text.match(/System Type:\s*([^\r\n]+)/i)?.[1]?.trim() || null;
  const uptime = text.match(/Up Time:\s*([^\r\n]+)/i)?.[1]?.trim() || null;

  let uptimeDays = null;
  if (uptime) {
    const dMatch = uptime.match(/(\d+)\s+day/i);
    const wMatch = uptime.match(/(\d+)\s+week/i);
    uptimeDays = (wMatch ? Number(wMatch[1]) * 7 : 0) + (dMatch ? Number(dMatch[1]) : 0);
  }

  return { osVersion, buildTime, buildYear: Number.isNaN(buildYear) ? null : buildYear, systemType, uptime, uptimeDays };
}

export function parseOs10System(text = '') {
  const psuSection = text.split(/--\s*Power Supplies\s*--/i)[1]?.split(/--\s*Fan Status\s*--/i)[0] || '';
  const fanSection = text.split(/--\s*Fan Status\s*--/i)[1] || '';

  const psus = [];
  for (const line of psuSection.split(/\r?\n/)) {
    const m = line.match(/^\s*(\d+)\s+(up|down|fail|absent|unknown)\s+\S+/i);
    if (m) psus.push({ id: m[1], status: m[2].toLowerCase() });
  }

  const fans = [];
  for (const line of fanSection.split(/\r?\n/)) {
    const m = line.match(/^\s*(\d+)\s+(up|down|fail|absent|unknown)\s+\S+/i);
    if (m) fans.push({ id: m[1], status: m[2].toLowerCase() });
  }

  return {
    psuTotal: psus.length,
    psuUp: psus.filter((p) => p.status === 'up').length,
    psuDown: psus.filter((p) => p.status !== 'up').map((p) => p.id),
    fanTotal: fans.length,
    fanUp: fans.filter((f) => f.status === 'up').length,
    fanDown: fans.filter((f) => f.status !== 'up').map((f) => f.id),
  };
}

export function parseOs10Environment(text = '') {
  const sensors = [];
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*\d+\s+\d+\s+(.+?temp sensor)\s+(\d+)/i);
    if (m) sensors.push({ name: m[1].trim(), temp: Number(m[2]) });
  }
  const unitTemp = text.match(/^\s*1\s+up\s+(\d+)\s*$/m)?.[1];
  const maxTemp = sensors.length
    ? Math.max(...sensors.map((s) => s.temp))
    : unitTemp
      ? Number(unitTemp)
      : null;
  const npuSensor = sensors.find((s) => /NPU temp/i.test(s.name));
  return {
    sensors,
    maxTemp,
    npuTemp: npuSensor ? npuSensor.temp : maxTemp,
  };
}

export function parseOs10Routes(text = '') {
  let defaultGw = null;
  let staticCount = 0;
  let connectedCount = 0;
  const squattedConnected = [];

  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*(\*?S|C|B|O)\s+(\d{1,3}(?:\.\d{1,3}){3}\/\d+)\s+via\s+(\S+)\s+(\S+)/);
    if (!m) continue;
    const [, code, prefix, gw, iface] = m;
    if (code.includes('S')) staticCount++;
    if (code === 'C') {
      connectedCount++;
      const netIp = prefix.split('/')[0];
      if (isPublicIpv4(netIp)) squattedConnected.push(`${prefix} (${iface})`);
    }
    if (prefix === '0.0.0.0/0') {
      defaultGw = `${gw} (${iface})`;
    }
  }

  return {
    total: staticCount + connectedCount,
    staticCount,
    connectedCount,
    defaultGw,
    squattedConnected,
  };
}

export function parseOs10Interfaces(text = '') {
  let physTotal = 0;
  let physUp = 0;
  let vlanTotal = 0;
  let vlanUp = 0;
  const downVlans = [];
  const downPortChannels = [];

  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*(Ethernet|Vlan|Port-channel)\s+(\S+)\s+(\S+)\s+(YES|NO)\s+\S+\s+(up|admin down|down)\s+(up|down)/i);
    if (!m) continue;
    const [, type, id, ip, , adminSt, protoSt] = m;
    const isUp = adminSt.toLowerCase() === 'up' && protoSt.toLowerCase() === 'up';
    if (/^Ethernet$/i.test(type)) {
      physTotal++;
      if (isUp) physUp++;
    } else if (/^Vlan$/i.test(type)) {
      vlanTotal++;
      if (isUp) vlanUp++;
      else if (ip !== 'unassigned' && adminSt.toLowerCase() === 'up') downVlans.push(`Vlan ${id} (${ip})`);
    } else if (/^Port-channel$/i.test(type)) {
      if (!isUp && adminSt.toLowerCase() === 'up') downPortChannels.push(`Po${id}`);
    }
  }

  return { physTotal, physUp, vlanTotal, vlanUp, downVlans, downPortChannels };
}

export function parseOs10Stp(text = '') {
  const blocks = text.split(/\r?\n(?=VLAN\s+\d+)/);
  let totalVlans = 0;
  let rootCount = 0;
  const nonRootVlans = [];

  for (const b of blocks) {
    const vm = b.match(/^VLAN\s+(\d+)/);
    if (!vm) continue;
    totalVlans++;
    if (/We are the root/i.test(b)) {
      rootCount++;
    } else {
      const rm = b.match(/Root ID\s+Priority\s+(\d+),\s+Address\s+([0-9a-f.]+)/i);
      const portMatch = b.match(/^(\S+)\s+Root\s+/m);
      nonRootVlans.push(
        `VLAN ${vm[1]} (Root ${rm?.[2] || '?'}, Prio ${rm?.[1] || '?'}${portMatch ? ` via ${portMatch[1]}` : ''})`
      );
    }
  }

  return { totalVlans, rootCount, nonRootVlans };
}

export function parseOs10Lldp(text = '') {
  const neighbors = [];
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*(ethernet\S+|port-channel\S+)\s+(Not Advertised|\S+)\s+(.+?)\s+([0-9a-f:]{17})\s*$/i);
    if (m) {
      neighbors.push({ localPort: m[1], remoteHost: m[2].trim(), remotePort: m[3].trim(), remoteMac: m[4] });
    }
  }
  return neighbors;
}

function runOs10SshCommands({ host, port, user, pass, commands, timeoutMs = 35000 }) {
  for (const cmd of commands) {
    assertReadOnlyCliCommand(cmd, 'Core Switch Dell OS10');
  }
  return new Promise((resolve, reject) => {
    const cmdList = commands.map((c) => `"${c.replace(/"/g, '\\"')}"`).join(' ');
    const expectScript = [
      'set timeout 18',
      'log_user 1',
      'set host $env(CS_HOST)',
      'set port $env(CS_PORT)',
      'set user $env(CS_USER)',
      'set pass $env(CS_PASS)',
      'spawn ssh -p $port -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=8 $user@$host',
      'expect {',
      '  -re "(?i)password:" {',
      '    send "$pass\\r"',
      '    expect {',
      '      -re "(?i)permission denied|authentication failed|password:" {',
      '        puts "\\n--- AUTH_FAILED ---"',
      '        exit 3',
      '      }',
      '      -re {[A-Za-z0-9._-]+#} {',
      '        send "terminal length 0\\r"',
      '        expect -re {[A-Za-z0-9._-]+#}',
      `        foreach cmd [list ${cmdList}] {`,
      '          puts "\\n===== CMD: $cmd ====="',
      '          send "$cmd\\r"',
      '          expect -re {[A-Za-z0-9._-]+#}',
      '        }',
      '        send "exit\\r"',
      '        expect eof',
      '      }',
      '    }',
      '  }',
      '  timeout {',
      '    puts "\\n--- TIMEOUT ---"',
      '    exit 2',
      '  }',
      '  eof {',
      '    puts "\\n--- EOF ---"',
      '    exit 4',
      '  }',
      '}',
    ].join('\n');

    const child = spawn('expect', ['-c', expectScript], {
      env: { ...process.env, CS_HOST: host, CS_PORT: String(port), CS_USER: user, CS_PASS: pass },
    });

    let stdout = '';
    let stderr = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGKILL');
        reject(Object.assign(new Error('ETIMEDOUT'), { code: 'ETIMEDOUT' }));
      }
    }, timeoutMs);

    child.stdout.on('data', (d) => {
      stdout += d.toString('utf8');
    });
    child.stderr.on('data', (d) => {
      stderr += d.toString('utf8');
    });
    child.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code === 3 || /AUTH_FAILED/.test(stdout)) {
        reject(Object.assign(new Error('SSH authentication failed'), { code: 'AUTH_FAILED', isAuthError: true }));
        return;
      }
      if (code !== 0 && !stdout.includes('===== CMD:')) {
        reject(Object.assign(new Error(stderr.trim() || `SSH exit ${code}`), { code: code === 2 ? 'ETIMEDOUT' : 'SSH_ERROR' }));
        return;
      }
      const sections = {};
      const parts = stdout.split(/===== CMD: ([^\n]+) =====/);
      for (let i = 1; i < parts.length; i += 2) {
        sections[parts[i].trim()] = (parts[i + 1] || '').replace(/\r/g, '');
      }
      const hostname = stdout.match(/\n([A-Za-z0-9._-]+)#/)?.[1] || null;
      resolve({ hostname, sections });
    });
  });
}

export const coreswitchProSkill = {
  id: 'coreswitch-pro',
  agen: 'netadmin',
  nama: 'Core Switch Professional',
  perangkat: 'Core Switch',
  deskripsi:
    'Audit menyeluruh Core Switch Dell EMC OS10 (SSH read-only): PSU/Fan/suhu, firmware & uptime, interface/SVI VLAN, routing, STP Root Bridge & LLDP',

  async run() {
    const host = process.env.CORESWITCH_HOST?.trim();
    const port = Number(process.env.CORESWITCH_PORT || 22);
    const user = process.env.CORESWITCH_USER?.trim();
    const pass = process.env.CORESWITCH_PASS?.trim();

    if (!host || !user || !pass) {
      return {
        id: this.id,
        nama: this.nama,
        perangkat: this.perangkat,
        status: 'unconfigured',
        skor: null,
        latency: null,
        ringkas: 'Belum dikonfigurasi di .env',
        detail: 'Isi CORESWITCH_HOST, CORESWITCH_USER, dan CORESWITCH_PASS di file .env untuk mengaktifkan audit Core Switch Dell OS10.',
        checks: [{ area: 'Konfigurasi', status: 'info', ringkas: 'Kredensial SSH Core Switch belum diisi di .env' }],
        menunggu: ['Isi IP, username & password Core Switch di file .env'],
        mendesak: [],
        rekomendasi: ['Isi kredensial read-only Core Switch (CORESWITCH_HOST/USER/PASS) di .env agar audit L3 & STP berjalan (NetAdmin)'],
        angka: [],
      };
    }

    try {
      // 1. TCP & SSH Banner Probe
      const probe = await tcpProbe(host, port, 5000);
      const latency = probe.latency;
      const banner = probe.banner || '';
      const isSsh1 = /^SSH-1\./i.test(banner);

      // 2. Kueri CLI read-only Dell OS10 via SSH
      const { hostname, sections } = await runOs10SshCommands({
        host,
        port,
        user,
        pass,
        commands: [
          'show version',
          'show system',
          'show environment',
          'show ip route',
          'show ip interface brief',
          'show spanning-tree brief',
          'show lldp neighbors',
        ],
      });

      const ver = parseOs10Version(sections['show version']);
      const sys = parseOs10System(sections['show system']);
      const env = parseOs10Environment(sections['show environment']);
      const rt = parseOs10Routes(sections['show ip route']);
      const ifc = parseOs10Interfaces(sections['show ip interface brief']);
      const stp = parseOs10Stp(sections['show spanning-tree brief']);
      const lldp = parseOs10Lldp(sections['show lldp neighbors']);

      const swName = hostname || ver.systemType || 'Core Switch';
      const checks = [];
      const mendesak = [];
      const menunggu = [];
      const rekomendasi = [];
      let skor = 100;

      // A. SSH & Protokol
      if (isSsh1) {
        skor -= 15;
        checks.push({ area: 'Konektivitas SSH', status: 'warn', ringkas: `SSHv1 tidak aman (${banner}, ${latency} ms)` });
        mendesak.push('Core Switch masih mengizinkan SSHv1');
      } else {
        checks.push({ area: 'Konektivitas SSH', status: 'ok', ringkas: `SSHv2 sehat (${latency} ms${banner ? `, ${banner}` : ''})` });
      }

      // B. Firmware & Uptime
      const nowYear = new Date().getFullYear();
      const fwOld = ver.buildYear !== null && nowYear - ver.buildYear >= 3;
      const recentReboot = ver.uptimeDays !== null && ver.uptimeDays < 7;
      if (fwOld || recentReboot) {
        skor -= fwOld ? 10 : 5;
        const notes = [];
        if (fwOld) notes.push(`firmware lama OS10 ${ver.osVersion} (${ver.buildYear})`);
        if (recentReboot) notes.push(`uptime baru ${ver.uptime}`);
        checks.push({
          area: 'System & Firmware',
          status: 'warn',
          ringkas: `${swName} (${ver.systemType || 'Dell OS10'}): ${notes.join('; ')}`,
        });
        if (recentReboot) menunggu.push(`Verifikasi penyebab reboot Core Switch ${swName} (uptime ${ver.uptime})`);
        if (fwOld) rekomendasi.push(`Rencanakan upgrade firmware Dell OS10 ${ver.osVersion} (${ver.buildYear}) di maintenance window setelah backup (NetAdmin)`);
      } else {
        checks.push({
          area: 'System & Firmware',
          status: 'ok',
          ringkas: `${swName} (${ver.systemType || 'Dell OS10'} ${ver.osVersion || ''}), uptime ${ver.uptime || '-'}`,
        });
      }

      // C. Hardware Health (PSU, Fan, Suhu)
      const hwDown = sys.psuDown.length > 0 || sys.fanDown.length > 0;
      const tempCrit = env.maxTemp !== null && env.maxTemp >= 70;
      const tempWarn = env.maxTemp !== null && env.maxTemp >= 60;
      if (hwDown || tempCrit) {
        skor -= 30;
        const issues = [];
        if (sys.psuDown.length) issues.push(`PSU down: #${sys.psuDown.join(', #')}`);
        if (sys.fanDown.length) issues.push(`Fan down: #${sys.fanDown.join(', #')}`);
        if (tempCrit) issues.push(`suhu kritis ${env.maxTemp}°C`);
        checks.push({ area: 'Hardware Health', status: 'error', ringkas: issues.join('; ') });
        mendesak.push(`Core Switch ${swName} gangguan hardware (${issues.join('; ')})`);
        rekomendasi.push('Segera inspeksi fisik PSU, fan tray, dan pendinginan rak Core Switch (NetAdmin)');
      } else if (tempWarn) {
        skor -= 10;
        checks.push({
          area: 'Hardware Health',
          status: 'warn',
          ringkas: `PSU ${sys.psuUp}/${sys.psuTotal} up, Fan ${sys.fanUp}/${sys.fanTotal} up, suhu tinggi ${env.maxTemp}°C`,
        });
        menunggu.push(`Pantau suhu Core Switch ${swName} (${env.maxTemp}°C)`);
      } else {
        checks.push({
          area: 'Hardware Health',
          status: 'ok',
          ringkas: `PSU ${sys.psuUp}/${sys.psuTotal} up, Fan ${sys.fanUp}/${sys.fanTotal} up, suhu NPU ${env.npuTemp ?? '-'}°C`,
        });
      }

      // D. Interface & SVI VLAN
      if (ifc.downVlans.length > 0 || ifc.downPortChannels.length > 0) {
        skor -= 5;
        const notes = [];
        if (ifc.downVlans.length) notes.push(`SVI down: ${ifc.downVlans.join(', ')}`);
        if (ifc.downPortChannels.length) notes.push(`Port-channel down: ${ifc.downPortChannels.join(', ')}`);
        checks.push({
          area: 'Interface & VLAN',
          status: 'warn',
          ringkas: `${ifc.physUp}/${ifc.physTotal} port fisik up, ${ifc.vlanUp}/${ifc.vlanTotal} VLAN aktif · ${notes.join('; ')}`,
        });
        menunggu.push(`Periksa SVI/Port-channel down di Core Switch (${notes.join('; ')})`);
      } else {
        checks.push({
          area: 'Interface & VLAN',
          status: 'ok',
          ringkas: `${ifc.physUp}/${ifc.physTotal} port fisik up, ${ifc.vlanUp}/${ifc.vlanTotal} VLAN aktif`,
        });
      }

      // E. Routing & Default Gateway
      if (!rt.defaultGw) {
        skor -= 25;
        checks.push({ area: 'Routing L3', status: 'error', ringkas: `${rt.total} route (${rt.staticCount} static) — TIDAK ADA default route 0.0.0.0/0` });
        mendesak.push('Core Switch tidak memiliki default route 0.0.0.0/0');
        rekomendasi.push('Periksa default route 0.0.0.0/0 menuju Sophos (172.16.1.5) di Core Switch (NetAdmin)');
      } else if (rt.squattedConnected.length > 0) {
        skor -= 5;
        checks.push({
          area: 'Routing L3',
          status: 'warn',
          ringkas: `${rt.total} route (default GW ${rt.defaultGw}) · subnet publik internal: ${rt.squattedConnected.join(', ')}`,
        });
        menunggu.push(`Catat pemakaian prefix IP publik internal di Core Switch (${rt.squattedConnected.join(', ')})`);
      } else {
        checks.push({
          area: 'Routing L3',
          status: 'ok',
          ringkas: `${rt.total} route (${rt.staticCount} static, ${rt.connectedCount} connected), default GW ${rt.defaultGw}`,
        });
      }

      // F. Spanning Tree (STP Root Bridge)
      if (stp.nonRootVlans.length > 0) {
        skor -= 15;
        checks.push({
          area: 'Spanning Tree (STP)',
          status: 'warn',
          ringkas: `Root Bridge di ${stp.rootCount}/${stp.totalVlans} VLAN · BUKAN Root di: ${stp.nonRootVlans.slice(0, 3).join('; ')}`,
        });
        menunggu.push(`Core Switch bukan STP Root Bridge di ${stp.nonRootVlans.join(', ')}`);
        rekomendasi.push(`Set priority STP lebih rendah (mis. 4096) di Core Switch untuk ${stp.nonRootVlans.map((v) => v.split(' (')[0]).join(', ')} agar Root Bridge terpusat (NetAdmin)`);
      } else if (stp.totalVlans > 0) {
        checks.push({ area: 'Spanning Tree (STP)', status: 'ok', ringkas: `Core Switch menjadi Root Bridge di seluruh ${stp.totalVlans} VLAN` });
      }

      // G. LLDP Neighbors
      const namedNeighbors = lldp.map((n) => n.remoteHost).filter((h) => h && !/^Not Advertised$/i.test(h));
      checks.push({
        area: 'Topologi LLDP',
        status: 'ok',
        ringkas: `${lldp.length} neighbor terdeteksi${namedNeighbors.length ? ` (${namedNeighbors.slice(0, 5).join(', ')}${namedNeighbors.length > 5 ? ', …' : ''})` : ''}`,
      });

      skor = Math.max(0, Math.min(100, skor));
      const status = worstStatus(checks.map((c) => (c.status === 'info' ? 'ok' : c.status)));
      const warnCount = checks.filter((c) => c.status === 'warn' || c.status === 'error').length;

      return {
        id: this.id,
        nama: this.nama,
        perangkat: this.perangkat,
        status,
        skor,
        latency,
        ringkas:
          status === 'error'
            ? `Gangguan kritis (skor ${skor}/100, ${warnCount} temuan, ${latency} ms)`
            : status === 'warn'
              ? `Perlu perhatian: skor ${skor}/100 (${warnCount} temuan, PSU ${sys.psuUp}/${sys.psuTotal}, ${env.npuTemp ?? '-'}°C, ${latency} ms)`
              : `Sehat (skor ${skor}/100: PSU ${sys.psuUp}/${sys.psuTotal}, ${env.npuTemp ?? '-'}°C, ${ifc.physUp}/${ifc.physTotal} port, ${latency} ms)`,
        detail: `${swName} (${ver.systemType || 'OS10'} ${ver.osVersion || ''}, uptime ${ver.uptime || '-'}) · PSU ${sys.psuUp}/${sys.psuTotal} · Fan ${sys.fanUp}/${sys.fanTotal} · Suhu ${env.npuTemp ?? '-'}°C · ${ifc.physUp}/${ifc.physTotal} port · ${rt.total} route · ${lldp.length} LLDP · ${latency} ms.`,
        checks,
        menunggu,
        mendesak,
        rekomendasi,
        angka: [{ label: 'Core Switch', nilai: `${skor}/100` }],
      };
    } catch (err) {
      if (err?.isAuthError) {
        return {
          id: this.id,
          nama: this.nama,
          perangkat: this.perangkat,
          status: 'warn',
          skor: 35,
          latency: null,
          ringkas: 'Auth SSH ditolak',
          detail: `Core Switch (${host}:${port}) menolak login SSH. Periksa CORESWITCH_USER/CORESWITCH_PASS di .env.`,
          checks: [{ area: 'Autentikasi SSH', status: 'warn', ringkas: 'Login SSH ditolak oleh Core Switch' }],
          menunggu: ['Periksa username & password akun read-only Core Switch di .env'],
          mendesak: ['Auth SSH Core Switch gagal'],
          rekomendasi: ['Verifikasi kredensial SSH read-only Core Switch di .env (NetAdmin)'],
          angka: [{ label: 'Core Switch', nilai: 'Auth Gagal' }],
        };
      }
      const code = err?.code || err?.message || 'ERROR';
      return {
        id: this.id,
        nama: this.nama,
        perangkat: this.perangkat,
        status: 'error',
        skor: 0,
        latency: null,
        ringkas: `Offline/gagal (${code})`,
        detail: `Gagal terhubung SSH ke Core Switch ${host}:${port} (${code}).`,
        checks: [{ area: 'Konektivitas SSH', status: 'error', ringkas: `Gagal terhubung (${code})` }],
        menunggu: ['Periksa konektivitas LAN VLAN 99 & layanan SSH Core Switch'],
        mendesak: [`Core Switch tidak terjangkau (${code})`],
        rekomendasi: [`Periksa konektivitas fisik/LAN & status SSH Core Switch (${code}) (NetAdmin)`],
        angka: [{ label: 'Core Switch', nilai: 'Offline' }],
      };
    }
  },
};
