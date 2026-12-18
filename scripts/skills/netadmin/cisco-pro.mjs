// Skill NetAdmin: Cisco IOS-XE / Catalyst Professional (RESTCONF + SSH Audit)
// Inspeksi menyeluruh read-only:
// - RESTCONF: interface admin vs operational state & packet errors, CPU & memory utilization,
//   hardware environment sensors (suhu/fan/PSU), routing + BGP/OSPF neighbors, hardening HTTP/HTTPS.
// - SSH mode (CISCO_PROTO=ssh): TCP reachability, latensi & audit keamanan banner SSHv2 vs SSHv1.
import { httpReq, safeJson, tcpProbe, worstStatus } from '../../lib/net.mjs';
import { assertReadOnlyCiscoRestconf } from '../../lib/readonly-guard.mjs';

async function restconfGet({ proto, host, port, reqPath, auth, insecure, timeoutMs = 8000 }) {
  assertReadOnlyCiscoRestconf({ method: 'GET', reqPath });
  const t0 = Date.now();
  const res = await httpReq({
    proto,
    host,
    port,
    reqPath,
    method: 'GET',
    headers: { Authorization: auth, Accept: 'application/yang-data+json' },
    insecure,
    timeoutMs,
  });
  return {
    statusCode: res.statusCode,
    latency: Date.now() - t0,
    data: res.statusCode === 200 ? safeJson(res.body, null) : null,
  };
}

export const ciscoProSkill = {
  id: 'cisco-pro',
  agen: 'netadmin',
  nama: 'Cisco Professional',
  perangkat: 'Cisco',
  deskripsi: 'Audit menyeluruh Cisco IOS-XE/Catalyst (RESTCONF/SSH): interface & error counter, CPU/RAM, sensor hardware, routing/BGP/OSPF & hardening',

  async run() {
    const host = process.env.CISCO_HOST?.trim();
    const port = Number(process.env.CISCO_PORT || 443);
    const proto = (process.env.CISCO_PROTO || 'https').trim().toLowerCase();
    const user = process.env.CISCO_USER?.trim();
    const pass = process.env.CISCO_PASS?.trim();
    const insecure = process.env.CISCO_INSECURE_TLS !== '0';

    if (!host || !user || !pass) {
      return {
        id: this.id,
        nama: this.nama,
        perangkat: this.perangkat,
        status: 'unconfigured',
        skor: null,
        latency: null,
        ringkas: 'Belum dikonfigurasi di .env',
        detail: 'Isi CISCO_HOST, CISCO_USER, dan CISCO_PASS di file .env untuk mengaktifkan audit Cisco Professional.',
        checks: [{ area: 'Konfigurasi', status: 'info', ringkas: 'Kredensial RESTCONF/SSH belum diisi di .env' }],
        menunggu: ['Isi IP, username & password Cisco di file .env'],
        mendesak: [],
        rekomendasi: [
          'Isi kredensial read-only Cisco di .env (RESTCONF HTTPS atau set CISCO_PROTO=ssh untuk cek port 22) (NetAdmin)',
        ],
        angka: [],
      };
    }

    // Mode SSH Probe + Banner Security Audit
    if (proto === 'ssh') {
      try {
        const p = await tcpProbe(host, port);
        const banner = p.banner || '';
        const isSsh1 = /^SSH-1\./i.test(banner);
        const checks = [
          { area: 'Konektivitas SSH', status: 'ok', ringkas: `Port ${port} aktif (${p.latency} ms)` },
          {
            area: 'Audit Protokol SSH',
            status: isSsh1 ? 'warn' : 'ok',
            ringkas: isSsh1
              ? `Terdeteksi banner SSHv1 tidak aman (${banner})`
              : banner
                ? `SSHv2 terdeteksi (${banner})`
                : 'Port SSH terbuka',
          },
          {
            area: 'Deep Telemetry (RESTCONF)',
            status: 'info',
            ringkas: 'Mode SSH hanya cek ketersediaan & banner; aktifkan RESTCONF untuk audit CPU/RAM/routing/sensor',
          },
        ];
        const skor = isSsh1 ? 65 : 85;
        return {
          id: this.id,
          nama: this.nama,
          perangkat: this.perangkat,
          status: isSsh1 ? 'warn' : 'ok',
          skor,
          latency: p.latency,
          ringkas: isSsh1 ? `SSH aktif namun SSHv1 terdeteksi (${p.latency} ms)` : `SSHv2 aktif (${p.latency} ms)`,
          detail: `Cisco SSH merespons dalam ${p.latency} ms${banner ? ` (${banner})` : ''}. Aktifkan RESTCONF HTTPS untuk audit menyeluruh CPU/RAM/interface/routing.`,
          checks,
          menunggu: isSsh1
            ? ['Paksa `ip ssh version 2` di perangkat Cisco']
            : ['Opsional: aktifkan `restconf` di Cisco agar audit CPU, RAM, sensor & routing berjalan penuh'],
          mendesak: isSsh1 ? ['Cisco masih mengizinkan SSHv1 yang rentan'] : [],
          rekomendasi: isSsh1
            ? ['Hardening Cisco: jalankan `ip ssh version 2` dan batasi akses VTY dengan ACL manajemen (NetAdmin)']
            : ['Aktifkan RESTCONF HTTPS read-only di Cisco untuk telemetri CPU/RAM/interface penuh (NetAdmin)'],
          angka: [{ label: 'Cisco', nilai: isSsh1 ? 'SSHv1!' : `SSH (${p.latency}ms)` }],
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
          ringkas: `SSH tidak terjangkau (${code})`,
          detail: `Gagal membuka koneksi SSH ke Cisco (${code}).`,
          checks: [{ area: 'Konektivitas SSH', status: 'error', ringkas: `Gagal terhubung (${code})` }],
          menunggu: ['Periksa rute jaringan & ACL VTY menuju perangkat Cisco'],
          mendesak: [`Cisco tidak terjangkau (${code})`],
          rekomendasi: [`Periksa rute jaringan, ACL VTY, dan status perangkat Cisco (${code}) (NetAdmin)`],
          angka: [{ label: 'Cisco', nilai: 'Offline' }],
        };
      }
    }

    // Mode RESTCONF Professional Audit
    const auth = `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}`;
    const req = (reqPath) => restconfGet({ proto, host, port, reqPath, auth, insecure });

    try {
      // 1. Probe utama: ietf-interfaces
      const ifRes = await req('/restconf/data/ietf-interfaces:interfaces');
      const latency = ifRes.latency;

      if (ifRes.statusCode === 401 || ifRes.statusCode === 403) {
        return {
          id: this.id,
          nama: this.nama,
          perangkat: this.perangkat,
          status: 'warn',
          skor: 35,
          latency,
          ringkas: `Auth/izin ditolak (HTTP ${ifRes.statusCode}, ${latency} ms)`,
          detail: `Cisco merespons HTTP ${ifRes.statusCode} (${latency} ms). Periksa user/password atau privilege level RESTCONF.`,
          checks: [
            { area: 'Konektivitas RESTCONF', status: 'ok', ringkas: `Merespons HTTP ${ifRes.statusCode} (${latency} ms)` },
            { area: 'Autentikasi AAA', status: 'warn', ringkas: 'Kredensial atau privilege level RESTCONF ditolak' },
          ],
          menunggu: ['Periksa kredensial & privilege level RESTCONF untuk akun monitoring Cisco'],
          mendesak: [`Auth Cisco gagal (HTTP ${ifRes.statusCode})`],
          rekomendasi: ['Verifikasi akun AAA/local read-only & akses RESTCONF di perangkat Cisco (NetAdmin)'],
          angka: [{ label: 'Cisco', nilai: 'Auth Gagal' }],
        };
      }

      if (ifRes.statusCode !== 200 || !ifRes.data) {
        return {
          id: this.id,
          nama: this.nama,
          perangkat: this.perangkat,
          status: 'warn',
          skor: 40,
          latency,
          ringkas: `Merespons HTTP ${ifRes.statusCode} (${latency} ms), RESTCONF belum aktif`,
          detail: `Perangkat Cisco terjangkau (${latency} ms), tetapi RESTCONF mengembalikan HTTP ${ifRes.statusCode}.`,
          checks: [{ area: 'RESTCONF API', status: 'warn', ringkas: `HTTP ${ifRes.statusCode} — pastikan restconf & ip http secure-server aktif` }],
          menunggu: ['Aktifkan `restconf` & `ip http secure-server` di Cisco, atau set CISCO_PROTO=ssh di .env'],
          mendesak: [],
          rekomendasi: [
            'Aktifkan RESTCONF di Cisco (atau gunakan CISCO_PROTO=ssh & CISCO_PORT=22 untuk cek ketersediaan) (NetAdmin)',
          ],
          angka: [{ label: 'Cisco', nilai: `HTTP ${ifRes.statusCode}` }],
        };
      }

      // 2. Kueri paralel modul profesional IOS-XE / IETF YANG (best-effort agar kompatibel lintas seri Catalyst/ISR/CSR)
      const [ifStateRes, cpuRes, memRes, envRes, bgpRes, ospfRes, httpCfgRes, hostRes] = await Promise.allSettled([
        req('/restconf/data/ietf-interfaces:interfaces-state'),
        req('/restconf/data/Cisco-IOS-XE-process-cpu-oper:cpu-usage/cpu-utilization'),
        req('/restconf/data/Cisco-IOS-XE-memory-oper:memory-statistics'),
        req('/restconf/data/Cisco-IOS-XE-environment-oper:environment-sensors'),
        req('/restconf/data/Cisco-IOS-XE-bgp-oper:bgp-state-data/neighbors'),
        req('/restconf/data/Cisco-IOS-XE-ospf-oper:ospf-oper-data'),
        req('/restconf/data/Cisco-IOS-XE-native:native/ip/http'),
        req('/restconf/data/Cisco-IOS-XE-native:native/hostname'),
      ]);

      const pick = (r) => (r.status === 'fulfilled' && r.value.statusCode === 200 ? r.value.data : null);
      const hostname = pick(hostRes)?.['Cisco-IOS-XE-native:hostname'] || 'Cisco';
      const ifState = pick(ifStateRes);
      const cpuData = pick(cpuRes);
      const memData = pick(memRes);
      const envData = pick(envRes);
      const bgpData = pick(bgpRes);
      const ospfData = pick(ospfRes);
      const httpCfg = pick(httpCfgRes);

      const checks = [];
      const mendesak = [];
      const menunggu = [];
      const rekomendasi = [];
      let skor = 100;

      // A. Interface Admin, Oper Status & Error Counters
      const cfgIfaces = ifRes.data?.['ietf-interfaces:interfaces']?.interface ?? [];
      const stateIfaces = ifState?.['ietf-interfaces:interfaces-state']?.interface ?? [];
      const stateMap = new Map(stateIfaces.map((s) => [s.name, s]));

      const totalIf = Array.isArray(cfgIfaces) ? cfgIfaces.length : 0;
      const enabledIf = Array.isArray(cfgIfaces) ? cfgIfaces.filter((x) => x.enabled !== false) : [];
      let operDown = 0;
      let errPorts = 0;
      for (const iface of enabledIf) {
        const st = stateMap.get(iface.name);
        if (st) {
          if (st['oper-status'] && st['oper-status'] !== 'up') operDown++;
          const stats = st.statistics || {};
          const errs = Number(stats['in-errors'] ?? 0) + Number(stats['out-errors'] ?? 0);
          if (errs > 50) errPorts++;
        }
      }

      if (operDown > 0 || errPorts > 0) {
        skor -= operDown > 0 ? 15 : 10;
        checks.push({
          area: 'Interface & Counter',
          status: 'warn',
          ringkas: `${enabledIf.length}/${totalIf} admin-up (${operDown} oper-down, ${errPorts} port >50 error)`,
        });
        if (operDown > 0) menunggu.push(`Verifikasi ${operDown} interface Cisco yang admin-up tetapi oper-status down`);
        if (errPorts > 0) {
          menunggu.push(`Audit ${errPorts} port Cisco dengan CRC/input-output error tinggi`);
          rekomendasi.push('Periksa kabel/transceiver/duplex pada port Cisco yang mencatat packet error tinggi (NetAdmin)');
        }
      } else {
        checks.push({
          area: 'Interface & Counter',
          status: 'ok',
          ringkas: `${enabledIf.length}/${totalIf} interface aktif, error counter normal`,
        });
      }

      // B. CPU Utilization
      const cpuNode = cpuData?.['Cisco-IOS-XE-process-cpu-oper:cpu-utilization'] || cpuData;
      const cpu5m = cpuNode ? Number(cpuNode['five-minutes'] ?? cpuNode['one-minute'] ?? NaN) : NaN;
      if (!Number.isNaN(cpu5m)) {
        if (cpu5m >= 90) {
          skor -= 30;
          checks.push({ area: 'CPU Utilization', status: 'error', ringkas: `CPU kritis: ${cpu5m}% (5-min)` });
          mendesak.push(`Cisco ${hostname}: beban CPU kritis (${cpu5m}%)`);
          rekomendasi.push('Audit `show processes cpu sorted` di Cisco karena utilisasi CPU melewati 90% (NetAdmin)');
        } else if (cpu5m >= 75) {
          skor -= 15;
          checks.push({ area: 'CPU Utilization', status: 'warn', ringkas: `CPU tinggi: ${cpu5m}% (5-min)` });
          menunggu.push(`Pantau utilisasi CPU Cisco ${hostname} (${cpu5m}%)`);
        } else {
          checks.push({ area: 'CPU Utilization', status: 'ok', ringkas: `CPU sehat: ${cpu5m}% (5-min)` });
        }
      }

      // C. Memory Utilization
      const memList = memData?.['Cisco-IOS-XE-memory-oper:memory-statistics']?.['memory-statistic'] ?? [];
      const procMem = Array.isArray(memList) ? memList.find((m) => /processor/i.test(m.name || '')) || memList[0] : null;
      if (procMem && Number(procMem['total-memory']) > 0) {
        const memPct = Math.round((Number(procMem['used-memory']) / Number(procMem['total-memory'])) * 100);
        if (memPct >= 90) {
          skor -= 25;
          checks.push({ area: 'Memory', status: 'error', ringkas: `Memory kritis: ${memPct}%` });
          mendesak.push(`Cisco ${hostname}: utilisasi RAM kritis (${memPct}%)`);
          rekomendasi.push('Investigasi kebocoran memori / ukuran tabel routing pada perangkat Cisco (NetAdmin)');
        } else if (memPct >= 80) {
          skor -= 10;
          checks.push({ area: 'Memory', status: 'warn', ringkas: `Memory tinggi: ${memPct}%` });
          menunggu.push(`Pantau utilisasi memory Cisco ${hostname} (${memPct}%)`);
        } else {
          checks.push({ area: 'Memory', status: 'ok', ringkas: `Memory sehat: ${memPct}%` });
        }
      }

      // D. Hardware Environment Sensors (Suhu / Fan / PSU)
      const sensors = envData?.['Cisco-IOS-XE-environment-oper:environment-sensors']?.['environment-sensor'] ?? [];
      if (Array.isArray(sensors) && sensors.length > 0) {
        const badSensors = sensors.filter((s) => !/normal|green|ok|good/i.test(String(s.state || 'Normal')));
        if (badSensors.length > 0) {
          skor -= 25;
          checks.push({
            area: 'Hardware & Sensor',
            status: 'error',
            ringkas: `${badSensors.length}/${sensors.length} sensor abnormal (${badSensors[0]?.name || 'sensor'})`,
          });
          mendesak.push(`Cisco ${hostname}: ${badSensors.length} sensor hardware abnormal (suhu/fan/PSU)`);
          rekomendasi.push('Cek fisik PSU, kipas & suhu rak perangkat Cisco karena sensor environment melaporkan fault (NetAdmin)');
        } else {
          checks.push({ area: 'Hardware & Sensor', status: 'ok', ringkas: `${sensors.length} sensor hardware normal` });
        }
      }

      // E. BGP & OSPF Neighbors
      const bgpNeighbors = bgpData?.['Cisco-IOS-XE-bgp-oper:neighbors']?.neighbor ?? [];
      if (Array.isArray(bgpNeighbors) && bgpNeighbors.length > 0) {
        const bgpDown = bgpNeighbors.filter((n) => !/established/i.test(String(n.connection?.state || n['session-state'] || '')));
        if (bgpDown.length > 0) {
          skor -= 20;
          checks.push({ area: 'Routing BGP', status: 'error', ringkas: `${bgpDown.length}/${bgpNeighbors.length} BGP neighbor tidak Established` });
          mendesak.push(`Cisco ${hostname}: ${bgpDown.length} BGP peer down`);
          rekomendasi.push('Periksa sesi BGP peer, konektivitas ISP/core & log flap di Cisco (NetAdmin)');
        } else {
          checks.push({ area: 'Routing BGP', status: 'ok', ringkas: `${bgpNeighbors.length} BGP neighbor Established` });
        }
      }
      if (ospfData) {
        const ospfStr = JSON.stringify(ospfData);
        const ospfNeighbors = (ospfStr.match(/"neighbor-id"/g) || []).length;
        const ospfFull = (ospfStr.match(/ospf-nbr-full|FULL/gi) || []).length;
        if (ospfNeighbors > 0) {
          const ospfBad = Math.max(0, ospfNeighbors - ospfFull);
          if (ospfBad > 0) {
            skor -= 15;
            checks.push({ area: 'Routing OSPF', status: 'warn', ringkas: `${ospfFull}/${ospfNeighbors} OSPF neighbor Full` });
            menunggu.push(`Periksa ${ospfBad} OSPF neighbor Cisco yang belum mencapai state Full`);
          } else {
            checks.push({ area: 'Routing OSPF', status: 'ok', ringkas: `${ospfNeighbors} OSPF neighbor Full` });
          }
        }
      }

      // F. Security Hardening (HTTP non-TLS)
      const httpNode = httpCfg?.['Cisco-IOS-XE-native:http'];
      if (httpNode && httpNode.server === true) {
        skor -= 10;
        checks.push({ area: 'Hardening Web', status: 'warn', ringkas: 'HTTP plaintext (`ip http server`) masih aktif' });
        menunggu.push('Nonaktifkan `no ip http server` di Cisco dan gunakan HTTPS (`ip http secure-server`) saja');
        rekomendasi.push('Hardening Cisco: jalankan `no ip http server` agar manajemen hanya melalui HTTPS/SSHv2 (NetAdmin)');
      } else if (httpNode) {
        checks.push({ area: 'Hardening Web', status: 'ok', ringkas: 'HTTP plaintext nonaktif, hanya HTTPS' });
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
            ? `${hostname}: gangguan kritis (skor ${skor}/100, ${latency} ms)`
            : status === 'warn'
              ? `${hostname}: perlu perhatian (skor ${skor}/100, ${enabledIf.length}/${totalIf} iface, ${latency} ms)`
              : `${hostname} sehat (skor ${skor}/100: ${enabledIf.length}/${totalIf} iface${!Number.isNaN(cpu5m) ? `, CPU ${cpu5m}%` : ''}, ${latency} ms)`,
        detail: `${hostname} RESTCONF OK (${latency} ms) · ${enabledIf.length}/${totalIf} interface aktif (${operDown} oper-down)${!Number.isNaN(cpu5m) ? ` · CPU ${cpu5m}%` : ''}.`,
        checks,
        menunggu,
        mendesak,
        rekomendasi,
        angka: [{ label: 'Cisco', nilai: `${skor}/100` }],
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
        detail: `Gagal menghubungi Cisco (${code}). Periksa IP, port (${port}), protokol (${proto}), atau rute jaringan.`,
        checks: [{ area: 'Konektivitas', status: 'error', ringkas: `Gagal terhubung (${code})` }],
        menunggu: ['Pastikan rute LAN/VPN dan layanan RESTCONF/SSH Cisco aktif'],
        mendesak: [`Cisco tidak terjangkau (${code})`],
        rekomendasi: [`Periksa rute LAN/VPN, status interface manajemen, dan service HTTPS/SSH di Cisco (${code}) (NetAdmin)`],
        angka: [{ label: 'Cisco', nilai: 'Offline' }],
      };
    }
  },
};
