// Tes logika kantor: node scripts/test.mjs
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { runnerImport } from 'vite';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const O = (await runnerImport(path.join(root, 'src/office.ts'), { root, configFile: false, cacheDir: path.join(os.tmpdir(), 'kantor-vite'), logLevel: 'error' })).module;

let n = 0;
const t = (name, fn) => {
  fn();
  n++;
};
t('jadwal pagi, laporan, belajar, libur', () => {
  assert.equal(O.agentDoing('netadmin', 1, '07:35').label, 'cek Sophos, MikroTik & Cisco…');
  assert.equal(O.agentDoing('netadmin', 1, '11:35').label, 'cek status Sophos, MikroTik & Cisco…');
  assert.equal(O.agentDoing('sysadmin', 1, '07:45').activity, 'kerja');
  assert.equal(O.agentDoing('bos', 1, '08:10').activity, 'kerja');
  assert.equal(O.agentDoing('bos', 1, '15:55').activity, 'laporan');
  assert.equal(O.agentDoing('sysadmin', 6, '21:00').activity, 'belajar');
  assert.equal(O.agentDoing('netadmin', 1, '10:00').activity, 'siaga');
  assert.equal(O.agentDoing('netadmin', 1, '23:00').activity, 'pulang');
  assert.equal(O.agentDoing('netadmin', 6, '07:35').activity, 'pulang');
  assert.equal(O.agentDoing('netadmin', 6, '07:35', true).activity, 'kerja');
});
t('timelapse tiga babak, berulang', () => {
  assert.equal(O.LAPSE_SECONDS, 30);
  assert.equal(O.lapseAt(0).time, '07:28');
  assert.equal(O.lapseAt(16).act, 1);
  assert.equal(O.lapseAt(30).time, '07:28');
});
t('agen santai pergi dan kembali', () => {
  const seen = new Set();
  for (let x = 0; x < 48; x += 0.5) seen.add(O.idleAt('netadmin', x).spot);
  assert.ok(seen.has('meja') && seen.size >= 3);
});
t('meja dan Mission Board', () => {
  const desks = O.officeDesks(1, '10:00');
  assert.equal(desks.length, 3);
  assert.ok(desks.every((d) => d.bubble));
  assert.ok(O.missionBoard(desks).items.length >= 4);
});
t('parameter URL', () => {
  assert.deepEqual(O.params(new URLSearchParams('timelapse=1&rekam=1&jam=08.10')), { lapse: true, rec: true, time: '08:10', alwaysWork: true });
});
const G = (await runnerImport(path.join(root, 'src/gaya/daftar.ts'), { root, configFile: false, cacheDir: path.join(os.tmpdir(), 'kantor-vite'), logLevel: 'error' })).module;
t('16 gaya + asli, urutan pilihan gaya', () => {
  assert.equal(G.DAFTAR_GAYA.length, 17);
  assert.equal(new Set(G.DAFTAR_GAYA.map((g) => g.id)).size, 17);
  assert.equal(G.DAFTAR_GAYA.filter((g) => g.jenis === 'paduan').length, 9);
  assert.equal(G.gayaAwal('clay', 'voxel', 'asli'), 'clay');
  assert.equal(G.gayaAwal('ngawur', 'voxel', 'asli'), 'voxel');
  assert.equal(G.gayaAwal(null, null, 'taman'), 'taman');
  assert.equal(G.gayaAwal(null, 'x', 'y'), 'asli');
  assert.equal(G.cariGaya('ngawur').id, 'asli');
});

const { NETADMIN_SKILLS } = await import('./skills/netadmin/index.mjs');
const {
  analyzeFirewallRules,
  analyzeGateways,
  analyzeInterfaces,
  analyzeNatRules,
  analyzeRoutes,
  analyzeSdWan,
  analyzeVpn,
  analyzeWanExposure,
} = await import('./skills/netadmin/sophos-pro.mjs');
const { SYSADMIN_SKILLS } = await import('./skills/sysadmin/index.mjs');
const { BOS_SKILLS, runBos } = await import('./skills/bos/index.mjs');
const { detectIntent } = await import('./skills/bos/telegram-chat.mjs');
const { formatLaporanTelegram } = await import('./lib/telegram.mjs');

t('modul skill per agen lengkap', () => {
  assert.deepEqual(
    NETADMIN_SKILLS.map((s) => s.id),
    ['sophos-pro', 'mikrotik-pro', 'coreswitch-pro', 'cisco-pro', 'ruijie-pro']
  );
  assert.equal(SYSADMIN_SKILLS.length >= 1, true);
  assert.deepEqual(
    BOS_SKILLS.map((s) => s.id),
    ['analisa-pro', 'telegram-report']
  );
  const desks = O.officeDesks(1, '10:00');
  const netDesk = desks.find((d) => d.agen.key === 'netadmin');
  assert.equal(netDesk.agen.skills.length, 5);
  assert.ok(netDesk.skills.length >= 3);
});

const bosSample = await runBos({
  jam: '10.00',
  stamp: '2026-12-02 10.00 WIB',
  sendTelegram: false,
  netResults: [
    { id: 'sophos-pro', nama: 'Sophos Professional', perangkat: 'Sophos', status: 'ok', skor: 95, ringkas: 'Sehat', rekomendasi: [] },
    { id: 'mikrotik-pro', nama: 'MikroTik Professional', perangkat: 'MikroTik', status: 'warn', skor: 70, ringkas: 'Perlu hardening', rekomendasi: ['Hardening MikroTik (NetAdmin)'] },
    { id: 'cisco-pro', nama: 'Cisco Professional', perangkat: 'Cisco', status: 'error', skor: 0, ringkas: 'Offline', rekomendasi: ['Cek koneksi Cisco (NetAdmin)'] },
  ],
  sysResults: [{ id: 'sistem-lokal', nama: 'System Health Audit', perangkat: 'Sistem Lokal', status: 'ok', skor: 100, ringkas: 'Sehat', rekomendasi: [] }],
});
t('analisa bos mengkorelasikan prioritas P1 dan P2', () => {
  assert.equal(bosSample.laporan.mendesak.length, 2);
  assert.match(bosSample.laporan.mendesak[0], /Cisco/);
  assert.match(bosSample.laporan.mendesak[1], /MikroTik/);
  assert.equal(bosSample.laporan.menunggu[0], 'Cek koneksi Cisco (NetAdmin)');
});

t('deteksi intent chat Telegram Agent Bos & format pesan', () => {
  assert.deepEqual(detectIntent('/sophos'), { type: 'run_skill', skillId: 'sophos-pro' });
  assert.deepEqual(detectIntent('bos tolong cek mikrotik dong'), { type: 'run_skill', skillId: 'mikrotik-pro' });
  assert.deepEqual(detectIntent('/coreswitch'), { type: 'run_skill', skillId: 'coreswitch-pro' });
  assert.deepEqual(detectIntent('cek core switch dell sekarang'), { type: 'run_skill', skillId: 'coreswitch-pro' });
  assert.deepEqual(detectIntent('/ruijie'), { type: 'run_skill', skillId: 'ruijie-pro' });
  assert.deepEqual(detectIntent('cek ruijie sc6705 sekarang'), { type: 'run_skill', skillId: 'ruijie-pro' });
  assert.deepEqual(detectIntent('audit semua sekarang'), { type: 'run_all' });
  assert.deepEqual(detectIntent('apa rekomendasi perbaikan?'), { type: 'rekomendasi' });
  assert.deepEqual(detectIntent('gimana kondisi kantor?'), { type: 'status' });
  assert.equal(detectIntent('kenapa cpu naik?').type, 'chat');

  const msg = formatLaporanTelegram({
    stamp: '2026-12-02 10.00 WIB',
    netResults: [
      { nama: 'Sophos Professional', status: 'ok', skor: 95, ringkas: 'Sehat <OK>' },
    ],
    sysResults: [],
    analisa: bosSample.results[0],
  });
  assert.match(msg, /Laporan IT Ops — Agent Bos/);
  assert.match(msg, /&lt;OK&gt;/);
});

t('analisa interface Sophos memisahkan port produksi dan port cadangan', () => {
  const xml = `
    <Interface><Name>Port1</Name><Hardware>Port1</Hardware><NetworkZone>LAN</NetworkZone><Status>Connected, 1000 Mbps</Status></Interface>
    <Interface><Name>Port2</Name><Hardware>Port2</Hardware><NetworkZone>WAN</NetworkZone><Status>Connected, 1000 Mbps</Status></Interface>
    <Interface><Name>Port3</Name><Hardware>Port3</Hardware><NetworkZone>None</NetworkZone><Status>Disabled</Status></Interface>
    <Interface><Name>Port4</Name><Hardware>Port4</Hardware><NetworkZone>DMZ</NetworkZone><Status>Unplugged</Status></Interface>
    <NATRule><Interface>Port2</Interface></NATRule>
  `;
  const res = analyzeInterfaces(xml);
  assert.equal(res.total, 4);
  assert.equal(res.assignedTotal, 3);
  assert.equal(res.active, 2);
  assert.equal(res.disabled, 1);
  assert.deepEqual(res.downNames, ['Port4']);
  assert.equal(res.spareDisabled, 1);
  assert.equal(res.wanCount, 1);
  assert.equal(res.lanCount, 1);
});

t('deteksi Dual-WAN failover, SD-WAN, NAT statis, eksposur WAN, shadowing & static route', () => {
  const gwXml = `
    <GatewayConfiguration>
      <GatewayFailoverTimeout>60</GatewayFailoverTimeout>
      <Gateway><Name>WAN-A</Name><IPAddress>198.51.100.1</IPAddress><Type>Active</Type><FailOverRules><Rule><Protocol>PING</Protocol><IPAddress>198.51.100.1</IPAddress></Rule></FailOverRules></Gateway>
      <Gateway><Name>WAN-B</Name><IPAddress>203.0.113.1</IPAddress><Type>Active</Type><FailOverRules><Rule><Protocol>PING</Protocol><IPAddress>1.1.1.1</IPAddress></Rule></FailOverRules></Gateway>
    </GatewayConfiguration>
  `;
  const gw = analyzeGateways(gwXml);
  assert.equal(gw.total, 2);
  assert.equal(gw.failoverTimeout, 60);
  assert.deepEqual(gw.selfPingGateways, ['WAN-A']);

  const sdXml = `
    <SDWANPolicyRoute><Name>UDM</Name><Status>1</Status><LinkSelection>SelectGateways</LinkSelection><Gateway>WAN-B</Gateway><BackupGateway/></SDWANPolicyRoute>
    <SDWANPolicyRoute><Name>Pajak</Name><Status>1</Status><LinkSelection>SelectGateways</LinkSelection><Gateway>WAN-A</Gateway><BackupGateway>WAN-B</BackupGateway></SDWANPolicyRoute>
  `;
  assert.deepEqual(analyzeSdWan(sdXml).noBackupRoutes, ['UDM (WAN-B)']);

  const natXml = `
    <NATRule><Name>Upload</Name><Status>Enable</Status><TranslatedSource>198.51.100.2</TranslatedSource><TranslatedDestination>Original</TranslatedDestination></NATRule>
    <NATRule><Name>Std</Name><Status>Enable</Status><TranslatedSource>MASQ</TranslatedSource><TranslatedDestination>Original</TranslatedDestination></NATRule>
  `;
  assert.deepEqual(analyzeNatRules(natXml).pinnedSnatRules, ['Upload']);

  const expXml = `
    <Zone><Name>WAN</Name><Type>WAN</Type><ApplianceAccess><OtherServices><SNMP>Enable</SNMP></OtherServices></ApplianceAccess></Zone>
    <LocalServiceACL><RuleName>Allow GUI</RuleName><SourceZone>Any</SourceZone><Hosts><Host>Indonesia</Host></Hosts><Services><Service>HTTPS</Service></Services><Action>accept</Action></LocalServiceACL>
  `;
  const exp = analyzeWanExposure(expXml);
  assert.deepEqual(exp.wanServices, ['SNMP']);
  assert.equal(exp.exposedAcls.length, 1);

  const fwXml = `
    <FirewallRule><Name>RuleAtas</Name><Status>Enable</Status><Action>Accept</Action><LogTraffic>Enable</LogTraffic><SourceZones><Zone>LAN</Zone></SourceZones><DestinationZones><Zone>WAN</Zone></DestinationZones><SourceNetworks><Network>VLAN 77</Network></SourceNetworks></FirewallRule>
    <FirewallRule><Name>RuleBawah</Name><Status>Enable</Status><Action>Accept</Action><LogTraffic>Enable</LogTraffic><SourceZones><Zone>LAN</Zone></SourceZones><DestinationZones><Zone>WAN</Zone></DestinationZones><SourceNetworks><Network>VLAN 77</Network></SourceNetworks></FirewallRule>
    <FirewallRule><Name>RuleLebar</Name><Status>Enable</Status><Action>Accept</Action><LogTraffic>Enable</LogTraffic></FirewallRule>
  `;
  const fw = analyzeFirewallRules(fwXml);
  assert.equal(fw.shadowedRules.length, 1);
  assert.deepEqual(fw.broadZoneRules, ['RuleLebar']);

  const routeXml = `
    <UnicastRoute><DestinationIP>192.168.0.0</DestinationIP><Netmask>255.255.0.0</Netmask><Gateway>172.16.0.2</Gateway><Interface>Port1</Interface></UnicastRoute>
    <UnicastRoute><DestinationIP>20.20.20.0</DestinationIP><Netmask>255.255.255.0</Netmask><Gateway/><Interface>Port1</Interface></UnicastRoute>
  `;
  assert.equal(analyzeRoutes(routeXml).anomalousRoutes.length, 1);

  const vpnXml = `<IPSecConnection><Status code="529">Input request module is Invalid</Status></IPSecConnection>`;
  assert.equal(analyzeVpn(vpnXml).ipsecTotal, 0);
});

const { encodeWordLength, decodeWordLength, encodeSentence, parseSentence } = await import('./lib/mikrotik-api.mjs');
const { normalizeMikrotikHealth } = await import('./skills/netadmin/mikrotik-pro.mjs');

t('RouterOS Native API encode/decode & normalisasi health v6/v7', () => {
  for (const len of [0, 1, 127, 128, 16383, 16384, 2097151]) {
    const enc = encodeWordLength(len);
    const dec = decodeWordLength(enc, 0);
    assert.equal(dec.length, len);
    assert.equal(dec.bytesRead, enc.length);
  }
  const pkt = encodeSentence(['/login', '=name=mde', '=password=secret']);
  assert.equal(pkt[pkt.length - 1], 0);
  const parsed = parseSentence(['!re', '=cpu-load=39', '=board-name=CCR1016-12G', '=.id=*1']);
  assert.equal(parsed.type, '!re');
  assert.equal(parsed.data['cpu-load'], '39');
  assert.equal(parsed.data['board-name'], 'CCR1016-12G');

  const v6Health = normalizeMikrotikHealth([{ '.id': '*0', temperature: '38', 'cpu-temperature': '46', voltage: '24.1' }]);
  assert.equal(v6Health.find((h) => h.name === 'cpu-temperature')?.value, '46');
  assert.equal(v6Health.find((h) => h.name === 'voltage')?.value, '24.1');

  const v7Health = normalizeMikrotikHealth([{ name: 'temperature', value: '41' }]);
  assert.deepEqual(v7Health, [{ name: 'temperature', value: '41' }]);
});

const {
  parseOs10Version,
  parseOs10System,
  parseOs10Environment,
  parseOs10Routes,
  parseOs10Interfaces,
  parseOs10Stp,
  parseOs10Lldp,
} = await import('./skills/netadmin/coreswitch-pro.mjs');

t('parser Core Switch Dell OS10 (versi, hardware, routing, STP, LLDP)', () => {
  const v = parseOs10Version('OS Version: 10.4.3.4\nBuild Time: 2019-06-10T09:54:17-0700\nSystem Type: S4128F-ON\nUp Time: 3 days 17:51:25');
  assert.equal(v.osVersion, '10.4.3.4');
  assert.equal(v.buildYear, 2019);
  assert.equal(v.systemType, 'S4128F-ON');
  assert.equal(v.uptimeDays, 3);

  const sys = parseOs10System('-- Power Supplies --\n1 up AC REVERSE 1 14064 up\n2 down AC REVERSE 1 0 down\n-- Fan Status --\n1 up REVERSE 1 13200 up\n2 up REVERSE 1 13100 up');
  assert.equal(sys.psuTotal, 2);
  assert.deepEqual(sys.psuDown, ['2']);
  assert.equal(sys.fanUp, 2);

  const env = parseOs10Environment('1 1 CPU Ambient temp sensor 30\n1 7 NPU temp sensor 49');
  assert.equal(env.maxTemp, 49);
  assert.equal(env.npuTemp, 49);

  const rt = parseOs10Routes('*S 0.0.0.0/0 via 172.16.1.5 vlan1 1/0\nC 3.3.3.0/24 via 3.3.3.2 vlan253 0/0\nC 192.168.99.0/24 via 192.168.99.2 vlan99 0/0');
  assert.equal(rt.defaultGw, '172.16.1.5 (vlan1)');
  assert.deepEqual(rt.squattedConnected, ['3.3.3.0/24 (vlan253)']);

  const ifc = parseOs10Interfaces('Ethernet 1/1/1 unassigned YES unset up up\nVlan 87 192.168.86.2/23 NO manual up down\nPort-channel 1 unassigned NO unset up down');
  assert.equal(ifc.physUp, 1);
  assert.deepEqual(ifc.downVlans, ['Vlan 87 (192.168.86.2/23)']);
  assert.deepEqual(ifc.downPortChannels, ['Po1']);

  const stp = parseOs10Stp('VLAN 1\nRoot ID Priority 32768, Address d067.e5a4.fc69\nethernet1/1/29 Root 128.628\nVLAN 4\nWe are the root of VLAN 4');
  assert.equal(stp.totalVlans, 2);
  assert.equal(stp.rootCount, 1);
  assert.equal(stp.nonRootVlans.length, 1);
  assert.match(stp.nonRootVlans[0], /VLAN 1/);

  const lldp = parseOs10Lldp('ethernet1/1/7 7thFlSwitchPoe24 Port 25 24:5a:4c:14:f8:76');
  assert.equal(lldp.length, 1);
  assert.equal(lldp[0].remoteHost, '7thFlSwitchPoe24');
});

const {
  ruijieProSkill,
  parseRuijieHost,
  parseRawHttpResponse,
  buildLocalTokenPayload,
  normalizeLocalApList,
  analyzeLocalAps,
  extractAccessToken,
  normalizeRuijieDevices,
  analyzeRuijieDevices,
  normalizeRuijieAlarms,
  analyzeRuijieAlarms,
  extractRuijieGroups,
} = await import('./skills/netadmin/ruijie-pro.mjs');

t('parser Ruijie Cloud OpenAPI (host, OAuth2 token, perangkat SC6705-SP, grup & alarm)', () => {
  const h1 = parseRuijieHost('https://cloud-as.ruijienetworks.com:443/');
  assert.equal(h1.host, 'cloud-as.ruijienetworks.com');
  assert.equal(h1.port, 443);
  assert.equal(h1.basePath, '');

  const tokOk = extractAccessToken({ code: 0, msg: 'OK', access_token: 'abc123' });
  assert.equal(tokOk.token, 'abc123');
  const tokFail = extractAccessToken({ code: 40001, msg: 'invalid appid' });
  assert.equal(tokFail.token, null);
  assert.equal(tokFail.code, 40001);

  const devs = normalizeRuijieDevices({
    code: 0,
    deviceList: [
      {
        sn: 'G1SC67050001',
        name: 'AC-Utama',
        productClass: 'RG-SC6705-SP',
        commonType: 'AC',
        onlineStatus: 'ON',
        cpuUsage: '28%',
        memUsage: 42,
        temperature: 46,
        softwareVersion: 'RGOS 11.9(6)B12',
        staCount: 112,
      },
      {
        sn: 'G1AP0002',
        name: 'AP-Lt7',
        productClass: 'RG-AP820-L',
        commonType: 'AP',
        onlineStatus: 'OFF',
        cpuUsage: 0,
        memUsage: 0,
        softwareVersion: 'RGOS 11.9(6)B11',
      },
      {
        sn: 'G1AP0003',
        name: 'AP-Lt8',
        productClass: 'RG-AP820-L',
        commonType: 'AP',
        onlineStatus: 'ON',
        cpuUsage: 90,
        memUsage: 55,
        softwareVersion: 'RGOS 11.9(6)B12',
        staCount: 38,
      },
    ],
  });
  const stats = analyzeRuijieDevices(devs);
  assert.equal(stats.total, 3);
  assert.equal(stats.online, 2);
  assert.equal(stats.offline, 1);
  assert.equal(stats.controllers.length, 1);
  assert.equal(stats.highCpu.length, 1);
  assert.equal(stats.totalClients, 150);
  assert.equal(stats.firmwareDrift.length, 1);

  const groups = extractRuijieGroups({
    code: 0,
    data: { groupId: 1, name: 'HQ', subGroups: [{ groupId: 2, name: 'Lt 7' }] },
  });
  assert.equal(groups.length, 2);

  const alarms = normalizeRuijieAlarms({
    code: 0,
    list: [
      { alarmLevel: 'critical', alarmName: 'Device Offline', deviceName: 'AP-Lt7', cleared: false },
      { alarmLevel: 'warning', alarmName: 'High CPU', deviceName: 'AP-Lt8', cleared: false },
      { alarmLevel: 'critical', alarmName: 'Old Alert', deviceName: 'AC-Utama', cleared: true },
    ],
  });
  const aStats = analyzeRuijieAlarms(alarms);
  assert.equal(aStats.activeCount, 2);
  assert.equal(aStats.criticalCount, 1);
  assert.equal(aStats.warningCount, 1);
});

t('parser Ruijie Local RG-SC6705-SP OpenAPI (raw HTTP spasi ganda, token MD5, inventaris AP)', () => {
  const raw = 'HTTP/1.1  200 OK\r\nTransfer-Encoding: chunked\r\n\r\n15\r\n{"code":0,"msg":"ok"}\r\n0\r\n\r\n';
  const parsed = parseRawHttpResponse(raw);
  assert.equal(parsed.statusCode, 200);
  assert.equal(parsed.body, '{"code":0,"msg":"ok"}');

  const tok = buildLocalTokenPayload({ appName: 'checker', apiKey: 'secretkey', timestamp: '1700000000000' });
  assert.equal(tok.appName, 'checker');
  assert.equal(tok.secrecyKey.length, 32);

  const { aps, totalCount } = normalizeLocalApList({
    code: 0,
    data: {
      totalCount: 3,
      list: [
        {
          sn: 'SN1',
          apname: 'AP-LT10-Boardroom',
          model: 'AP850-AR(V3)',
          apgroup: 'AP-LT10',
          ip: '192.168.254.170',
          state: 'Run',
          stanum: 12,
          staLimit: 100,
          onlineTime: 944000,
          offlineCount: 0,
          upflow_kbps: 200,
          downflow_kbps: 1500,
          softwareVersion: 'AP_RGOS 11.9(6)W3B1',
        },
        {
          sn: 'SN2',
          apname: 'AP-LT8-DM',
          model: 'SAP845-SP',
          apgroup: 'AP-LT8',
          ip: '192.168.254.166',
          state: 'Run',
          stanum: 90,
          staLimit: 100,
          onlineTime: 1800,
          offlineCount: 2,
          upflow_kbps: 100,
          downflow_kbps: 500,
          softwareVersion: 'AP_RGOS 11.9(6)W3B3',
        },
        {
          sn: 'SN3',
          apname: 'AP-LT8-Down',
          model: 'SAP845-SP',
          apgroup: 'AP-LT8',
          ip: '192.168.254.169',
          state: 'Quit',
          stanum: 0,
          staLimit: 100,
          onlineTime: 0,
          offlineCount: 1,
          softwareVersion: 'AP_RGOS 11.9(6)W3B1',
        },
      ],
    },
  });
  assert.equal(totalCount, 3);
  const st = analyzeLocalAps(aps);
  assert.equal(st.online, 2);
  assert.equal(st.offline, 1);
  assert.equal(st.totalSta, 102);
  assert.equal(st.nearLimitAps.length, 1);
  assert.equal(st.flappingAps.length, 2);
  assert.equal(st.recentRebootAps.length, 1);
  assert.equal(st.firmwareDrift.length, 1);
  assert.equal(st.totalDownKbps, 2000);
});

const ruijieEmpty = await ruijieProSkill.run();
t('skill Ruijie mengembalikan unconfigured jika kredensial .env belum diisi', () => {
  assert.equal(ruijieEmpty.id, 'ruijie-pro');
  assert.equal(ruijieEmpty.status, 'unconfigured');
});

const {
  assertReadOnlyHttp,
  assertReadOnlySophosXml,
  assertReadOnlyMikrotikCommand,
  assertReadOnlyCliCommand,
  assertReadOnlyCiscoRestconf,
  assertReadOnlyRuijieRequest,
} = await import('./lib/readonly-guard.mjs');
const { RouterOsApiClient } = await import('./lib/mikrotik-api.mjs');

t('penjaga keras read-only memblokir semua operasi tulis/ubah di seluruh perangkat', () => {
  // HTTP dasar
  assert.equal(assertReadOnlyHttp({ method: 'GET', reqPath: '/api/status' }), true);
  assert.throws(() => assertReadOnlyHttp({ method: 'PUT', reqPath: '/api/cfg' }), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyHttp({ method: 'PATCH', reqPath: '/api/cfg' }), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyHttp({ method: 'DELETE', reqPath: '/api/cfg' }), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyHttp({ method: 'POST', reqPath: '/api/cfg', allowPost: false }), { code: 'READ_ONLY_VIOLATION' });

  // Sophos XML API
  assert.equal(assertReadOnlySophosXml('<Request><Login></Login><Get><Interface/></Get></Request>'), true);
  assert.throws(() => assertReadOnlySophosXml('<Request><Set><FirewallRule/></Set></Request>'), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlySophosXml('<Request><Get><Interface/></Get><Remove><NATRule/></Remove></Request>'), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlySophosXml('<Request><Update><Gateway/></Update></Request>'), { code: 'READ_ONLY_VIOLATION' });

  // MikroTik RouterOS Native API (guard + client.command)
  assert.equal(assertReadOnlyMikrotikCommand(['/login', '=name=mde']), true);
  assert.equal(assertReadOnlyMikrotikCommand(['/system/resource/print']), true);
  assert.throws(() => assertReadOnlyMikrotikCommand(['/ip/firewall/filter/add', '=chain=input']), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyMikrotikCommand(['/ip/service/set', '=numbers=api']), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyMikrotikCommand(['/system/reboot']), { code: 'READ_ONLY_VIOLATION' });
  const mtClient = new RouterOsApiClient({ host: '127.0.0.1' });
  assert.throws(() => mtClient.command(['/ip/route/remove', '=.id=*1']), { code: 'READ_ONLY_VIOLATION' });

  // Core Switch Dell OS10 SSH CLI
  assert.equal(assertReadOnlyCliCommand('show ip route', 'Core Switch'), true);
  assert.equal(assertReadOnlyCliCommand('show spanning-tree brief', 'Core Switch'), true);
  assert.throws(() => assertReadOnlyCliCommand('configure terminal', 'Core Switch'), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyCliCommand('write memory', 'Core Switch'), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyCliCommand('reload', 'Core Switch'), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyCliCommand('show version; reload', 'Core Switch'), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyCliCommand('show version > flash:out.txt', 'Core Switch'), { code: 'READ_ONLY_VIOLATION' });

  // Cisco RESTCONF
  assert.equal(assertReadOnlyCiscoRestconf({ method: 'GET', reqPath: '/restconf/data/ietf-interfaces:interfaces' }), true);
  assert.throws(() => assertReadOnlyCiscoRestconf({ method: 'PATCH', reqPath: '/restconf/data/ietf-interfaces:interfaces' }), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyCiscoRestconf({ method: 'GET', reqPath: '/restconf/operations/cisco-ia:save-config' }), { code: 'READ_ONLY_VIOLATION' });

  // Ruijie Local RG-SC6705-SP & Cloud OpenAPI
  assert.equal(assertReadOnlyRuijieRequest({ mode: 'local', method: 'POST', reqPath: '/web/init.lua/common.system.register/getAppToken' }), true);
  assert.equal(assertReadOnlyRuijieRequest({ mode: 'local', method: 'POST', reqPath: '/web/init.lua/ac.ap.ap/getApPermit?Token=abc' }), true);
  assert.throws(() => assertReadOnlyRuijieRequest({ mode: 'local', method: 'POST', reqPath: '/web/init.lua/common.agent.webdo/agentToWebConfig' }), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyRuijieRequest({ mode: 'local', method: 'POST', reqPath: '/web/init.lua/ac.ap.ap/setApConfig' }), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyRuijieRequest({ mode: 'local', method: 'POST', reqPath: '/web/init.lua/ac.ap.ap/deleteAp' }), { code: 'READ_ONLY_VIOLATION' });
  assert.equal(assertReadOnlyRuijieRequest({ mode: 'cloud', method: 'POST', reqPath: '/service/api/oauth20/client/access_token' }), true);
  assert.equal(assertReadOnlyRuijieRequest({ mode: 'cloud', method: 'GET', reqPath: '/service/api/maint/devices' }), true);
  assert.throws(() => assertReadOnlyRuijieRequest({ mode: 'cloud', method: 'POST', reqPath: '/service/api/maint/devices' }), { code: 'READ_ONLY_VIOLATION' });
  assert.throws(() => assertReadOnlyRuijieRequest({ mode: 'cloud', method: 'GET', reqPath: '/service/api/device/reboot' }), { code: 'READ_ONLY_VIOLATION' });
});
console.log(`${n} tes lulus`);
