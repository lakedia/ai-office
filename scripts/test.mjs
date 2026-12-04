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
const { SYSADMIN_SKILLS } = await import('./skills/sysadmin/index.mjs');
const { BOS_SKILLS, runBos } = await import('./skills/bos/index.mjs');
const { detectIntent } = await import('./skills/bos/telegram-chat.mjs');
const { formatLaporanTelegram } = await import('./lib/telegram.mjs');

t('modul skill per agen lengkap', () => {
  assert.deepEqual(
    NETADMIN_SKILLS.map((s) => s.id),
    ['sophos-pro', 'mikrotik-pro', 'cisco-pro']
  );
  assert.equal(SYSADMIN_SKILLS.length >= 1, true);
  assert.deepEqual(
    BOS_SKILLS.map((s) => s.id),
    ['analisa-pro', 'telegram-report']
  );
  const desks = O.officeDesks(1, '10:00');
  const netDesk = desks.find((d) => d.agen.key === 'netadmin');
  assert.equal(netDesk.skills.length, 3);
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
console.log(`${n} tes lulus`);
