// Orkestrator monitoring terpadu berbasis modul skill per agen:
// - NetAdmin : scripts/skills/netadmin/ (Sophos Professional, MikroTik Professional, Cisco Professional)
// - SysAdmin : scripts/skills/sysadmin/ (System Health Audit)
// - Bos      : scripts/skills/bos/      (Incident & Risk Analyst, Telegram Report & Chat)
//
// Penggunaan:
//   npm run cek:semua                       -> jalankan semua modul skill seluruh agen
//   npm run bos:kirim                       -> jalankan semua audit & kirim report via Telegram
//   node scripts/cek-semua.mjs --agen=netadmin
//   node scripts/cek-semua.mjs --skill=sophos-pro
//   node scripts/cek-semua.mjs --no-telegram
//
// Output:
//   1) src/laporan.json (tampil real-time di dashboard Kantor AI 3D)
//   2) reports/laporan-terbaru.md & reports/laporan-YYYY-MM-DD.md (arsip report menyeluruh)
//   3) Telegram report (opsional, jika TELEGRAM_BOT_TOKEN & TELEGRAM_CHAT_ID diisi di .env)
// Kredensial dibaca dari .env dan TIDAK pernah ditulis ke report atau log.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadEnv, nowStamp, statusBadge } from './lib/net.mjs';
import { runBos } from './skills/bos/index.mjs';
import { NETADMIN_SKILLS, runNetAdmin } from './skills/netadmin/index.mjs';
import { SYSADMIN_SKILLS, runSysAdmin } from './skills/sysadmin/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const root = path.resolve(path.dirname(__filename), '..');
const envPath = path.join(root, '.env');
const laporanPath = path.join(root, 'src/laporan.json');
const reportsDir = path.join(root, 'reports');

function readLaporan() {
  try {
    return JSON.parse(fs.readFileSync(laporanPath, 'utf8'));
  } catch {
    return {};
  }
}

const checkIcon = (s) => (s === 'ok' ? 'OK' : s === 'warn' ? 'WARN' : s === 'error' ? 'ERROR' : 'INFO');

function renderSkillSection(r) {
  const skorTxt = typeof r.skor === 'number' ? ` · Skor **${r.skor}/100**` : '';
  const latTxt = typeof r.latency === 'number' && r.latency > 0 ? ` · Latensi ${r.latency} ms` : '';
  const rows = (r.checks || []).map((c) => `| ${c.area} | ${checkIcon(c.status)} | ${c.ringkas} |`).join('\n');
  return `### ${r.nama} (${statusBadge(r.status)}${skorTxt}${latTxt})
- **Ringkasan:** ${r.ringkas}
- **Detail:** ${r.detail}

| Area Audit | Status | Hasil |
|---|---|---|
${rows || '| Ringkas | INFO | Tidak ada sub-audit |'}
`;
}

export async function executeAudit({ filterAgen = null, filterSkill = null, sendTelegram = true, silent = false } = {}) {
  loadEnv(envPath);
  const { jam, tgl, stamp } = nowStamp();

  const isNetSkill = filterSkill ? NETADMIN_SKILLS.some((s) => s.id === filterSkill) : false;
  const isSysSkill = filterSkill ? SYSADMIN_SKILLS.some((s) => s.id === filterSkill) : false;

  if (filterSkill && !isNetSkill && !isSysSkill) {
    const valid = [...NETADMIN_SKILLS, ...SYSADMIN_SKILLS].map((s) => s.id).join(', ');
    throw new Error(`Skill "${filterSkill}" tidak ditemukan. Pilihan: ${valid}`);
  }

  const shouldRunNet = (!filterAgen || filterAgen === 'netadmin') && (!filterSkill || isNetSkill);
  const shouldRunSys = (!filterAgen || filterAgen === 'sysadmin') && (!filterSkill || isSysSkill);

  const [netOut, sysOut] = await Promise.all([
    shouldRunNet ? runNetAdmin({ jam, skillId: isNetSkill ? filterSkill : undefined }) : Promise.resolve(null),
    shouldRunSys ? runSysAdmin({ jam, skillId: isSysSkill ? filterSkill : undefined }) : Promise.resolve(null),
  ]);

  const netResults = netOut?.results ?? [];
  const sysResults = sysOut?.results ?? [];
  const bosOut = await runBos({ jam, stamp, netResults, sysResults, sendTelegram });

  const prev = readLaporan();
  const nextLaporan = {
    netadmin: netOut ? netOut.laporan : prev.netadmin,
    sysadmin: sysOut ? sysOut.laporan : prev.sysadmin,
    bos: bosOut.laporan,
  };

  if (isNetSkill && prev.netadmin?.skills && netOut) {
    const updatedMap = new Map(prev.netadmin.skills.map((s) => [s.id, s]));
    for (const s of netOut.laporan.skills) updatedMap.set(s.id, s);
    nextLaporan.netadmin.skills = [...updatedMap.values()];
  }

  fs.writeFileSync(laporanPath, `${JSON.stringify(nextLaporan, null, 2)}\n`, 'utf8');

  fs.mkdirSync(reportsDir, { recursive: true });
  const okNet = netResults.filter((r) => r.status === 'ok').length;
  const confNet = netResults.filter((r) => r.status !== 'unconfigured').length;

  const md = `# Laporan Audit Menyeluruh IT Ops (Skill Modules)

- **Waktu cek:** ${stamp}
- **Mode:** ${filterSkill ? `Skill \`${filterSkill}\`` : filterAgen ? `Agen \`${filterAgen}\`` : 'Semua Agen & Skill'}
- **Ringkasan Jaringan:** ${okNet} OK dari ${netResults.length} skill (${confNet} terkonfigurasi)
- **Dashboard 3D:** \`src/laporan.json\` (otomatis tersinkron ke browser)

---

## 1. Agen NetAdmin — Audit Perangkat Jaringan Profesional

${netResults.length ? netResults.map(renderSkillSection).join('\n') : '_Tidak dijalankan pada sesi ini._\n'}
---

## 2. Agen SysAdmin — Audit Sistem & Layanan

${sysResults.length ? sysResults.map(renderSkillSection).join('\n') : '_Tidak dijalankan pada sesi ini._\n'}
---

## 3. Agen Bos (IT Lead) — Analisa, Rekomendasi & Telegram

- **Analisa:** ${bosOut.laporan.ringkasan}
- **Prioritas Mendesak:** ${bosOut.laporan.mendesak.length ? bosOut.laporan.mendesak.join('; ') : 'Tidak ada insiden kritis'}

${bosOut.results.map(renderSkillSection).join('\n')}
### Rekomendasi Penanggulangan & Perbaikan
${bosOut.laporan.menunggu.map((r, i) => `${i + 1}. ${r}`).join('\n')}
`;

  const latestMd = path.join(reportsDir, 'laporan-terbaru.md');
  const dailyMd = path.join(reportsDir, `laporan-${tgl}.md`);
  fs.writeFileSync(latestMd, md, 'utf8');
  fs.writeFileSync(dailyMd, md, 'utf8');

  if (!silent) {
    console.log(`=== Laporan Audit IT Ops (${stamp}) ===`);
    for (const r of netResults) {
      const skor = typeof r.skor === 'number' ? ` (skor ${r.skor}/100)` : '';
      console.log(`- [NetAdmin] ${r.nama}: [${statusBadge(r.status)}]${skor} ${r.ringkas}`);
    }
    for (const r of sysResults) {
      console.log(`- [SysAdmin] ${r.nama}: [${statusBadge(r.status)}] ${r.ringkas}`);
    }
    for (const r of bosOut.results) {
      console.log(`- [Bos] ${r.nama}: [${statusBadge(r.status)}] ${r.ringkas}`);
    }
    console.log(`File report diperbarui:\n  1. ${laporanPath}\n  2. ${latestMd}\n  3. ${dailyMd}`);
  }

  return { jam, tgl, stamp, netResults, sysResults, bosOut, laporan: nextLaporan };
}

// Jalankan sebagai CLI bila dipanggil langsung
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  loadEnv(envPath);
  const args = process.argv.slice(2);
  const argVal = (prefix) => args.find((a) => a.startsWith(prefix))?.slice(prefix.length).trim() || null;
  const filterAgen = argVal('--agen=');
  const filterSkill = argVal('--skill=');
  const forceTelegram = args.includes('--telegram');
  const noTelegram = args.includes('--no-telegram');
  const sendTelegram = !noTelegram && (forceTelegram || process.env.TELEGRAM_AUTO_SEND !== '0');

  try {
    await executeAudit({ filterAgen, filterSkill, sendTelegram });
  } catch (err) {
    console.error(err?.message || err);
    process.exit(1);
  }
}
