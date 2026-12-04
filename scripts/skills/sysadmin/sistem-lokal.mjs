// Skill SysAdmin: Kesehatan Sistem & Layanan Lokal
// Inspeksi menyeluruh read-only: CPU load (1m/5m/15m), RAM, kapasitas disk, uptime & interface lokal.
import { execSync } from 'node:child_process';
import os from 'node:os';
import { worstStatus } from '../../lib/net.mjs';

export const sistemLokalSkill = {
  id: 'sistem-lokal',
  agen: 'sysadmin',
  nama: 'System Health Audit',
  perangkat: 'Sistem Lokal',
  deskripsi: 'Audit kesehatan host lokal: CPU load 1m/5m/15m, RAM, disk storage, uptime & interface jaringan',

  async run() {
    const cpus = os.cpus().length || 1;
    const [load1 = 0, load5 = 0, load15 = 0] = os.loadavg();
    const totalGb = os.totalmem() / 1024 ** 3;
    const freeGb = os.freemem() / 1024 ** 3;
    const uptimeH = Math.floor(os.uptime() / 3600);
    const uptimeD = Math.floor(uptimeH / 24);
    const remH = uptimeH % 24;

    let diskPct = null;
    let diskAvail = '-';
    try {
      const out = execSync('df -h /', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      const line = out.trim().split('\n')[1] || '';
      const cols = line.trim().split(/\s+/);
      const capCol = cols.find((c) => /^\d+%$/.test(c));
      if (capCol) diskPct = Number(capCol.replace('%', ''));
      if (cols[3]) diskAvail = cols[3];
    } catch {
      /* abaikan jika df gagal */
    }

    const netIfs = os.networkInterfaces();
    const activeIfNames = Object.entries(netIfs)
      .filter(([, addrs]) => (addrs || []).some((a) => !a.internal && a.family === 'IPv4'))
      .map(([name]) => name);

    const checks = [];
    const mendesak = [];
    const menunggu = [];
    const rekomendasi = [];
    let skor = 100;

    // 1. CPU & Load Average
    if (load1 > cpus * 1.1) {
      skor -= 30;
      checks.push({ area: 'CPU Load', status: 'error', ringkas: `Load kritis ${load1.toFixed(2)} / ${load5.toFixed(2)} / ${load15.toFixed(2)} (${cpus} core)` });
      mendesak.push(`Load CPU sistem tinggi: ${load1.toFixed(2)} pada ${cpus} core`);
      rekomendasi.push('Audit proses terberat (`top`/`ps`) dan batasi beban background di host lokal (SysAdmin)');
    } else if (load1 > cpus * 0.85) {
      skor -= 15;
      checks.push({ area: 'CPU Load', status: 'warn', ringkas: `Load meningkat ${load1.toFixed(2)} / ${load5.toFixed(2)} / ${load15.toFixed(2)} (${cpus} core)` });
      menunggu.push(`Pantau beban CPU host lokal (${load1.toFixed(2)}/${cpus} core)`);
    } else {
      checks.push({ area: 'CPU Load', status: 'ok', ringkas: `Load normal ${load1.toFixed(2)} / ${load5.toFixed(2)} / ${load15.toFixed(2)} (${cpus} core)` });
    }

    // 2. Disk Root
    if (diskPct !== null && diskPct >= 90) {
      skor -= 35;
      checks.push({ area: 'Storage Disk', status: 'error', ringkas: `Disk root kritis ${diskPct}% (sisa ${diskAvail})` });
      mendesak.push(`Disk sistem lokal mencapai ${diskPct}% (sisa ${diskAvail})`);
      rekomendasi.push('Segera bersihkan cache, rotasi log & file sementara karena disk mendekati penuh (SysAdmin)');
    } else if (diskPct !== null && diskPct >= 80) {
      skor -= 15;
      checks.push({ area: 'Storage Disk', status: 'warn', ringkas: `Disk root tinggi ${diskPct}% (sisa ${diskAvail})` });
      menunggu.push(`Disk lokal mencapai ${diskPct}%, jadwalkan pembersihan storage`);
      rekomendasi.push('Jadwalkan pembersihan file lama & rotasi log agar kapasitas disk tetap lega (SysAdmin)');
    } else {
      checks.push({ area: 'Storage Disk', status: 'ok', ringkas: `Disk root ${diskPct ?? '-'}% terpakai (${diskAvail} tersedia)` });
    }

    // 3. RAM & Uptime
    checks.push({
      area: 'RAM & Uptime',
      status: 'ok',
      ringkas: `RAM total ${totalGb.toFixed(1)} GB (free instan ${freeGb.toFixed(1)} GB), uptime ${uptimeD} hari ${remH} jam`,
    });

    // 4. Interface Jaringan Lokal
    if (activeIfNames.length === 0) {
      skor -= 20;
      checks.push({ area: 'Interface Host', status: 'warn', ringkas: 'Tidak ada interface IPv4 non-loopback aktif' });
      menunggu.push('Periksa koneksi jaringan host monitoring lokal');
    } else {
      checks.push({ area: 'Interface Host', status: 'ok', ringkas: `${activeIfNames.length} interface IPv4 aktif (${activeIfNames.slice(0, 3).join(', ')})` });
    }

    if (!menunggu.length && !mendesak.length) {
      menunggu.push('Jadwalkan audit berkala proses terberat & log sistem lokal');
    }

    skor = Math.max(0, Math.min(100, skor));
    const status = worstStatus(checks.map((c) => (c.status === 'info' ? 'ok' : c.status)));

    return {
      id: this.id,
      nama: this.nama,
      perangkat: this.perangkat,
      status,
      skor,
      latency: 0,
      ringkas: `Mesin lokal ${status === 'ok' ? 'sehat' : 'perlu cek'}: disk ${diskPct ?? '-'}% (${diskAvail} bebas), load ${load1.toFixed(2)}/${cpus} core, RAM ${totalGb.toFixed(0)} GB.`,
      detail: `Uptime ${uptimeD} hari ${remH} jam, load ${load1.toFixed(2)}/${load5.toFixed(2)}/${load15.toFixed(2)} (${cpus} core), RAM ${totalGb.toFixed(1)} GB, disk ${diskPct ?? '-'}% (${diskAvail} bebas).`,
      checks,
      menunggu,
      mendesak,
      rekomendasi,
      angka: [
        { label: 'Disk', nilai: diskPct !== null ? `${diskPct}% (${diskAvail})` : diskAvail },
        { label: `Load (${cpus}c)`, nilai: load1.toFixed(2) },
      ],
    };
  },
};
