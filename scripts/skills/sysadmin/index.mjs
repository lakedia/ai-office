// Registry modul skill untuk agen SysAdmin.
// Untuk menambah skill baru SysAdmin (mis. cek-docker, cek-backup), buat file di folder ini lalu daftarkan di SYSADMIN_SKILLS.
import { sistemLokalSkill } from './sistem-lokal.mjs';

export const SYSADMIN_SKILLS = [sistemLokalSkill];

export async function runSysAdmin({ jam, skillId } = {}) {
  const selected = skillId ? SYSADMIN_SKILLS.filter((s) => s.id === skillId) : SYSADMIN_SKILLS;
  const results = await Promise.all(selected.map((s) => s.run({ jam })));

  const primary = results[0];
  const mendesak = results.flatMap((r) => r.mendesak || []);
  const menunggu = results.flatMap((r) => r.menunggu || []);
  const angka = results.flatMap((r) => r.angka || []).slice(0, 2);

  return {
    agen: 'sysadmin',
    results,
    laporan: {
      ringkasan: primary?.ringkas ?? 'Belum ada hasil audit SysAdmin.',
      menunggu,
      mendesak,
      angka,
      skills: results.map((r) => ({
        id: r.id,
        nama: r.nama,
        status: r.status,
        ringkas: r.ringkas,
        skor: r.skor,
      })),
    },
  };
}
