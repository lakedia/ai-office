// Registry modul skill untuk agen NetAdmin.
// Untuk menambah skill baru NetAdmin, buat file baru di folder ini lalu daftarkan di NETADMIN_SKILLS.
import { statusLabel } from '../../lib/net.mjs';
import { ciscoProSkill } from './cisco-pro.mjs';
import { coreswitchProSkill } from './coreswitch-pro.mjs';
import { mikrotikProSkill } from './mikrotik-pro.mjs';
import { ruijieProSkill } from './ruijie-pro.mjs';
import { sophosProSkill } from './sophos-pro.mjs';

export const NETADMIN_SKILLS = [sophosProSkill, mikrotikProSkill, coreswitchProSkill, ciscoProSkill, ruijieProSkill];

export async function runNetAdmin({ jam, skillId } = {}) {
  const selected = skillId ? NETADMIN_SKILLS.filter((s) => s.id === skillId) : NETADMIN_SKILLS;
  const results = await Promise.all(selected.map((s) => s.run({ jam })));

  const okCount = results.filter((r) => r.status === 'ok').length;
  const configuredCount = results.filter((r) => r.status !== 'unconfigured').length;
  const mendesak = results.flatMap((r) => r.mendesak || []);
  const menunggu = results.flatMap((r) => r.menunggu || []);
  if (!menunggu.length) {
    menunggu.push('Semua perangkat jaringan sehat; lanjutkan audit firewall policy & backup konfigurasi');
  }

  const ringkasParts = results.map((r) => `${r.perangkat}: ${statusLabel(r.status)}`);
  const ringkasan = `(${jam}) ${ringkasParts.join(' · ')}.`;

  return {
    agen: 'netadmin',
    results,
    laporan: {
      ringkasan,
      menunggu,
      mendesak,
      angka: [{ label: 'Jaringan OK', nilai: `${okCount}/${configuredCount || results.length} aktif` }],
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
