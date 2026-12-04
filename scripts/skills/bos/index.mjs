// Registry modul skill untuk agen Bos (IT Lead).
import { analisaProSkill } from './analisa-pro.mjs';
import { telegramReportSkill } from './telegram-report.mjs';

export const BOS_SKILLS = [analisaProSkill, telegramReportSkill];

export async function runBos({ jam, stamp, netResults = [], sysResults = [], sendTelegram = true } = {}) {
  const analisa = await analisaProSkill.run({ jam, netResults, sysResults });
  const telegram = await telegramReportSkill.run({
    jam,
    stamp,
    netResults,
    sysResults,
    analisa,
    sendTelegram,
  });

  const results = [analisa, telegram];
  const mendesak = [...(analisa.mendesak || []), ...(telegram.mendesak || [])];

  return {
    agen: 'bos',
    results,
    laporan: {
      ringkasan: analisa.ringkas ?? 'Menunggu hasil analisa lintas agen.',
      menunggu: analisa.menunggu ?? [],
      mendesak,
      angka: (analisa.angka ?? []).slice(0, 1),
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
