// Skill Bos (IT Lead): Analisa Lintas Agen & Rekomendasi Penanggulangan
// Mengkorelasikan seluruh hasil skill NetAdmin & SysAdmin, menghitung skor kesehatan,
// memprioritaskan insiden, dan menyusun rekomendasi penanggulangan yang dapat ditindaklanjuti.
export const analisaProSkill = {
  id: 'analisa-pro',
  agen: 'bos',
  nama: 'Incident & Risk Analyst',
  perangkat: 'IT Ops',
  deskripsi: 'Korelasi laporan NetAdmin & SysAdmin, penilaian skor kesehatan & rekomendasi penanggulangan',

  async run({ jam, netResults = [], sysResults = [] }) {
    const all = [...netResults, ...sysResults];
    const netOk = netResults.filter((r) => r.status === 'ok').length;
    const errItems = all.filter((r) => r.status === 'error');
    const warnItems = all.filter((r) => r.status === 'warn');
    const unconfItems = all.filter((r) => r.status === 'unconfigured');

    const scored = all.filter((r) => typeof r.skor === 'number');
    const avgSkor = scored.length ? Math.round(scored.reduce((s, r) => s + r.skor, 0) / scored.length) : null;

    const mendesak = [];
    if (errItems.length) {
      mendesak.push(`Prioritas P1: gangguan pada ${errItems.map((r) => r.perangkat).join(', ')}`);
    }
    if (warnItems.length) {
      mendesak.push(`Prioritas P2: tindak lanjuti peringatan/izin pada ${warnItems.map((r) => r.perangkat).join(', ')}`);
    }

    // Gabungkan rekomendasi unik dari semua skill (urutkan error -> warn -> unconfigured)
    const order = { error: 0, warn: 1, unconfigured: 2, ok: 3 };
    const sorted = [...all].sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9));
    const rekom = [];
    const seen = new Set();
    for (const r of sorted) {
      for (const rec of r.rekomendasi || []) {
        if (!seen.has(rec)) {
          seen.add(rec);
          rekom.push(rec);
        }
      }
    }

    if (rekom.length < 3) {
      rekom.push('Lakukan backup konfigurasi rutin Sophos, MikroTik, dan Cisco setelah setiap perubahan (NetAdmin)');
    }
    if (rekom.length < 3) {
      rekom.push('Pertahankan jadwal monitoring otomatis & evaluasi log keamanan mingguan lintas perangkat (Bos)');
    }

    let ringkasan;
    if (errItems.length) {
      ringkasan = `Analisa (${jam}): gangguan di ${errItems.map((r) => r.perangkat).join(', ')}. Rekomendasi: pulihkan koneksi & cek failover.`;
    } else if (warnItems.length || unconfItems.length) {
      ringkasan = `Analisa (${jam}): ${netOk}/${netResults.length} jaringan OK${avgSkor !== null ? ` (skor ${avgSkor}/100)` : ''}; selesaikan izin API & hardening.`;
    } else {
      ringkasan = `Analisa (${jam}): Sophos, MikroTik, Cisco & server sehat (skor ${avgSkor ?? 100}/100). Lanjutkan audit & backup rutin.`;
    }

    const status = errItems.length ? 'error' : warnItems.length || unconfItems.length ? 'warn' : 'ok';
    const checks = [
      {
        area: 'Skor Infrastruktur',
        status: avgSkor !== null && avgSkor < 60 ? 'warn' : 'ok',
        ringkas: avgSkor !== null ? `Skor rata-rata ${avgSkor}/100 dari ${scored.length} modul aktif` : 'Belum ada modul terkonfigurasi',
      },
      {
        area: 'Klasifikasi Temuan',
        status: errItems.length ? 'error' : warnItems.length ? 'warn' : 'ok',
        ringkas: `${errItems.length} gangguan (P1), ${warnItems.length} peringatan (P2), ${unconfItems.length} belum diisi`,
      },
    ];

    return {
      id: this.id,
      nama: this.nama,
      perangkat: this.perangkat,
      status,
      skor: avgSkor,
      latency: 0,
      ringkas: ringkasan,
      detail: `${checks.map((c) => c.ringkas).join(' · ')}.`,
      checks,
      menunggu: rekom.slice(0, 5),
      mendesak,
      rekomendasi: rekom.slice(0, 5),
      angka: [
        { label: 'Rekomendasi', nilai: `${Math.min(rekom.length, 5)} aksi` },
        ...(avgSkor !== null ? [{ label: 'Skor Ops', nilai: `${avgSkor}/100` }] : []),
      ],
    };
  },
};
