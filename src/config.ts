/**
 * ✏️ UBAH DI SINI: nama kantor, ruangan, agen, jadwal, dan data contoh.
 * Semua yang tampil di kantor diambil dari file ini. Nama dan angka di bawah fiktif.
 */

import laporanAgen from './laporan.json';
import type { GayaId } from './gaya/daftar';

export const KANTOR = {
  nama: 'Kantor IT Ops',
  /** Baris kecil di bawah nama (mis. nama perusahaan). */
  subjudul: 'Network, System & Analisa Insiden',
};

/**
 * Gaya 3D kantor (lihat README, "Ganti gaya 3D"): 'asli' | 'clay' | 'felt' | 'voxel' | 'vinyl' | 'diorama' | 'kayu' |
 * 'stickman' | 'pulau' | 'toko' | 'menara' | 'taman' | 'gedung30' | 'hologram' | 'angkringan' | 'pecellele' | 'bakso'. Bisa ditimpa lewat ?gaya=<id> atau pemilih di layar.
 */
export const GAYA: GayaId = 'asli';
/** Tombol pemilih gaya di pojok kanan bawah. false = sembunyikan (mis. untuk video final). */
export const TAMPIL_PEMILIH_GAYA = true;

/** Tiga ruangan dari kiri ke kanan. Lebarnya ikut `x0`–`x1` (meter), lantainya `warna`, karpetnya `karpet`. */
export const RUANGAN = [
  { key: 'bizdev', label: 'Network', x0: -7, x1: -1.8, warna: '#e9d9c4', karpet: '#2a9d8f' },
  { key: 'keuangan', label: 'System', x0: -1.8, x1: 2, warna: '#efe3cf', karpet: '#3a86ff' },
  { key: 'studio', label: 'Komando', x0: 2, x1: 7, warna: '#e3d6c6', karpet: '#e4572e' },
] as const;
export type RoomKey = (typeof RUANGAN)[number]['key'];

export interface Agen {
  key: string;
  nama: string;
  /** Tugasnya, satu baris. */
  tugas: string;
  /** Daftar skill profesional yang dimiliki agen (tampil di detail agen). */
  skills?: string[];
  ruang: RoomKey;
  /** Warna baju. */
  warna: string;
  /** Posisi meja (x kiri–kanan −7…7, z belakang–depan −3…3). */
  x: number;
  z: number;
}

/** Tiga agen IT Ops: Network Admin, System Admin, dan Bos (analisa & rekomendasi). */
export const AGEN: Agen[] = [
  {
    key: 'netadmin',
    nama: 'NetAdmin',
    tugas: 'Monitoring Sophos, MikroTik, Core Switch, Cisco & Ruijie',
    skills: ['Sophos Professional', 'MikroTik Professional', 'Core Switch Professional', 'Cisco Professional', 'Ruijie Professional'],
    ruang: 'bizdev',
    warna: '#2a9d8f',
    x: -4.4,
    z: -0.2,
  },
  {
    key: 'sysadmin',
    nama: 'SysAdmin',
    tugas: 'Kesehatan server, storage & layanan',
    skills: ['System Health Audit'],
    ruang: 'keuangan',
    warna: '#3a86ff',
    x: 0.1,
    z: -0.2,
  },
  {
    key: 'bos',
    nama: 'Bos',
    tugas: 'Analisa laporan & rekomendasi penanggulangan',
    skills: ['Incident & Risk Analyst', 'Telegram Report & Chat'],
    ruang: 'studio',
    warna: '#e4572e',
    x: 4.5,
    z: -0.2,
  },
];

export type Aktivitas = 'kerja' | 'laporan' | 'belajar';

/** Jadwal kerja (WIB). `agen: '*'` = semua agen. `hari` 1 = Senin … 7 = Minggu. `menit` = lama tampil. */
export const JADWAL: { agen: string[] | '*'; mulai: string; menit: number; hari: number[]; aktivitas: Aktivitas; label: string }[] = [
  { agen: ['netadmin'], mulai: '07:32', menit: 35, hari: [1, 2, 3, 4, 5], aktivitas: 'kerja', label: 'cek Sophos, MikroTik & Cisco…' },
  { agen: ['sysadmin'], mulai: '07:42', menit: 35, hari: [1, 2, 3, 4, 5], aktivitas: 'kerja', label: 'cek CPU, RAM & disk server…' },
  { agen: ['bos'], mulai: '08:05', menit: 35, hari: [1, 2, 3, 4, 5], aktivitas: 'kerja', label: 'analisa temuan & susun rekomendasi…' },
  { agen: ['netadmin'], mulai: '11:30', menit: 30, hari: [1, 2, 3, 4, 5], aktivitas: 'kerja', label: 'cek status Sophos, MikroTik & Cisco…' },
  { agen: ['netadmin'], mulai: '13:30', menit: 30, hari: [1, 2, 3, 4, 5], aktivitas: 'kerja', label: 'audit trafik, routing & firewall…' },
  { agen: ['sysadmin'], mulai: '14:00', menit: 30, hari: [1, 2, 3, 4, 5], aktivitas: 'kerja', label: 'cek backup & patch layanan…' },
  { agen: ['netadmin', 'sysadmin'], mulai: '15:40', menit: 20, hari: [1, 2, 3, 4, 5], aktivitas: 'laporan', label: 'kirim laporan status ke Bos…' },
  { agen: ['bos'], mulai: '15:50', menit: 25, hari: [1, 2, 3, 4, 5], aktivitas: 'laporan', label: 'menyusun rekomendasi perbaikan…' },
  { agen: '*', mulai: '20:00', menit: 120, hari: [1, 2, 3, 4, 5, 6, 7], aktivitas: 'belajar', label: 'evaluasi insiden & hardening…' },
];

/** Jam kantor: di luar jadwal, agen "siap menerima perintah" (atau ngopi, lihat papan, ngobrol). */
export const JAM_KANTOR = { buka: '07:30', tutup: '18:00' };

export interface SkillStatus {
  id: string;
  nama: string;
  status: 'ok' | 'warn' | 'error' | 'unconfigured';
  ringkas?: string;
  skor?: number | null;
}

export interface Laporan {
  /** Ringkasan hari ini (gelembung di atas kepala). */
  ringkasan?: string;
  /** Butir yang menunggu keputusanmu (tanda "!" dan Mission Board). */
  menunggu?: string[];
  /** Butir mendesak (mejanya berkedip). */
  mendesak?: string[];
  /** Angka hari ini (Mission Board). Jangan isi nominal uang kalau videonya mau dibagikan. */
  angka?: { label: string; nilai: string }[];
  /** Status per modul skill agen (diisi otomatis oleh scripts/cek-semua.mjs). */
  skills?: SkillStatus[];
}

/**
 * Laporan hari ini per agen. Ini data contoh; untuk data asli, isi dari API/JSON agenmu (lihat README, "Sambungkan agen
 * asli").
 */
export const LAPORAN: Record<string, Laporan> = laporanAgen as Record<string, Laporan>;

/** Timelapse: satu hari dalam tiga babak (detik = lama tiap babak di video). */
export const BABAK = [
  { dari: '07:28', sampai: '08:44', detik: 12, judul: 'Pagi · cek jaringan, server & analisa' },
  { dari: '15:36', sampai: '16:15', detik: 9, judul: 'Sore · laporan & rekomendasi perbaikan' },
  { dari: '19:52', sampai: '20:26', detik: 9, judul: 'Malam · evaluasi & hardening' },
];
