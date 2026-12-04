// Skill Bos (IT Lead): Kirim Laporan IT Ops ke Telegram
// Membaca TELEGRAM_BOT_TOKEN & TELEGRAM_CHAT_ID dari .env (tidak pernah dicatat di report).
import { formatLaporanTelegram, sendTelegramMessage } from '../../lib/telegram.mjs';

export const telegramReportSkill = {
  id: 'telegram-report',
  agen: 'bos',
  nama: 'Telegram Report & Chat',
  perangkat: 'Telegram',
  deskripsi: 'Kirim ringkasan laporan audit & rekomendasi IT Ops ke Telegram serta melayani chat interaktif',

  async run({ jam, stamp, netResults = [], sysResults = [], analisa, sendTelegram = true } = {}) {
    const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
    const chatId = process.env.TELEGRAM_CHAT_ID?.trim();

    if (!token || !chatId) {
      return {
        id: this.id,
        nama: this.nama,
        perangkat: this.perangkat,
        status: 'unconfigured',
        skor: null,
        latency: null,
        ringkas: 'Belum dikonfigurasi di .env (TELEGRAM_BOT_TOKEN & TELEGRAM_CHAT_ID)',
        detail: 'Isi TELEGRAM_BOT_TOKEN dan TELEGRAM_CHAT_ID di .env agar Bos bisa mengirim laporan & melayani chat Telegram.',
        checks: [{ area: 'Konfigurasi Bot', status: 'info', ringkas: 'Token/Chat ID Telegram belum diisi di .env' }],
        menunggu: ['Isi TELEGRAM_BOT_TOKEN & TELEGRAM_CHAT_ID di file .env untuk mengaktifkan laporan & chat Bos'],
        mendesak: [],
        rekomendasi: ['Lengkapi TELEGRAM_BOT_TOKEN & TELEGRAM_CHAT_ID di .env agar Bos bisa kirim report via Telegram (Bos)'],
        angka: [],
      };
    }

    if (!sendTelegram) {
      return {
        id: this.id,
        nama: this.nama,
        perangkat: this.perangkat,
        status: 'ok',
        skor: 100,
        latency: 0,
        ringkas: 'Siap (pengiriman otomatis dilewati pada sesi ini)',
        detail: 'Konfigurasi Telegram tersedia; kirim manual lewat `npm run bos:kirim` atau chat via `npm run bos:telegram`.',
        checks: [{ area: 'Pengiriman Telegram', status: 'info', ringkas: 'Dilewati (--no-telegram atau TELEGRAM_AUTO_SEND=0)' }],
        menunggu: [],
        mendesak: [],
        rekomendasi: [],
        angka: [],
      };
    }

    const text = formatLaporanTelegram({
      stamp: stamp || `${jam || '-'} WIB`,
      netResults,
      sysResults,
      analisa,
    });

    const t0 = Date.now();
    try {
      const res = await sendTelegramMessage({ token, chatId, text, parseMode: 'HTML' });
      const latency = Date.now() - t0;

      if (res?.ok) {
        return {
          id: this.id,
          nama: this.nama,
          perangkat: this.perangkat,
          status: 'ok',
          skor: 100,
          latency,
          ringkas: `Laporan terkirim ke Telegram (${jam || 'baru saja'}, ${latency} ms)`,
          detail: `Telegram Bot API menerima pesan (message_id: ${res.result?.message_id ?? '-'}) dalam ${latency} ms.`,
          checks: [{ area: 'Pengiriman Telegram', status: 'ok', ringkas: `Terkirim (${latency} ms)` }],
          menunggu: [],
          mendesak: [],
          rekomendasi: [],
          angka: [],
        };
      }

      const desc = res?.description || `HTTP ${res?.statusCode || 0}`;
      return {
        id: this.id,
        nama: this.nama,
        perangkat: this.perangkat,
        status: 'warn',
        skor: 40,
        latency,
        ringkas: `Gagal kirim Telegram: ${desc.slice(0, 60)}`,
        detail: `Telegram Bot API menolak pesan: ${desc}. Periksa token bot, chat ID, dan pastikan kamu sudah menekan /start pada bot.`,
        checks: [{ area: 'Pengiriman Telegram', status: 'warn', ringkas: `Ditolak: ${desc}` }],
        menunggu: ['Pastikan kamu sudah /start bot Telegram dan TELEGRAM_CHAT_ID di .env benar'],
        mendesak: [`Pengiriman report Telegram gagal: ${desc.slice(0, 60)}`],
        rekomendasi: ['Verifikasi TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID & kirim /start ke bot Telegram (Bos)'],
        angka: [],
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
        ringkas: `Gagal terhubung ke Telegram (${code})`,
        detail: `Tidak dapat menghubungi api.telegram.org (${code}). Periksa koneksi internet/proxy mesin monitoring.`,
        checks: [{ area: 'Konektivitas Telegram', status: 'error', ringkas: `Gagal terhubung (${code})` }],
        menunggu: ['Periksa koneksi internet ke api.telegram.org untuk pengiriman laporan Bos'],
        mendesak: [`Koneksi bot Telegram gagal (${code})`],
        rekomendasi: [`Periksa akses keluar HTTPS ke api.telegram.org agar Bos dapat mengirim report (${code}) (Bos)`],
        angka: [],
      };
    }
  },
};
