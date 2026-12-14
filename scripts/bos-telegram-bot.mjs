// Bot Telegram Interaktif untuk Agent Bos (Long-Polling — tidak perlu webhook/server publik).
// Jalankan: npm run bos:telegram
// Kredensial dibaca dari .env dan tidak pernah dikirim ke chat/log.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { executeAudit } from './cek-semua.mjs';
import { loadEnv } from './lib/net.mjs';
import {
  escapeHtml,
  formatLaporanJsonTelegram,
  formatLaporanTelegram,
  formatSkillDetailTelegram,
  sendTelegramMessage,
  telegramApi,
} from './lib/telegram.mjs';
import {
  askBosLlm,
  buildFallbackChatReply,
  detectIntent,
  formatHelpTelegram,
  formatRekomendasiTelegram,
  formatSkillsListTelegram,
  hasLlmConfigured,
} from './skills/bos/telegram-chat.mjs';
import { NETADMIN_SKILLS } from './skills/netadmin/index.mjs';
import { SYSADMIN_SKILLS } from './skills/sysadmin/index.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const envPath = path.join(root, '.env');
const laporanPath = path.join(root, 'src/laporan.json');
const latestReportPath = path.join(root, 'reports/laporan-terbaru.md');

loadEnv(envPath);

const TOKEN = process.env.TELEGRAM_BOT_TOKEN?.trim();
if (!TOKEN) {
  console.error('TELEGRAM_BOT_TOKEN belum diisi di .env.');
  console.error('Langkah singkat:\n  1. Buat bot di @BotFather -> salin token ke TELEGRAM_BOT_TOKEN di .env\n  2. Jalankan ulang `npm run bos:telegram`\n  3. Kirim /id ke bot untuk melihat Chat ID lalu masukkan ke TELEGRAM_CHAT_ID di .env');
  process.exit(1);
}

const allowedSet = new Set(
  [process.env.TELEGRAM_CHAT_ID || '', process.env.TELEGRAM_ALLOWED_CHAT_IDS || '']
    .join(',')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
);

const ALL_SKILLS = [...NETADMIN_SKILLS, ...SYSADMIN_SKILLS];

function readLaporan() {
  try {
    return JSON.parse(fs.readFileSync(laporanPath, 'utf8'));
  } catch {
    return {};
  }
}

function readLatestMd() {
  try {
    return fs.readFileSync(latestReportPath, 'utf8');
  } catch {
    return '';
  }
}

async function handleMessage(msg) {
  const chatId = String(msg.chat?.id ?? '');
  const text = (msg.text || '').trim();
  if (!chatId || !text) return;

  const intent = detectIntent(text);
  const reply = (html) => sendTelegramMessage({ token: TOKEN, chatId, text: html, parseMode: 'HTML', replyToMessageId: msg.message_id });

  // Izinkan /id meski belum di-whitelist supaya pemilik mudah setup TELEGRAM_CHAT_ID
  if (intent.type === 'id') {
    const allowedInfo = allowedSet.has(chatId)
      ? '✅ Chat ID ini sudah terdaftar di whitelist.'
      : 'ℹ️ Masukkan ID ini ke <code>TELEGRAM_CHAT_ID</code> di file <code>.env</code> lalu restart bot.';
    await reply(`🆔 Chat ID kamu: <code>${escapeHtml(chatId)}</code>\n${allowedInfo}`);
    return;
  }

  if (allowedSet.size === 0 || !allowedSet.has(chatId)) {
    console.log(`[BLOCKED] Pesan dari chat_id=${chatId} ditolak (belum terdaftar di TELEGRAM_CHAT_ID / TELEGRAM_ALLOWED_CHAT_IDS).`);
    await reply(
      `🔒 Akses dibatasi hanya untuk pemilik Kantor IT Ops.\nKirim /id untuk melihat Chat ID lalu tambahkan ke <code>TELEGRAM_CHAT_ID</code> di file <code>.env</code>.`
    );
    return;
  }

  await telegramApi(TOKEN, 'sendChatAction', { chat_id: chatId, action: 'typing' }, 8000).catch(() => {});

  if (intent.type === 'help') {
    await reply(formatHelpTelegram(hasLlmConfigured()));
    return;
  }

  if (intent.type === 'status') {
    await reply(formatLaporanJsonTelegram(readLaporan()));
    return;
  }

  if (intent.type === 'rekomendasi') {
    await reply(formatRekomendasiTelegram(readLaporan()));
    return;
  }

  if (intent.type === 'skills') {
    await reply(formatSkillsListTelegram(readLaporan()));
    return;
  }

  if (intent.type === 'run_all') {
    await reply(`⏳ <b>Agent Bos</b> meminta NetAdmin & SysAdmin menjalankan audit menyeluruh sekarang...`);
    await telegramApi(TOKEN, 'sendChatAction', { chat_id: chatId, action: 'typing' }, 8000).catch(() => {});
    try {
      const out = await executeAudit({ sendTelegram: false, silent: true });
      const analisa = out.bosOut.results[0];
      await reply(formatLaporanTelegram({ stamp: out.stamp, netResults: out.netResults, sysResults: out.sysResults, analisa }));
    } catch (err) {
      await reply(`⚠️ Audit gagal:\n<code>${escapeHtml(String(err?.message || err).slice(0, 400))}</code>`);
    }
    return;
  }

  if (intent.type === 'run_skill') {
    const skill = ALL_SKILLS.find((s) => s.id === intent.skillId);
    if (!skill) {
      await reply(`⚠️ Skill <code>${escapeHtml(intent.skillId)}</code> tidak ditemukan.`);
      return;
    }
    await reply(`⏳ Menjalankan skill <b>${escapeHtml(skill.nama)}</b>...`);
    await telegramApi(TOKEN, 'sendChatAction', { chat_id: chatId, action: 'typing' }, 8000).catch(() => {});
    try {
      const out = await executeAudit({ filterSkill: skill.id, sendTelegram: false, silent: true });
      const detail = [...out.netResults, ...out.sysResults].find((r) => r.id === skill.id);
      if (detail) await reply(formatSkillDetailTelegram(detail, out.stamp));
      else await reply(formatLaporanJsonTelegram(out.laporan));
    } catch (err) {
      await reply(`⚠️ Gagal menjalankan skill:\n<code>${escapeHtml(String(err?.message || err).slice(0, 400))}</code>`);
    }
    return;
  }

  // Chat bebas dengan Agent Bos (pakai LLM jika dikonfigurasi, fallback ke rule-based)
  const laporan = readLaporan();
  if (hasLlmConfigured()) {
    try {
      const llmReply = await askBosLlm({
        question: intent.text || text,
        laporan,
        reportMd: readLatestMd(),
      });
      if (llmReply) {
        await reply(`👔 <b>Agent Bos:</b>\n${escapeHtml(llmReply)}`);
        return;
      }
    } catch (err) {
      console.error(`[WARN] LLM gagal (${err?.message || err}), pakai jawaban bawaan.`);
    }
  }

  await reply(buildFallbackChatReply(intent.text || text, laporan));
}

// Daftarkan menu perintah di Telegram
const me = await telegramApi(TOKEN, 'getMe', {}, 10000);
if (!me.ok) {
  console.error(`Gagal verifikasi token bot Telegram: ${me.description || me.statusCode}`);
  process.exit(1);
}

await telegramApi(TOKEN, 'setMyCommands', {
  commands: [
    { command: 'status', description: 'Ringkasan laporan terakhir' },
    { command: 'cek', description: 'Audit menyeluruh semua agen sekarang' },
    { command: 'sophos', description: 'Audit Sophos Professional' },
    { command: 'mikrotik', description: 'Audit MikroTik Professional' },
    { command: 'coreswitch', description: 'Audit Core Switch (Dell OS10)' },
    { command: 'cisco', description: 'Audit Cisco Professional' },
    { command: 'sysadmin', description: 'Cek kesehatan server/host lokal' },
    { command: 'rekomendasi', description: 'Prioritas mendesak & saran perbaikan' },
    { command: 'skills', description: 'Daftar modul skill semua agen' },
    { command: 'help', description: 'Bantuan perintah Agent Bos' },
  ],
}).catch(() => {});

console.log(`🤖 Agent Bos Telegram Bot aktif: @${me.result?.username || 'bot'}`);
console.log(`   Whitelist Chat ID : ${allowedSet.size ? [...allowedSet].join(', ') : '(belum diisi — kirim /id ke bot)'}`);
console.log(`   Mode Chat Bebas   : ${hasLlmConfigured() ? 'AI LLM aktif' : 'Built-in Assistant (isi GEMINI_API_KEY / OPENAI_API_KEY untuk AI bebas)'}`);
console.log('   Tekan Ctrl+C untuk berhenti.');

let running = true;
let offset = 0;
const stop = () => {
  running = false;
  console.log('\nMenghentikan Agent Bos Telegram Bot...');
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

while (running) {
  try {
    const res = await telegramApi(
      TOKEN,
      'getUpdates',
      { offset, timeout: 25, allowed_updates: ['message'] },
      35000
    );
    if (!running) break;
    if (res.ok && Array.isArray(res.result)) {
      for (const upd of res.result) {
        offset = Math.max(offset, (upd.update_id ?? 0) + 1);
        if (upd.message) {
          await handleMessage(upd.message).catch((err) => {
            console.error(`[ERR] Gagal memproses pesan: ${err?.message || err}`);
          });
        }
      }
    } else if (!res.ok) {
      console.error(`[WARN] getUpdates gagal: ${res.description || res.statusCode}`);
      await sleep(3000);
    }
  } catch (err) {
    if (!running) break;
    console.error(`[WARN] Koneksi polling terputus (${err?.code || err?.message}), mencoba lagi...`);
    await sleep(3000);
  }
}
