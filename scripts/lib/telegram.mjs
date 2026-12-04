// Helper Telegram Bot API (pure Node.js https, tanpa dependensi eksternal).
// Token dan chat ID dibaca dari .env dan tidak pernah ditulis ke laporan/log.
import https from 'node:https';
import { statusBadge } from './net.mjs';

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

export function telegramApi(token, method, payload = {}, timeoutMs = 35000) {
  const body = JSON.stringify(payload);
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: 'api.telegram.org',
        port: 443,
        path: `/bot${token}/${method}`,
        method: 'POST',
        timeout: timeoutMs,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
        },
      },
      (res) => {
        let data = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          try {
            const parsed = JSON.parse(data);
            resolve({ statusCode: res.statusCode ?? 0, ...parsed });
          } catch {
            resolve({ statusCode: res.statusCode ?? 0, ok: false, description: data.slice(0, 160) });
          }
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error('ETIMEDOUT')));
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

function chunkText(text, maxLen = 3900) {
  if (text.length <= maxLen) return [text];
  const chunks = [];
  let rest = text;
  while (rest.length > maxLen) {
    let cut = rest.lastIndexOf('\n', maxLen);
    if (cut < maxLen * 0.5) cut = maxLen;
    chunks.push(rest.slice(0, cut));
    rest = rest.slice(cut).replace(/^\n+/, '');
  }
  if (rest) chunks.push(rest);
  return chunks;
}

export async function sendTelegramMessage({ token, chatId, text, parseMode = 'HTML', replyToMessageId }) {
  const parts = chunkText(text, 3900);
  let lastRes = null;
  for (let i = 0; i < parts.length; i++) {
    const payload = {
      chat_id: chatId,
      text: parts[i],
      parse_mode: parseMode,
      disable_web_page_preview: true,
    };
    if (i === 0 && replyToMessageId) payload.reply_to_message_id = replyToMessageId;
    lastRes = await telegramApi(token, 'sendMessage', payload, 15000);
    if (!lastRes.ok) return lastRes;
  }
  return lastRes;
}

const iconFor = (status) =>
  status === 'ok' ? '🟢' : status === 'warn' ? '🟡' : status === 'error' ? '🔴' : '⚪';

export function formatLaporanTelegram({ stamp, netResults = [], sysResults = [], analisa }) {
  const lines = [];
  lines.push(`🏢 <b>Laporan IT Ops — Agent Bos</b>`);
  lines.push(`🕒 ${escapeHtml(stamp)}`);
  if (analisa?.ringkas) {
    lines.push('');
    lines.push(`📋 <b>Analisa Bos:</b> ${escapeHtml(analisa.ringkas)}`);
  }

  if (netResults.length) {
    lines.push('');
    lines.push(`🌐 <b>NetAdmin (Jaringan)</b>`);
    for (const r of netResults) {
      const skor = typeof r.skor === 'number' ? ` (${r.skor}/100)` : '';
      lines.push(`${iconFor(r.status)} <b>${escapeHtml(r.nama)}</b>${escapeHtml(skor)}: ${escapeHtml(r.ringkas)}`);
    }
  }

  if (sysResults.length) {
    lines.push('');
    lines.push(`🖥️ <b>SysAdmin (Sistem)</b>`);
    for (const r of sysResults) {
      lines.push(`${iconFor(r.status)} <b>${escapeHtml(r.nama)}</b>: ${escapeHtml(r.ringkas)}`);
    }
  }

  const mendesak = analisa?.mendesak || [];
  if (mendesak.length) {
    lines.push('');
    lines.push(`🚨 <b>Prioritas Mendesak</b>`);
    for (const m of mendesak) lines.push(`• ${escapeHtml(m)}`);
  }

  const rekom = analisa?.menunggu || [];
  if (rekom.length) {
    lines.push('');
    lines.push(`🛠️ <b>Rekomendasi Penanggulangan</b>`);
    rekom.slice(0, 5).forEach((r, i) => lines.push(`${i + 1}. ${escapeHtml(r)}`));
  }

  return lines.join('\n');
}

export function formatSkillDetailTelegram(r, stamp) {
  const lines = [];
  const skor = typeof r.skor === 'number' ? ` · Skor <b>${r.skor}/100</b>` : '';
  lines.push(`${iconFor(r.status)} <b>${escapeHtml(r.nama)}</b> (${escapeHtml(statusBadge(r.status))}${skor})`);
  if (stamp) lines.push(`🕒 ${escapeHtml(stamp)}`);
  lines.push(`📝 ${escapeHtml(r.ringkas)}`);

  if (r.checks?.length) {
    lines.push('');
    lines.push(`<b>Hasil Audit Menyeluruh:</b>`);
    for (const c of r.checks) {
      lines.push(`${iconFor(c.status === 'info' ? 'unconfigured' : c.status)} <b>${escapeHtml(c.area)}:</b> ${escapeHtml(c.ringkas)}`);
    }
  }

  if (r.mendesak?.length) {
    lines.push('');
    lines.push(`🚨 <b>Mendesak:</b>`);
    for (const m of r.mendesak) lines.push(`• ${escapeHtml(m)}`);
  }

  if (r.rekomendasi?.length) {
    lines.push('');
    lines.push(`🛠️ <b>Rekomendasi:</b>`);
    r.rekomendasi.forEach((rec, i) => lines.push(`${i + 1}. ${escapeHtml(rec)}`));
  }

  return lines.join('\n');
}

export function formatLaporanJsonTelegram(laporan) {
  const lines = [];
  lines.push(`🏢 <b>Status Terakhir Kantor IT Ops</b>`);

  if (laporan?.bos?.ringkasan) {
    lines.push('');
    lines.push(`👔 <b>Bos:</b> ${escapeHtml(laporan.bos.ringkasan)}`);
  }

  if (laporan?.netadmin) {
    lines.push('');
    lines.push(`🌐 <b>NetAdmin:</b> ${escapeHtml(laporan.netadmin.ringkasan || '-')}`);
    for (const s of laporan.netadmin.skills || []) {
      const skor = typeof s.skor === 'number' ? ` (${s.skor}/100)` : '';
      lines.push(`  ${iconFor(s.status)} ${escapeHtml(s.nama)}${escapeHtml(skor)} — ${escapeHtml(s.ringkas || s.status)}`);
    }
  }

  if (laporan?.sysadmin) {
    lines.push('');
    lines.push(`🖥️ <b>SysAdmin:</b> ${escapeHtml(laporan.sysadmin.ringkasan || '-')}`);
  }

  const mendesak = laporan?.bos?.mendesak || [];
  if (mendesak.length) {
    lines.push('');
    lines.push(`🚨 <b>Mendesak:</b>`);
    for (const m of mendesak) lines.push(`• ${escapeHtml(m)}`);
  }

  const rekom = laporan?.bos?.menunggu || [];
  if (rekom.length) {
    lines.push('');
    lines.push(`🛠️ <b>Rekomendasi:</b>`);
    rekom.slice(0, 5).forEach((r, i) => lines.push(`${i + 1}. ${escapeHtml(r)}`));
  }

  return lines.join('\n');
}
