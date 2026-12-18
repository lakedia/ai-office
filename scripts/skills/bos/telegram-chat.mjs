// Logika percakapan interaktif Agent Bos via Telegram:
// - Deteksi perintah slash & chat bahasa alami (Indonesia/English)
// - Format jawaban status, rekomendasi, daftar skill & bantuan
// - Opsional: integrasi LLM (Gemini / OpenAI-compatible) jika API key diisi di .env,
//   dengan fallback otomatis ke asisten rule-based bawaan (gratis, tanpa API key).
import https from 'node:https';
import { escapeHtml } from '../../lib/telegram.mjs';

export function detectIntent(rawText) {
  const text = String(rawText || '').trim();
  const low = text.toLowerCase();
  const cmd = low.split(/\s+/)[0]?.split('@')[0] || '';

  if (cmd === '/id') return { type: 'id' };
  if (cmd === '/start' || cmd === '/help' || cmd === '/menu') return { type: 'help' };
  if (cmd === '/cek' || cmd === '/cek_semua' || cmd === '/audit') return { type: 'run_all' };
  if (cmd === '/sophos') return { type: 'run_skill', skillId: 'sophos-pro' };
  if (cmd === '/mikrotik') return { type: 'run_skill', skillId: 'mikrotik-pro' };
  if (cmd === '/coreswitch' || cmd === '/switch') return { type: 'run_skill', skillId: 'coreswitch-pro' };
  if (cmd === '/cisco') return { type: 'run_skill', skillId: 'cisco-pro' };
  if (cmd === '/ruijie') return { type: 'run_skill', skillId: 'ruijie-pro' };
  if (cmd === '/sysadmin' || cmd === '/server') return { type: 'run_skill', skillId: 'sistem-lokal' };
  if (cmd === '/status' || cmd === '/report' || cmd === '/laporan') return { type: 'status' };
  if (cmd === '/rekomendasi' || cmd === '/mendesak') return { type: 'rekomendasi' };
  if (cmd === '/skills') return { type: 'skills' };

  // Deteksi bahasa alami (tanpa slash)
  const wantsRun = /\b(cek|audit|scan|tes|test|periksa|jalankan|refresh)\b/.test(low);
  if (wantsRun && /\bsophos\b/.test(low)) return { type: 'run_skill', skillId: 'sophos-pro' };
  if (wantsRun && /\bmikrotik\b/.test(low)) return { type: 'run_skill', skillId: 'mikrotik-pro' };
  if (wantsRun && /\b(coreswitch|core\s*switch|switch|dell|os10)\b/.test(low)) return { type: 'run_skill', skillId: 'coreswitch-pro' };
  if (wantsRun && /\bcisco\b/.test(low)) return { type: 'run_skill', skillId: 'cisco-pro' };
  if (wantsRun && /\b(ruijie|reyee|sc6705)\b/.test(low)) return { type: 'run_skill', skillId: 'ruijie-pro' };
  if (wantsRun && /\b(server|sysadmin|sistem|lokal|disk|cpu|ram)\b/.test(low)) return { type: 'run_skill', skillId: 'sistem-lokal' };
  if (wantsRun && /\b(semua|all|jaringan|kantor|ulang|sekarang)\b/.test(low)) return { type: 'run_all' };

  if (/\b(rekomendasi|mendesak|prioritas|tindakan|solusi|perbaikan|insiden|masalah)\b/.test(low)) {
    return { type: 'rekomendasi' };
  }
  if (/\b(skill|kemampuan|modul)\b/.test(low)) {
    return { type: 'skills' };
  }
  if (/\b(laporan|report|status|kondisi|ringkasan|gimana|bagaimana)\b/.test(low)) {
    return { type: 'status' };
  }
  if (/^(halo|hai|hi|hello|pagi|siang|sore|malam|bos|help|bantuan|menu)\b/.test(low) && low.length <= 28) {
    return { type: 'help' };
  }

  return { type: 'chat', text };
}

export function formatHelpTelegram(hasLlm = false) {
  return [
    `👔 <b>Halo! Saya Agent Bos (IT Lead)</b>`,
    `Siap bantu pantau NetAdmin (Sophos, MikroTik, Core Switch, Cisco, Ruijie) & SysAdmin langsung dari Telegram.`,
    ``,
    `<b>Perintah Cepat:</b>`,
    `• /status — ringkasan laporan terakhir`,
    `• /cek — jalankan audit menyeluruh semua agen sekarang`,
    `• /sophos — jalankan audit Sophos Professional`,
    `• /mikrotik — jalankan audit MikroTik Professional`,
    `• /coreswitch — jalankan audit Core Switch Dell OS10`,
    `• /cisco — jalankan audit Cisco Professional`,
    `• /ruijie — jalankan audit Ruijie Cloud OpenAPI (SC6705-SP / AP / Switch)`,
    `• /sysadmin — cek kesehatan server/host lokal`,
    `• /rekomendasi — daftar prioritas mendesak & saran perbaikan`,
    `• /skills — lihat semua modul skill tiap agen`,
    ``,
    `💬 <b>Bisa juga chat biasa:</b> <i>"cek sophos"</i>, <i>"apa yang mendesak?"</i>, <i>"gimana kondisi kantor?"</i>` +
      (hasLlm ? ` atau tanya bebas (AI Chat aktif).` : `.`),
  ].join('\n');
}

export function formatRekomendasiTelegram(laporan) {
  const mendesak = laporan?.bos?.mendesak || [];
  const rekom = laporan?.bos?.menunggu || [];
  const lines = [`👔 <b>Prioritas & Rekomendasi — Agent Bos</b>`];

  if (mendesak.length) {
    lines.push('', `🚨 <b>Mendesak:</b>`);
    for (const m of mendesak) lines.push(`• ${escapeHtml(m)}`);
  } else {
    lines.push('', `✅ Tidak ada temuan mendesak saat ini.`);
  }

  if (rekom.length) {
    lines.push('', `🛠️ <b>Langkah Penanggulangan:</b>`);
    rekom.forEach((r, i) => lines.push(`${i + 1}. ${escapeHtml(r)}`));
  }

  return lines.join('\n');
}

const iconFor = (s) => (s === 'ok' ? '🟢' : s === 'warn' ? '🟡' : s === 'error' ? '🔴' : '⚪');

export function formatSkillsListTelegram(laporan) {
  const sections = [
    ['🌐 NetAdmin', laporan?.netadmin?.skills || []],
    ['🖥️ SysAdmin', laporan?.sysadmin?.skills || []],
    ['👔 Bos', laporan?.bos?.skills || []],
  ];
  const lines = [`🧩 <b>Daftar Modul Skill Kantor IT Ops</b>`];
  for (const [title, skills] of sections) {
    lines.push('', `<b>${title}</b>`);
    if (!skills.length) {
      lines.push('• Belum ada data skill.');
      continue;
    }
    for (const s of skills) {
      const skor = typeof s.skor === 'number' ? ` (${s.skor}/100)` : '';
      lines.push(`${iconFor(s.status)} <b>${escapeHtml(s.nama)}</b>${escapeHtml(skor)} — ${escapeHtml(s.ringkas || s.status)}`);
    }
  }
  return lines.join('\n');
}

function postJson(urlStr, headers, bodyObj, timeoutMs = 20000) {
  const u = new URL(urlStr);
  const body = JSON.stringify(bodyObj);
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: u.hostname,
        port: u.port || 443,
        path: `${u.pathname}${u.search}`,
        method: 'POST',
        timeout: timeoutMs,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
          ...headers,
        },
      },
      (res) => {
        let data = '';
        res.setEncoding('utf8');
        res.on('data', (c) => (data += c));
        res.on('end', () => {
          try {
            resolve({ statusCode: res.statusCode ?? 0, data: JSON.parse(data) });
          } catch {
            resolve({ statusCode: res.statusCode ?? 0, data: null });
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

export function hasLlmConfigured(env = process.env) {
  return Boolean(env.GEMINI_API_KEY?.trim() || env.OPENAI_API_KEY?.trim());
}

export async function askBosLlm({ question, laporan, reportMd = '' }) {
  const sysPrompt = [
    'Kamu adalah Agent Bos (IT Lead) di Kantor IT Ops 3D.',
    'Jawab singkat, jelas, praktis dalam Bahasa Indonesia berdasarkan data laporan terbaru di bawah.',
    'Jangan mengarang metrik yang tidak ada di laporan dan jangan pernah meminta/menampilkan password.',
    '',
    'DATA LAPORAN TERBARU (JSON):',
    JSON.stringify(laporan || {}, null, 2).slice(0, 3500),
    reportMd ? `\nRINGKASAN AUDIT:\n${reportMd.slice(0, 3000)}` : '',
  ].join('\n');

  const geminiKey = process.env.GEMINI_API_KEY?.trim();
  if (geminiKey) {
    const model = process.env.GEMINI_MODEL?.trim() || 'gemini-2.5-flash';
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(geminiKey)}`;
    const res = await postJson(url, {}, {
      system_instruction: { parts: [{ text: sysPrompt }] },
      contents: [{ role: 'user', parts: [{ text: question }] }],
      generationConfig: { temperature: 0.3, maxOutputTokens: 700 },
    });
    const out = res.data?.candidates?.[0]?.content?.parts?.map((p) => p.text).join('').trim();
    if (out) return out;
  }

  const openaiKey = process.env.OPENAI_API_KEY?.trim();
  if (openaiKey) {
    const base = (process.env.OPENAI_BASE_URL?.trim() || 'https://api.openai.com/v1').replace(/\/$/, '');
    const model = process.env.OPENAI_MODEL?.trim() || 'gpt-4o-mini';
    const res = await postJson(
      `${base}/chat/completions`,
      { Authorization: `Bearer ${openaiKey}` },
      {
        model,
        temperature: 0.3,
        max_tokens: 700,
        messages: [
          { role: 'system', content: sysPrompt },
          { role: 'user', content: question },
        ],
      }
    );
    const out = res.data?.choices?.[0]?.message?.content?.trim();
    if (out) return out;
  }

  return null;
}

export function buildFallbackChatReply(question, laporan) {
  const bosRingkas = laporan?.bos?.ringkasan || 'Belum ada laporan terbaru.';
  const topRekom = laporan?.bos?.menunggu?.[0];
  const lines = [
    `👔 <b>Bos menerima pesanmu:</b> "${escapeHtml(question.slice(0, 120))}"`,
    ``,
    `📌 <b>Ringkasan saat ini:</b> ${escapeHtml(bosRingkas)}`,
  ];
  if (topRekom) {
    lines.push(`🛠️ <b>Prioritas utama:</b> ${escapeHtml(topRekom)}`);
  }
  lines.push(
    ``,
    `Gunakan /cek untuk audit langsung, /sophos /mikrotik /cisco /sysadmin untuk cek perangkat spesifik, atau /help untuk daftar perintah.`
  );
  return lines.join('\n');
}
