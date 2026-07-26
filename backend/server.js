require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const db = require('./db');

const app = express();
app.use(express.json());

const FORWARD_CHANNELS = (process.env.FORWARD_CHANNELS || 'telegram')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const PROVISIONING_KEY = process.env.PROVISIONING_KEY;

// Если задано — команды бота (/online, /revoke) работают только в этих чатах.
// Например ваш личный чат с ботом или закрытая админ-группа. Оставьте пустым,
// чтобы разрешить из любого чата (не рекомендуется для продакшена).
const ALLOWED_TELEGRAM_CHAT_IDS = (process.env.ALLOWED_TELEGRAM_CHAT_IDS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

// Телефон считается "онлайн", если пинговался не более этого числа минут назад.
// Пинг раз в 5 минут + запас на задержки сети/системы.
const ONLINE_THRESHOLD_MINUTES = Number(process.env.ONLINE_THRESHOLD_MINUTES || 12);

// --- Telegram ---
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const TELEGRAM_DEFAULT_CHAT_ID = process.env.TELEGRAM_DEFAULT_CHAT_ID;

async function telegramApi(method, payload) {
  const url = `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/${method}`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return res.json();
}

async function sendTelegram({ chatId, text }) {
  const targetChatId = chatId || TELEGRAM_DEFAULT_CHAT_ID;
  if (!TELEGRAM_BOT_TOKEN || !targetChatId) {
    throw new Error('TELEGRAM_BOT_TOKEN или chat_id не настроены');
  }
  const data = await telegramApi('sendMessage', { chat_id: targetChatId, text, parse_mode: 'HTML' });
  if (!data.ok) throw new Error(`Telegram API error: ${data.description || 'unknown'}`);
}

// --- Почта (опционально) ---
const transporter = FORWARD_CHANNELS.includes('email')
  ? nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 465),
      secure: process.env.SMTP_SECURE !== 'false',
      auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
    })
  : null;

// --- Утилиты ---
function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function minutesAgo(isoString) {
  if (!isoString) return null;
  const diffMs = Date.now() - new Date(isoString + 'Z').getTime();
  return Math.floor(diffMs / 60000);
}

function formatAgo(mins) {
  if (mins === null) return 'ещё не выходил на связь';
  if (mins < 1) return 'только что';
  if (mins < 60) return `${mins} мин назад`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours} ч назад`;
  const days = Math.floor(hours / 24);
  return `${days} дн назад`;
}

// Лёгкая защита от дублей (например, повторная отправка после сбоя сети на
// телефоне уже после того, как сервер получил СМС, но не успел ответить).
// Хранится только в памяти процесса, ничего не пишется на диск, и запись
// сама исчезает через пару минут — это не "история СМС", а просто анти-дребезг.
const recentDedupe = new Map(); // key -> timestamp
function isDuplicate(deviceId, sender, body) {
  const key = `${deviceId}:${sha256(sender + '|' + body)}`;
  const now = Date.now();
  const seenAt = recentDedupe.get(key);
  if (seenAt && now - seenAt < 2 * 60 * 1000) return true;
  recentDedupe.set(key, now);
  if (recentDedupe.size > 1000) {
    for (const [k, t] of recentDedupe) {
      if (now - t > 2 * 60 * 1000) recentDedupe.delete(k);
    }
  }
  return false;
}

// --- Регистрация телефона по номеру СИМ-карты ---
// Токен возвращается пользователю ОДИН РАЗ в открытом виде и запоминается
// только на телефоне. На сервере хранится лишь его хэш — утечка базы не даёт
// готовые токены для использования.
app.post('/api/register', (req, res) => {
  const providedKey = req.headers['x-provisioning-key'];
  if (!PROVISIONING_KEY || !providedKey || !timingSafeEqualStr(providedKey, PROVISIONING_KEY)) {
    return res.status(401).json({ error: 'invalid provisioning key' });
  }

  const { simNumber, label } = req.body || {};
  if (!simNumber || typeof simNumber !== 'string' || simNumber.trim().length < 4) {
    return res.status(400).json({ error: 'simNumber is required' });
  }
  const normalizedSim = simNumber.trim();
  const finalLabel = (label && label.trim()) || normalizedSim;

  const token = 'TOKEN_' + crypto.randomBytes(24).toString('base64url');
  const tokenHash = sha256(token);

  const existing = db.prepare('SELECT * FROM devices WHERE sim_number = ?').get(normalizedSim);

  if (existing) {
    if (!existing.active) {
      return res.status(403).json({ error: 'this SIM number was revoked, contact admin' });
    }
    // Переустановка приложения на том же телефоне — выдаём НОВЫЙ токен,
    // старый автоматически перестаёт работать.
    db.prepare('UPDATE devices SET token_hash = ?, label = ? WHERE id = ?')
      .run(tokenHash, finalLabel, existing.id);
    console.log(`Токен перевыпущен для ${normalizedSim} (${finalLabel})`);
    return res.json({ token, label: finalLabel });
  }

  db.prepare(
    'INSERT INTO devices (sim_number, token_hash, label, active) VALUES (?, ?, ?, 1)'
  ).run(normalizedSim, tokenHash, finalLabel);

  console.log(`Новое устройство зарегистрировано: ${normalizedSim} (${finalLabel})`);
  res.json({ token, label: finalLabel });
});

function checkDeviceAuth(req, res, next) {
  const header = req.headers['authorization'] || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'no token' });

  const tokenHash = sha256(token);
  const device = db.prepare('SELECT * FROM devices WHERE token_hash = ?').get(tokenHash);
  if (!device || !device.active) {
    return res.status(403).json({ error: 'invalid or disabled token' });
  }

  req.device = device;
  next();
}

// Телефон дёргает этот эндпоинт раз в 5 минут, пока приложение живо.
app.post('/api/heartbeat', checkDeviceAuth, (req, res) => {
  db.prepare("UPDATE devices SET last_seen_at = datetime('now') WHERE id = ?").run(req.device.id);
  res.json({ ok: true });
});

app.post('/api/sms', checkDeviceAuth, async (req, res) => {
  const { sender, body, timestampUtc } = req.body || {};
  if (!sender || !body) {
    return res.status(400).json({ error: 'sender and body are required' });
  }

  const device = req.device;

  // Заодно считаем это активностью телефона — не обязательно ждать следующего пинга
  db.prepare("UPDATE devices SET last_seen_at = datetime('now') WHERE id = ?").run(device.id);

  if (isDuplicate(device.id, sender, body)) {
    console.log(`Пропущен дубль СМС от ${device.sim_number}`);
    return res.status(200).json({ ok: true, duplicate: true });
  }

  const dateStr = new Date(timestampUtc || Date.now()).toLocaleString('ru-RU');
  const errors = [];

  if (FORWARD_CHANNELS.includes('telegram')) {
    try {
      const escape = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
      const text =
        `📱 <b>${escape(device.sim_number)}</b>\n` +
        `От: ${escape(sender)}\n` +
        `Текст:\n${escape(body)}`;
      await sendTelegram({ chatId: device.chat_id, text });
    } catch (err) {
      console.error('Ошибка отправки в Telegram:', err.message);
      errors.push('telegram');
    }
  }

  if (FORWARD_CHANNELS.includes('email')) {
    try {
      await transporter.sendMail({
        from: process.env.FROM_EMAIL,
        to: process.env.FORWARD_TO_EMAIL,
        subject: `SMS [${device.sim_number}] от ${sender}`,
        text: `СИМ: ${device.sim_number}\nОт: ${sender}\nВремя: ${dateStr}\n\n${body}`,
      });
    } catch (err) {
      console.error('Ошибка отправки письма:', err.message);
      errors.push('email');
    }
  }

  if (errors.length === FORWARD_CHANNELS.length) {
    return res.status(500).json({ error: 'delivery failed', channels: errors });
  }

  console.log(`OK: ${device.sim_number} <- ${sender} (${dateStr})`);
  res.status(200).json({ ok: true, failedChannels: errors });
});

app.get('/health', (req, res) => res.json({ status: 'ok' }));

// --- Команды Telegram-бота: /online и /revoke ---
function buildOnlineReport() {
  const rows = db.prepare('SELECT * FROM devices ORDER BY sim_number').all();
  if (rows.length === 0) return '📋 Пока нет ни одного зарегистрированного телефона.';

  const withStatus = rows.map((r) => {
    const mins = minutesAgo(r.last_seen_at);
    const online = mins !== null && mins <= ONLINE_THRESHOLD_MINUTES;
    return { ...r, mins, online };
  });

  // Онлайн — сверху, затем оффлайн по недавности, затем те, кто ни разу не выходил на связь
  withStatus.sort((a, b) => {
    if (a.online !== b.online) return a.online ? -1 : 1;
    if (a.mins === null && b.mins === null) return 0;
    if (a.mins === null) return 1;
    if (b.mins === null) return -1;
    return a.mins - b.mins;
  });

  const lines = withStatus.map((d) => {
    const icon = !d.active ? '🚫' : d.online ? '🟢' : d.mins === null ? '⚪' : '🔴';
    const revokedNote = !d.active ? ' (отозван)' : '';
    return `${icon} <b>${d.sim_number}</b> (${d.label})${revokedNote} — ${formatAgo(d.mins)}`;
  });

  return (
    '📋 <b>Список телефонов:</b>\n\n' +
    lines.join('\n') +
    '\n\n🟢 онлайн  🔴 не на связи  ⚪ ни разу не выходил на связь  🚫 отозван'
  );
}

async function handleTelegramUpdate(update) {
  const message = update.message;
  if (!message || !message.text) return;

  const chatId = String(message.chat.id);
  if (ALLOWED_TELEGRAM_CHAT_IDS.length > 0 && !ALLOWED_TELEGRAM_CHAT_IDS.includes(chatId)) {
    return; // тихо игнорируем команды из непрописанных чатов
  }

  const text = message.text.trim();

  if (text === '/online' || text === '/status') {
    await sendTelegram({ chatId, text: buildOnlineReport() });
    return;
  }

  if (text.startsWith('/revoke')) {
    const simNumber = text.replace('/revoke', '').trim();
    if (!simNumber) {
      await sendTelegram({ chatId, text: 'Использование: /revoke +79991234567' });
      return;
    }
    const result = db.prepare('UPDATE devices SET active = 0 WHERE sim_number = ?').run(simNumber);
    await sendTelegram({
      chatId,
      text: result.changes > 0
        ? `🚫 Доступ для ${simNumber} отозван.`
        : `Телефон ${simNumber} не найден.`,
    });
    return;
  }

  if (text === '/help') {
    await sendTelegram({
      chatId,
      text:
        '<b>Доступные команды:</b>\n' +
        '/online — статус всех телефонов\n' +
        '/revoke +79991234567 — отозвать доступ у телефона',
    });
  }
}

let telegramOffset = 0;
async function pollTelegramUpdates() {
  if (!TELEGRAM_BOT_TOKEN) return;
  try {
    const data = await telegramApi('getUpdates', { timeout: 25, offset: telegramOffset });
    if (data.ok) {
      for (const update of data.result) {
        telegramOffset = update.update_id + 1;
        await handleTelegramUpdate(update);
      }
    }
  } catch (err) {
    console.error('Ошибка опроса Telegram:', err.message);
  } finally {
    setTimeout(pollTelegramUpdates, 1000);
  }
}
pollTelegramUpdates();

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`SMS forwarder backend listening on port ${port}`));
