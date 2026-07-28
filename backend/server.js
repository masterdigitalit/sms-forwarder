require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const db = require('./db');
const { getProvisioningKey, setProvisioningKey } = require('./settings');

const app = express();
app.use(express.json());

const FORWARD_CHANNELS = (process.env.FORWARD_CHANNELS || 'telegram')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const ALLOWED_TELEGRAM_CHAT_IDS = (process.env.ALLOWED_TELEGRAM_CHAT_IDS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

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

// Лёгкая защита от дублей (в памяти процесса, ничего не пишется на диск)
const recentDedupe = new Map();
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

// --- Регистрация телефона по произвольному ID устройства ---
// device_id — любая строка, которую вы сами придумываете при настройке
// телефона (например "1", "ad1", "kassa-3"). Больше не привязано к номеру
// СИМ-карты — какой номер принял конкретную СМС, теперь определяет само
// приложение на телефоне через системные API и присылает в каждом сообщении.
app.post('/api/register', (req, res) => {
  const providedKey = req.headers['x-provisioning-key'];
  const currentKey = getProvisioningKey();
  if (!currentKey || !providedKey || !timingSafeEqualStr(providedKey, currentKey)) {
    return res.status(401).json({ error: 'invalid provisioning key' });
  }

  const { deviceId, label } = req.body || {};
  if (!deviceId || typeof deviceId !== 'string' || deviceId.trim().length < 1) {
    return res.status(400).json({ error: 'deviceId is required' });
  }
  const normalizedId = deviceId.trim();
  const finalLabel = (label && label.trim()) || normalizedId;

  const token = 'TOKEN_' + crypto.randomBytes(24).toString('base64url');
  const tokenHash = sha256(token);

  const existing = db.prepare('SELECT * FROM devices WHERE device_id = ?').get(normalizedId);

  if (existing) {
    if (!existing.active) {
      return res.status(403).json({ error: 'this device ID was revoked, contact admin' });
    }
    // Переустановка приложения с тем же ID — выдаём НОВЫЙ токен, старый перестаёт работать
    db.prepare('UPDATE devices SET token_hash = ?, label = ? WHERE id = ?')
      .run(tokenHash, finalLabel, existing.id);
    console.log(`Токен перевыпущен для устройства ${normalizedId} (${finalLabel})`);
    return res.json({ token, label: finalLabel });
  }

  db.prepare(
    'INSERT INTO devices (device_id, token_hash, label, active) VALUES (?, ?, ?, 1)'
  ).run(normalizedId, tokenHash, finalLabel);

  console.log(`Новое устройство зарегистрировано: ${normalizedId} (${finalLabel})`);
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

app.post('/api/heartbeat', checkDeviceAuth, (req, res) => {
  db.prepare("UPDATE devices SET last_seen_at = datetime('now') WHERE id = ?").run(req.device.id);
  res.json({ ok: true });
});

// sender — с какого номера пришла СМС (отправитель)
// receivedOn — на какую линию/номер она пришла (определяет приложение через
// системные API телефона: SubscriptionManager/номер SIM, либо название
// оператора/слота, если точный номер система не отдаёт)
app.post('/api/sms', checkDeviceAuth, async (req, res) => {
  const { sender, receivedOn, body, timestampUtc } = req.body || {};
  if (!sender || !body) {
    return res.status(400).json({ error: 'sender and body are required' });
  }

  const device = req.device;
  db.prepare("UPDATE devices SET last_seen_at = datetime('now') WHERE id = ?").run(device.id);

  if (isDuplicate(device.id, sender, body)) {
    console.log(`Пропущен дубль СМС от ${device.device_id}`);
    return res.status(200).json({ ok: true, duplicate: true });
  }

  const errors = [];

  if (FORWARD_CHANNELS.includes('telegram')) {
    try {
      const escape = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
      const text =
        `📱 <b>${escape(device.label || device.device_id)}</b>\n` +
        `С какого: ${escape(sender)}\n` +
        `На какой: ${escape(receivedOn || 'не определено')}\n` +
        `Текст:\n${escape(body)}`;
      await sendTelegram({ chatId: device.chat_id, text });
    } catch (err) {
      console.error('Ошибка отправки в Telegram:', err.message);
      errors.push('telegram');
    }
  }

  if (FORWARD_CHANNELS.includes('email')) {
    try {
      const dateStr = new Date(timestampUtc || Date.now()).toLocaleString('ru-RU');
      await transporter.sendMail({
        from: process.env.FROM_EMAIL,
        to: process.env.FORWARD_TO_EMAIL,
        subject: `SMS [${device.device_id}] от ${sender}`,
        text: `Устройство: ${device.device_id}\nС какого: ${sender}\nНа какой: ${receivedOn || 'не определено'}\nВремя: ${dateStr}\n\n${body}`,
      });
    } catch (err) {
      console.error('Ошибка отправки письма:', err.message);
      errors.push('email');
    }
  }

  if (errors.length === FORWARD_CHANNELS.length) {
    return res.status(500).json({ error: 'delivery failed', channels: errors });
  }

  console.log(`OK: ${device.device_id} <- ${sender} (на ${receivedOn || '?'})`);
  res.status(200).json({ ok: true, failedChannels: errors });
});

app.get('/health', (req, res) => res.json({ status: 'ok' }));

// --- Команды Telegram-бота ---
function buildOnlineReport() {
  const rows = db.prepare('SELECT * FROM devices ORDER BY device_id').all();
  if (rows.length === 0) return '📋 Пока нет ни одного зарегистрированного телефона.';

  const withStatus = rows.map((r) => {
    const mins = minutesAgo(r.last_seen_at);
    const online = mins !== null && mins <= ONLINE_THRESHOLD_MINUTES;
    return { ...r, mins, online };
  });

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
    return `${icon} <b>${d.device_id}</b> (${d.label})${revokedNote} — ${formatAgo(d.mins)}`;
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
    return;
  }

  const text = message.text.trim();

  if (text === '/online' || text === '/status') {
    await sendTelegram({ chatId, text: buildOnlineReport() });
    return;
  }

  if (text.startsWith('/revoke')) {
    const deviceId = text.replace('/revoke', '').trim();
    if (!deviceId) {
      await sendTelegram({ chatId, text: 'Использование: /revoke ad1' });
      return;
    }
    const result = db.prepare('UPDATE devices SET active = 0 WHERE device_id = ?').run(deviceId);
    await sendTelegram({
      chatId,
      text: result.changes > 0
        ? `🚫 Доступ для устройства ${deviceId} отозван.`
        : `Устройство ${deviceId} не найдено.`,
    });
    return;
  }

  if (text === '/key') {
    const key = getProvisioningKey();
    await sendTelegram({
      chatId,
      text: `🔑 Текущий ключ регистрации:\n<code>${key}</code>\n\nМеняется автоматически каждую ночь в 00:00.`,
    });
    return;
  }

  if (text === '/help') {
    await sendTelegram({
      chatId,
      text:
        '<b>Доступные команды:</b>\n' +
        '/online — статус всех телефонов\n' +
        '/revoke ad1 — отозвать доступ у устройства по его ID\n' +
        '/key — показать текущий ключ регистрации',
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

// --- Автоматическая ротация ключа регистрации каждую ночь в 00:00 ---
function generateKey() {
  return 'KEY_' + crypto.randomBytes(24).toString('base64url');
}

async function rotateProvisioningKey(isInitial = false) {
  const newKey = generateKey();
  setProvisioningKey(newKey);
  console.log(`${isInitial ? 'Сгенерирован' : 'Обновлён'} ключ регистрации: ${newKey}`);

  try {
    await sendTelegram({
      text:
        `🔑 <b>${isInitial ? 'Ключ регистрации создан' : 'Ключ регистрации обновлён'}</b>\n\n` +
        `Новый ключ на сегодня:\n<code>${newKey}</code>\n\n` +
        `Используйте его при настройке новых телефонов. Действует до следующей полуночи.`,
    });
  } catch (err) {
    console.error('Не удалось отправить новый ключ в Telegram:', err.message);
  }
}

function msUntilNextMidnight() {
  const now = new Date();
  const next = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1, 0, 0, 0, 0);
  return next.getTime() - now.getTime();
}

function scheduleKeyRotation() {
  const delay = msUntilNextMidnight();
  console.log(`Следующая ротация ключа регистрации через ${Math.round(delay / 60000)} мин`);
  setTimeout(() => {
    rotateProvisioningKey();
    setInterval(rotateProvisioningKey, 24 * 60 * 60 * 1000);
  }, delay);
}

if (!getProvisioningKey()) {
  rotateProvisioningKey(true);
}
scheduleKeyRotation();

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`SMS forwarder backend listening on port ${port}`));
