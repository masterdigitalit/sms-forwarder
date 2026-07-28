// Немедленно генерирует новый ключ регистрации и (если настроен Telegram) шлёт его в чат.
// Полезно, если нужно сменить ключ прямо сейчас, а не ждать автоматической
// ротации в полночь — например, подозреваете, что старый ключ "утёк".
// Запуск: node rotate-key.js
require('dotenv').config();
const crypto = require('crypto');
const { setProvisioningKey } = require('./settings');

const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const TELEGRAM_DEFAULT_CHAT_ID = process.env.TELEGRAM_DEFAULT_CHAT_ID;

async function main() {
  const newKey = 'KEY_' + crypto.randomBytes(24).toString('base64url');
  setProvisioningKey(newKey);
  console.log('Новый ключ регистрации:', newKey);

  if (TELEGRAM_BOT_TOKEN && TELEGRAM_DEFAULT_CHAT_ID) {
    const url = `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`;
    await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: TELEGRAM_DEFAULT_CHAT_ID,
        text: `🔑 <b>Ключ регистрации сменён вручную</b>\n\n<code>${newKey}</code>`,
        parse_mode: 'HTML',
      }),
    });
    console.log('Отправлено в Telegram.');
  } else {
    console.log('Telegram не настроен — ключ выведен только в консоль.');
  }
}

main();
