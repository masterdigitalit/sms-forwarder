// Назначает телефону отдельный chat_id (например, СМС с этого устройства
// должны падать в отдельный чат/топик, а не в общий).
// Запуск: node set-device-chat.js "ad1" "-1001234567890"
const db = require('./db');

const deviceId = process.argv[2];
const chatId = process.argv[3];

if (!deviceId || !chatId) {
  console.error('Использование: node set-device-chat.js "<ID устройства>" "<chat_id>"');
  process.exit(1);
}

const result = db.prepare('UPDATE devices SET chat_id = ? WHERE device_id = ?').run(chatId, deviceId);

if (result.changes === 0) {
  console.log(`Устройство с ID ${deviceId} не найдено.`);
} else {
  console.log(`Для устройства ${deviceId} назначен chat_id = ${chatId}`);
}
