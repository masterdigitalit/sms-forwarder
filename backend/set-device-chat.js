// Назначает телефону отдельный chat_id (например, СМС с этого номера должны
// падать в отдельный чат/топик, а не в общий).
// Запуск: node set-device-chat.js "+79991234567" "-1001234567890"
const db = require('./db');

const simNumber = process.argv[2];
const chatId = process.argv[3];

if (!simNumber || !chatId) {
  console.error('Использование: node set-device-chat.js "<номер СИМ>" "<chat_id>"');
  process.exit(1);
}

const result = db.prepare('UPDATE devices SET chat_id = ? WHERE sim_number = ?').run(chatId, simNumber);

if (result.changes === 0) {
  console.log(`Устройство с номером ${simNumber} не найдено.`);
} else {
  console.log(`Для ${simNumber} назначен chat_id = ${chatId}`);
}
