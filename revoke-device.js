// Отзывает доступ у телефона по его ID устройства (например, сотрудник
// уволился или потерял телефон).
// Запуск: node revoke-device.js "ad1"
const db = require('./db');

const deviceId = process.argv[2];
if (!deviceId) {
  console.error('Использование: node revoke-device.js "<ID устройства>"');
  process.exit(1);
}

const result = db.prepare('UPDATE devices SET active = 0 WHERE device_id = ?').run(deviceId);

if (result.changes === 0) {
  console.log(`Устройство с ID ${deviceId} не найдено.`);
} else {
  console.log(`Доступ для устройства ${deviceId} отозван.`);
}
