// Отзывает доступ у телефона по номеру СИМ-карты (например, сотрудник уволился
// или потерял телефон). Устройство останется в базе, но перестанет иметь право
// присылать СМС и регистрироваться заново с этим номером без вмешательства админа.
// Запуск: node revoke-device.js "+79991234567"
const db = require('./db');

const simNumber = process.argv[2];
if (!simNumber) {
  console.error('Использование: node revoke-device.js "<номер СИМ>"');
  process.exit(1);
}

const result = db.prepare('UPDATE devices SET active = 0 WHERE sim_number = ?').run(simNumber);

if (result.changes === 0) {
  console.log(`Устройство с номером ${simNumber} не найдено.`);
} else {
  console.log(`Доступ для ${simNumber} отозван.`);
}
