// Показывает список всех зарегистрированных телефонов и их онлайн-статус.
// Запуск: node list-devices.js
const db = require('./db');

const ONLINE_THRESHOLD_MINUTES = Number(process.env.ONLINE_THRESHOLD_MINUTES || 12);

function minutesAgo(isoString) {
  if (!isoString) return null;
  return Math.floor((Date.now() - new Date(isoString + 'Z').getTime()) / 60000);
}

const rows = db.prepare('SELECT * FROM devices ORDER BY id').all();

if (rows.length === 0) {
  console.log('Пока нет ни одного зарегистрированного устройства.');
} else {
  console.table(
    rows.map((r) => {
      const mins = minutesAgo(r.last_seen_at);
      const online = mins !== null && mins <= ONLINE_THRESHOLD_MINUTES;
      return {
        ID: r.id,
        'ID устройства': r.device_id,
        Название: r.label,
        Активен: r.active ? 'да' : 'НЕТ (отозван)',
        Статус: mins === null ? 'ни разу не выходил на связь' : online ? 'онлайн' : `оффлайн (${mins} мин назад)`,
        'Свой чат': r.chat_id || '-',
        Зарегистрирован: r.created_at,
      };
    })
  );
}
