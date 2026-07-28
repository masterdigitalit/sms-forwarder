const db = require('./db');

const KEY_NAME = 'provisioning_key';

function getProvisioningKey() {
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(KEY_NAME);
  return row ? row.value : null;
}

function setProvisioningKey(value) {
  db.prepare(
    'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
  ).run(KEY_NAME, value);
}

module.exports = { getProvisioningKey, setProvisioningKey };
