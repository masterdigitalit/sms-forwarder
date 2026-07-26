const Database = require('better-sqlite3');
const path = require('path');

const db = new Database(path.join(__dirname, 'devices.db'));
db.pragma('journal_mode = WAL');

// Внимание: тексты СМС здесь НЕ хранятся вообще — они только пролетают
// транзитом через сервер в Telegram/почту. В базе только метаданные телефонов.
db.exec(`
  CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sim_number TEXT UNIQUE NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    label TEXT,
    chat_id TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    last_seen_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

module.exports = db;
