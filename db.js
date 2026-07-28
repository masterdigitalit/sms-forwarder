const Database = require('better-sqlite3');
const path = require('path');

const db = new Database(path.join(__dirname, 'devices.db'));
db.pragma('journal_mode = WAL');

// Тексты СМС здесь НЕ хранятся вообще — только метаданные телефонов.
// device_id — произвольная строка, задаётся вручную при настройке телефона
// (например "1", "ad1", "kassa-3") — больше не привязано к номеру СИМ-карты.
db.exec(`
  CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT UNIQUE NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    label TEXT,
    chat_id TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    last_seen_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`);

module.exports = db;
