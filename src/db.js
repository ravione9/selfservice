const mysql = require('mysql2/promise');
const { hashPassword } = require('./crypto-util');

const DEFAULT_ADMIN_USER = 'admin';
const DEFAULT_ADMIN_PASS = 'Rescue@9897';

const pool = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  port: parseInt(process.env.DB_PORT || '3306', 10),
  user: process.env.DB_USER || 'sspr',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'sspr',
  waitForConnections: true,
  connectionLimit: 10,
  charset: 'utf8mb4',
});

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

async function init() {
  // MySQL container may still be starting: retry for ~60s
  for (let i = 1; ; i++) {
    try { await pool.query('SELECT 1'); break; }
    catch (e) {
      if (i >= 30) throw new Error('Cannot connect to MySQL: ' + e.message);
      console.log(`Waiting for MySQL (${i}/30): ${e.code || e.message}`);
      await sleep(2000);
    }
  }

  await pool.query(`CREATE TABLE IF NOT EXISTS settings (
    \`key\` VARCHAR(100) PRIMARY KEY,
    value MEDIUMTEXT NOT NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  await pool.query(`CREATE TABLE IF NOT EXISTS admins (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    password_hash VARCHAR(300) NOT NULL,
    must_change TINYINT(1) NOT NULL DEFAULT 0,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  await pool.query(`CREATE TABLE IF NOT EXISTS audit_log (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    event VARCHAR(60) NOT NULL,
    username VARCHAR(100) NULL,
    login_id VARCHAR(255) NULL,
    ip VARCHAR(64) NULL,
    details TEXT NULL,
    INDEX idx_ts (ts), INDEX idx_event (event), INDEX idx_login_id (login_id), INDEX idx_username (username)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  try {
    await pool.query('ALTER TABLE audit_log ADD COLUMN login_id VARCHAR(255) NULL AFTER username');
  } catch (e) {
    if (!/Duplicate column/i.test(e.message)) throw e;
  }
  try {
    await pool.query('CREATE INDEX idx_login_id ON audit_log (login_id)');
  } catch (e) {
    if (!/Duplicate key name/i.test(e.message)) throw e;
  }
  try {
    await pool.query('CREATE INDEX idx_username ON audit_log (username)');
  } catch (e) {
    if (!/Duplicate key name/i.test(e.message)) throw e;
  }

  const [rows] = await pool.query('SELECT COUNT(*) AS n FROM admins');
  if (rows[0].n === 0) {
    await pool.query('INSERT INTO admins (username, password_hash, must_change) VALUES (?, ?, 1)',
      [DEFAULT_ADMIN_USER, await hashPassword(DEFAULT_ADMIN_PASS)]);
    console.log('Created default admin account "admin" — change its password after first login.');
  }
}

module.exports = { pool, init };
