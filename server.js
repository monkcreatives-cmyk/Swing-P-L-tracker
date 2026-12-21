const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

const secretFile = path.join(__dirname, '.jwt-secret');
function getJwtSecret() {
  if (process.env.JWT_SECRET) return process.env.JWT_SECRET;
  try { return fs.readFileSync(secretFile, 'utf8').trim(); } catch {}
  const secret = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(secretFile, secret);
  return secret;
}
const JWT_SECRET = getJwtSecret();

app.use(express.json({ limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ===== DATABASE SETUP =====
const db = new Database(path.join(__dirname, 'tracker.db'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    user_id INTEGER,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id)
  );
  CREATE TABLE IF NOT EXISTS trades (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL,
    date TEXT,
    symbol TEXT,
    type TEXT,
    buy_qty REAL DEFAULT 0,
    buy_avg REAL DEFAULT 0,
    sell_qty REAL DEFAULT 0,
    sell_avg REAL DEFAULT 0,
    pnl REAL DEFAULT 0,
    charges REAL DEFAULT 0,
    net_pnl REAL DEFAULT 0,
    month TEXT,
    status TEXT DEFAULT 'closed',
    FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE
  );
`);

// Add columns for existing DBs
try { db.exec('ALTER TABLE clients ADD COLUMN capital REAL DEFAULT 0'); } catch(e) {}
try { db.exec('ALTER TABLE clients ADD COLUMN overall_charges REAL DEFAULT 0'); } catch(e) {}
try { db.exec('ALTER TABLE clients ADD COLUMN charges_period TEXT DEFAULT \'total\''); } catch(e) {}

// ===== AUTH MIDDLEWARE =====
function auth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  next();
}

// ===== AUTH ROUTES =====
app.post('/api/setup', (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'All fields required' });

  const existing = db.prepare('SELECT id FROM users WHERE role = ?').get('admin');
  if (existing) return res.status(400).json({ error: 'Admin already exists' });

  const hash = bcrypt.hashSync(password, 10);
  const result = db.prepare('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)').run(name, email.toLowerCase(), hash, 'admin');
  const token = jwt.sign({ id: result.lastInsertRowid, email: email.toLowerCase(), role: 'admin', name }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, user: { id: result.lastInsertRowid, name, email: email.toLowerCase(), role: 'admin' } });
});

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email.toLowerCase());
  if (!user) return res.status(401).json({ error: 'Invalid email or password' });
  if (!bcrypt.compareSync(password, user.password)) return res.status(401).json({ error: 'Invalid email or password' });
  if (user.role === 'pending') return res.status(403).json({ error: 'Your registration is pending admin approval' });

  const token = jwt.sign({ id: user.id, email: user.email, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
});

app.post('/api/register', (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'All fields required' });
  if (password.length < 4) return res.status(400).json({ error: 'Password must be at least 4 characters' });

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email.toLowerCase());
  if (existing) return res.status(400).json({ error: 'An account with this email already exists' });

  const hash = bcrypt.hashSync(password, 10);
  db.prepare('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)').run(name, email.toLowerCase(), hash, 'pending');
  res.json({ message: 'Registration submitted! Admin will approve your access.' });
});

app.get('/api/check-setup', (req, res) => {
  const admin = db.prepare('SELECT id FROM users WHERE role = ?').get('admin');
  res.json({ hasAdmin: !!admin });
});

app.get('/api/me', auth, (req, res) => {
  const user = db.prepare('SELECT id, name, email, role FROM users WHERE id = ?').get(req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json(user);
});

// ===== ADMIN: PENDING USERS =====
app.get('/api/admin/pending', auth, adminOnly, (req, res) => {
  const pending = db.prepare('SELECT id, name, email, created_at FROM users WHERE role = ?').all('pending');
  res.json(pending);
});

app.post('/api/admin/approve/:id', auth, adminOnly, (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ? AND role = ?').get(req.params.id, 'pending');
  if (!user) return res.status(404).json({ error: 'User not found' });

  db.prepare('UPDATE users SET role = ? WHERE id = ?').run('client', user.id);
  const clientResult = db.prepare('INSERT INTO clients (name, user_id) VALUES (?, ?)').run(user.name, user.id);
  res.json({ message: 'Approved: ' + user.name, clientId: clientResult.lastInsertRowid });
});

app.post('/api/admin/reject/:id', auth, adminOnly, (req, res) => {
  db.prepare('DELETE FROM users WHERE id = ? AND role = ?').run(req.params.id, 'pending');
  res.json({ message: 'Rejected' });
});

// ===== ADMIN: CLIENTS =====
app.get('/api/admin/clients', auth, adminOnly, (req, res) => {
  const clients = db.prepare(`
    SELECT c.id, c.name, c.created_at, c.user_id,
      COUNT(t.id) as trade_count,
      COALESCE(SUM(t.net_pnl), 0) as total_pnl,
      COALESCE(SUM(t.charges), 0) as total_charges
    FROM clients c LEFT JOIN trades t ON t.client_id = c.id
    GROUP BY c.id ORDER BY c.name
  `).all();
  res.json(clients);
});

app.post('/api/admin/clients', auth, adminOnly, (req, res) => {
  const { name } = req.body;
  if (!name) return res.status(400).json({ error: 'Name required' });
  const existing = db.prepare('SELECT id FROM clients WHERE name = ?').get(name);
  if (existing) return res.status(400).json({ error: 'Client already exists' });
  const result = db.prepare('INSERT INTO clients (name) VALUES (?)').run(name);
  res.json({ id: result.lastInsertRowid, name });
});

app.delete('/api/admin/clients/:id', auth, adminOnly, (req, res) => {
  db.prepare('DELETE FROM trades WHERE client_id = ?').run(req.params.id);
  db.prepare('DELETE FROM clients WHERE id = ?').run(req.params.id);
  res.json({ message: 'Client removed' });
});

// ===== TRADES =====
app.get('/api/admin/clients/:id/trades', auth, adminOnly, (req, res) => {
  const trades = db.prepare('SELECT * FROM trades WHERE client_id = ? ORDER BY date DESC').all(req.params.id);
  res.json(trades);
});

app.post('/api/admin/clients/:id/trades', auth, adminOnly, (req, res) => {
  const { trades } = req.body;
  if (!trades || !trades.length) return res.status(400).json({ error: 'No trades' });

  const checkDup = db.prepare(`SELECT id FROM trades WHERE client_id = ? AND date = ? AND symbol = ? AND buy_qty = ? AND buy_avg = ? AND sell_qty = ? AND sell_avg = ?`);
  const insert = db.prepare(`INSERT INTO trades (client_id, date, symbol, type, buy_qty, buy_avg, sell_qty, sell_avg, pnl, charges, net_pnl, month, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);

  let added = 0, skipped = 0;
  const insertMany = db.transaction((trades) => {
    for (const t of trades) {
      const dup = checkDup.get(req.params.id, t.date || '', t.symbol || '', t.buyQty || 0, t.buyAvg || 0, t.sellQty || 0, t.sellAvg || 0);
      if (dup) { skipped++; continue; }
      insert.run(req.params.id, t.date || '', t.symbol || '', t.type || 'swing', t.buyQty || 0, t.buyAvg || 0, t.sellQty || 0, t.sellAvg || 0, t.pnl || 0, t.charges || 0, t.netPnl || 0, t.month || '', t.status || 'closed');
      added++;
    }
  });
  insertMany(trades);
  res.json({ message: added + ' trades added' + (skipped ? ', ' + skipped + ' duplicates skipped' : '') });
});

app.delete('/api/admin/clients/:id/trades', auth, adminOnly, (req, res) => {
  db.prepare('DELETE FROM trades WHERE client_id = ?').run(req.params.id);
  res.json({ message: 'Trades cleared' });
});

// ===== CLIENT VIEW =====
app.get('/api/client/data', auth, (req, res) => {
  if (req.user.role !== 'client') return res.status(403).json({ error: 'Client only' });
  const client = db.prepare('SELECT * FROM clients WHERE user_id = ?').get(req.user.id);
  if (!client) return res.status(404).json({ error: 'No client profile found' });
  const trades = db.prepare('SELECT * FROM trades WHERE client_id = ? ORDER BY date DESC').all(client.id);
  res.json({ client, trades });
});

app.post('/api/client/trades', auth, (req, res) => {
  if (req.user.role !== 'client') return res.status(403).json({ error: 'Client only' });
  const client = db.prepare('SELECT * FROM clients WHERE user_id = ?').get(req.user.id);
  if (!client) return res.status(404).json({ error: 'No client profile found' });
  const { trades } = req.body;
  if (!trades || !trades.length) return res.status(400).json({ error: 'No trades' });

  const checkDup = db.prepare(`SELECT id FROM trades WHERE client_id = ? AND date = ? AND symbol = ? AND buy_qty = ? AND buy_avg = ? AND sell_qty = ? AND sell_avg = ?`);
  const insert = db.prepare(`INSERT INTO trades (client_id, date, symbol, type, buy_qty, buy_avg, sell_qty, sell_avg, pnl, charges, net_pnl, month, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);

  let added = 0, skipped = 0;
  const insertMany = db.transaction((trades) => {
    for (const t of trades) {
      const dup = checkDup.get(client.id, t.date || '', t.symbol || '', t.buyQty || 0, t.buyAvg || 0, t.sellQty || 0, t.sellAvg || 0);
      if (dup) { skipped++; continue; }
      insert.run(client.id, t.date || '', t.symbol || '', t.type || 'swing', t.buyQty || 0, t.buyAvg || 0, t.sellQty || 0, t.sellAvg || 0, t.pnl || 0, t.charges || 0, t.netPnl || 0, t.month || '', t.status || 'closed');
      added++;
    }
  });
  insertMany(trades);
  res.json({ message: added + ' trades added' + (skipped ? ', ' + skipped + ' duplicates skipped' : '') });
});

app.delete('/api/client/trades', auth, (req, res) => {
  if (req.user.role !== 'client') return res.status(403).json({ error: 'Client only' });
  const client = db.prepare('SELECT * FROM clients WHERE user_id = ?').get(req.user.id);
  if (!client) return res.status(404).json({ error: 'No client profile found' });
  db.prepare('DELETE FROM trades WHERE client_id = ?').run(client.id);
  res.json({ message: 'All trades cleared' });
});

app.put('/api/client/trades/replace', auth, (req, res) => {
  if (req.user.role !== 'client') return res.status(403).json({ error: 'Client only' });
  const client = db.prepare('SELECT * FROM clients WHERE user_id = ?').get(req.user.id);
  if (!client) return res.status(404).json({ error: 'No client profile found' });
  const { trades } = req.body;
  if (!trades || !trades.length) return res.status(400).json({ error: 'No trades' });

  const insert = db.prepare(`INSERT INTO trades (client_id, date, symbol, type, buy_qty, buy_avg, sell_qty, sell_avg, pnl, charges, net_pnl, month, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
  const replaceAll = db.transaction((trades) => {
    db.prepare('DELETE FROM trades WHERE client_id = ?').run(client.id);
    for (const t of trades) {
      insert.run(client.id, t.date || '', t.symbol || '', t.type || 'swing', t.buyQty || 0, t.buyAvg || 0, t.sellQty || 0, t.sellAvg || 0, t.pnl || 0, t.charges || 0, t.netPnl || 0, t.month || '', t.status || 'closed');
    }
  });
  replaceAll(trades);
  res.json({ message: 'All trades replaced with ' + trades.length + ' new trades' });
});

// ===== CAPITAL =====
app.put('/api/admin/clients/:id/capital', auth, adminOnly, (req, res) => {
  const { capital } = req.body;
  db.prepare('UPDATE clients SET capital = ? WHERE id = ?').run(parseFloat(capital) || 0, req.params.id);
  res.json({ message: 'Capital updated' });
});

app.put('/api/client/capital', auth, (req, res) => {
  if (req.user.role !== 'client') return res.status(403).json({ error: 'Client only' });
  const client = db.prepare('SELECT * FROM clients WHERE user_id = ?').get(req.user.id);
  if (!client) return res.status(404).json({ error: 'No client profile found' });
  db.prepare('UPDATE clients SET capital = ? WHERE id = ?').run(parseFloat(req.body.capital) || 0, client.id);
  res.json({ message: 'Capital updated' });
});

// ===== OVERALL CHARGES =====
app.put('/api/client/charges', auth, (req, res) => {
  if (req.user.role !== 'client') return res.status(403).json({ error: 'Client only' });
  const client = db.prepare('SELECT * FROM clients WHERE user_id = ?').get(req.user.id);
  if (!client) return res.status(404).json({ error: 'No client profile found' });
  const charges = parseFloat(req.body.charges) || 0;
  const period = ['total','monthly','weekly'].includes(req.body.period) ? req.body.period : 'total';
  db.prepare('UPDATE clients SET overall_charges = ?, charges_period = ? WHERE id = ?').run(charges, period, client.id);
  res.json({ message: 'Charges saved' });
});

// ===== TRADE CHARGES UPDATE =====
app.patch('/api/admin/trades/:tradeId', auth, adminOnly, (req, res) => {
  const ch = parseFloat(req.body.charges) || 0;
  db.prepare('UPDATE trades SET charges = ?, net_pnl = pnl - ? WHERE id = ?').run(ch, ch, req.params.tradeId);
  res.json({ message: 'Updated' });
});

app.patch('/api/client/trades/:tradeId', auth, (req, res) => {
  if (req.user.role !== 'client') return res.status(403).json({ error: 'Client only' });
  const client = db.prepare('SELECT * FROM clients WHERE user_id = ?').get(req.user.id);
  if (!client) return res.status(404).json({ error: 'No client profile found' });
  const trade = db.prepare('SELECT * FROM trades WHERE id = ? AND client_id = ?').get(req.params.tradeId, client.id);
  if (!trade) return res.status(404).json({ error: 'Trade not found' });
  const ch = parseFloat(req.body.charges) || 0;
  db.prepare('UPDATE trades SET charges = ?, net_pnl = pnl - ? WHERE id = ?').run(ch, ch, req.params.tradeId);
  res.json({ message: 'Updated' });
});

// ===== ADMIN SUMMARY =====
app.get('/api/admin/summary', auth, adminOnly, (req, res) => {
  const summary = db.prepare(`
    SELECT c.id, c.name,
      COUNT(t.id) as total_trades,
      SUM(CASE WHEN t.net_pnl > 0 THEN 1 ELSE 0 END) as winning,
      SUM(CASE WHEN t.net_pnl < 0 THEN 1 ELSE 0 END) as losing,
      COALESCE(SUM(t.net_pnl), 0) as net_pnl
    FROM clients c LEFT JOIN trades t ON t.client_id = c.id
    GROUP BY c.id ORDER BY c.name
  `).all();
  res.json(summary);
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Zerodha P&L Tracker running on http://0.0.0.0:${PORT}`);
});
