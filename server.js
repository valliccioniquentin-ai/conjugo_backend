const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'conjugo_secret_change_in_prod';

// ═══════════════════════════════
//   DATABASE (Railway PostgreSQL)
// ═══════════════════════════════
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false,
});

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(50) UNIQUE NOT NULL,
      name VARCHAR(100) NOT NULL,
      password_hash TEXT NOT NULL,
      xp INTEGER DEFAULT 0,
      total_quiz INTEGER DEFAULT 0,
      correct_quiz INTEGER DEFAULT 0,
      unlocked_tenses TEXT[] DEFAULT ARRAY['présent'],
      custom_verbs JSONB DEFAULT '{}',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS quiz_history (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      verb VARCHAR(100) NOT NULL,
      tense VARCHAR(100) NOT NULL,
      pronoun VARCHAR(20) NOT NULL,
      correct BOOLEAN NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_quiz_history_user ON quiz_history(user_id);
    CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
  `);
  console.log('✅ Database initialized');
}

// ═══════════════════════════════
//   MIDDLEWARE
// ═══════════════════════════════
app.use(cors({
  origin: process.env.FRONTEND_URL || '*',
  credentials: true,
}));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// JWT auth middleware
function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Non authentifié' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token invalide' });
  }
}

// ═══════════════════════════════
//   AUTH ROUTES
// ═══════════════════════════════

// POST /api/register
app.post('/api/register', async (req, res) => {
  const { username, name, password } = req.body;
  if (!username || !name || !password)
    return res.status(400).json({ error: 'Champs manquants' });
  if (username.length < 3)
    return res.status(400).json({ error: 'Identifiant trop court' });
  if (password.length < 6)
    return res.status(400).json({ error: 'Mot de passe trop court' });

  try {
    const hash = await bcrypt.hash(password, 10);
    const result = await pool.query(
      `INSERT INTO users (username, name, password_hash)
       VALUES ($1, $2, $3) RETURNING id, username, name, xp, unlocked_tenses, custom_verbs`,
      [username.toLowerCase(), name, hash]
    );
    const user = result.rows[0];
    const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user });
  } catch (e) {
    if (e.code === '23505')
      return res.status(409).json({ error: 'Identifiant déjà pris' });
    console.error(e);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// POST /api/login
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const result = await pool.query(
      `SELECT * FROM users WHERE username = $1`,
      [username.toLowerCase()]
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash)))
      return res.status(401).json({ error: 'Identifiant ou mot de passe incorrect' });

    const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '30d' });
    const { password_hash, ...safeUser } = user;
    res.json({ token, user: safeUser });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// ═══════════════════════════════
//   USER ROUTES
// ═══════════════════════════════

// GET /api/me
app.get('/api/me', auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, username, name, xp, total_quiz, correct_quiz,
              unlocked_tenses, custom_verbs, created_at
       FROM users WHERE id = $1`,
      [req.user.id]
    );
    const user = result.rows[0];
    if (!user) return res.status(404).json({ error: 'Utilisateur introuvable' });
    res.json(user);
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// POST /api/xp — add XP and update unlocked tenses
app.post('/api/xp', auth, async (req, res) => {
  const { points } = req.body;
  if (!points || typeof points !== 'number') return res.status(400).json({ error: 'Points invalides' });

  const THRESHOLDS = [
    { xp: 0,    tense: 'présent' },
    { xp: 40,   tense: 'passé composé' },
    { xp: 100,  tense: 'imparfait' },
    { xp: 200,  tense: 'futur simple' },
    { xp: 350,  tense: 'futur antérieur' },
    { xp: 500,  tense: 'conditionnel présent' },
    { xp: 700,  tense: 'conditionnel passé' },
    { xp: 900,  tense: 'subjonctif présent' },
    { xp: 1200, tense: 'passé simple' },
    { xp: 1600, tense: 'subjonctif imparfait' },
    { xp: 2000, tense: 'plus-que-parfait' },
    { xp: 2500, tense: 'impératif' },
  ];

  try {
    const result = await pool.query(
      `UPDATE users SET xp = xp + $1 WHERE id = $2
       RETURNING xp, unlocked_tenses`,
      [points, req.user.id]
    );
    const { xp, unlocked_tenses } = result.rows[0];
    // Compute new unlocked tenses
    const newTenses = THRESHOLDS
      .filter(t => xp >= t.xp)
      .map(t => t.tense);
    const merged = [...new Set([...unlocked_tenses, ...newTenses])];

    await pool.query(
      `UPDATE users SET unlocked_tenses = $1 WHERE id = $2`,
      [merged, req.user.id]
    );
    res.json({ xp, unlocked_tenses: merged });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// POST /api/quiz/record — save a quiz answer
app.post('/api/quiz/record', auth, async (req, res) => {
  const { verb, tense, pronoun, correct } = req.body;
  try {
    await pool.query(
      `INSERT INTO quiz_history (user_id, verb, tense, pronoun, correct)
       VALUES ($1, $2, $3, $4, $5)`,
      [req.user.id, verb, tense, pronoun, correct]
    );
    const delta = correct ? 1 : 0;
    await pool.query(
      `UPDATE users
       SET total_quiz = total_quiz + 1,
           correct_quiz = correct_quiz + $1
       WHERE id = $2`,
      [delta, req.user.id]
    );
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// GET /api/quiz/history?limit=20
app.get('/api/quiz/history', auth, async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit) || 20, 100);
  try {
    const result = await pool.query(
      `SELECT verb, tense, pronoun, correct, created_at
       FROM quiz_history
       WHERE user_id = $1
       ORDER BY created_at DESC
       LIMIT $2`,
      [req.user.id, limit]
    );
    res.json(result.rows);
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// GET /api/stats — global leaderboard
app.get('/api/stats/leaderboard', async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT name, username, xp, total_quiz, correct_quiz
       FROM users
       ORDER BY xp DESC
       LIMIT 10`
    );
    res.json(result.rows);
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// POST /api/custom-verbs — save a custom verb
app.post('/api/custom-verbs', auth, async (req, res) => {
  const { verb } = req.body;
  if (!verb || !verb.infinitif) return res.status(400).json({ error: 'Verbe invalide' });

  try {
    await pool.query(
      `UPDATE users
       SET custom_verbs = custom_verbs || $1::jsonb
       WHERE id = $2`,
      [JSON.stringify({ [verb.infinitif]: verb }), req.user.id]
    );
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// GET /api/custom-verbs
app.get('/api/custom-verbs', auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT custom_verbs FROM users WHERE id = $1`,
      [req.user.id]
    );
    res.json(result.rows[0]?.custom_verbs || {});
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// DELETE /api/account — delete account
app.delete('/api/account', auth, async (req, res) => {
  try {
    await pool.query(`DELETE FROM users WHERE id = $1`, [req.user.id]);
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// ═══════════════════════════════
//   HEALTH CHECK
// ═══════════════════════════════
app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', db: 'connected', time: new Date().toISOString() });
  } catch (e) {
    res.status(500).json({ status: 'error', db: 'disconnected' });
  }
});

// Serve frontend for all other routes
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ═══════════════════════════════
//   START
// ═══════════════════════════════
initDB().then(() => {
  app.listen(PORT, () => {
    console.log(`🚀 Conjugo server running on port ${PORT}`);
  });
}).catch(err => {
  console.error('❌ DB init failed:', err);
  process.exit(1);
});