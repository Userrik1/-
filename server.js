require('dotenv').config();

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');

const app = express();
app.use(express.json());

let users = [];
let loginAttemptsLog = [];
let passwordResetTokens = [];
let activeSessions = {};
let nextUserId = 1;

function escapeHtml(str) {
  if (typeof str !== 'string') return str;
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function logLoginAttempt(username, success, reason, ip) {
  const record = {
    time: new Date().toISOString(),
    username: escapeHtml(username || ''),
    success,
    reason,
    ip
  };
  loginAttemptsLog.push(record);
  console.log('[LOGIN LOG]', record);
}

function generateSessionId() {
  return Math.random().toString(36).substring(2) + Date.now();
}

function generateResetToken() {
  return Math.random().toString(36).substring(2, 12) + Date.now().toString(36);
}

const loginLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 3,
  message: {
    error: 'Слишком много попыток входа. Попробуйте через минуту.'
  },
  standardHeaders: true,
  legacyHeaders: false
});

function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Токен отсутствует' });
  }

  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    if (activeSessions[decoded.userId] !== decoded.sessionId) {
      return res.status(401).json({ error: 'Сессия недействительна или завершена' });
    }

    req.user = decoded;
    next();
  } catch (error) {
    return res.status(401).json({ error: 'Недействительный или просроченный токен' });
  }
}

function authorize(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Пользователь не аутентифицирован' });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    next();
  };
}

app.post('/register', async (req, res) => {
  try {
    let { username, password, role } = req.body;

    username = typeof username === 'string' ? username.trim() : '';
    password = typeof password === 'string' ? password : '';
    role = role || 'user';

    if (!username || !password) {
      return res.status(400).json({ error: 'username и password обязательны' });
    }

    if (!['user', 'moderator', 'admin'].includes(role)) {
      return res.status(400).json({ error: 'Некорректная роль' });
    }

    const existingUser = users.find(u => u.username === username);
    if (existingUser) {
      return res.status(409).json({ error: 'Пользователь уже существует' });
    }

    const passwordHash = await bcrypt.hash(password, 10);

    const newUser = {
      id: nextUserId++,
      username,
      passwordHash,
      role,
      lastLogin: null
    };

    users.push(newUser);

    return res.status(201).json({
      message: 'Пользователь зарегистрирован',
      user: {
        id: newUser.id,
        username: escapeHtml(newUser.username),
        role: newUser.role
      }
    });
  } catch (error) {
    return res.status(500).json({ error: 'Ошибка сервера' });
  }
});

app.post('/login', loginLimiter, async (req, res) => {
  try {
    let { username, password } = req.body;

    username = typeof username === 'string' ? username.trim() : '';
    password = typeof password === 'string' ? password : '';

    const user = users.find(u => u.username === username);

    if (!user) {
      logLoginAttempt(username, false, 'Пользователь не найден', req.ip);
      return res.status(401).json({ error: 'Неверный логин или пароль' });
    }

    const isMatch = await bcrypt.compare(password, user.passwordHash);

    if (!isMatch) {
      logLoginAttempt(username, false, 'Неверный пароль', req.ip);
      return res.status(401).json({ error: 'Неверный логин или пароль' });
    }

    user.lastLogin = new Date();

    const sessionId = generateSessionId();
    activeSessions[user.id] = sessionId;

    const token = jwt.sign(
      {
        userId: user.id,
        username: user.username,
        role: user.role,
        sessionId
      },
      process.env.JWT_SECRET,
      { expiresIn: '15m' }
    );

    logLoginAttempt(username, true, 'Успешный вход', req.ip);

    return res.json({
      message: 'Успешный вход',
      token,
      expiresIn: '15m'
    });
  } catch (error) {
    return res.status(500).json({ error: 'Ошибка сервера' });
  }
});

app.post('/logout', authenticate, (req, res) => {
  delete activeSessions[req.user.userId];
  return res.json({ message: 'Выход выполнен' });
});

app.get('/profile', authenticate, (req, res) => {
  const user = users.find(u => u.id === req.user.userId);

  if (!user) {
    return res.status(404).json({ error: 'Пользователь не найден' });
  }

  return res.json({
    id: user.id,
    username: escapeHtml(user.username),
    role: user.role,
    lastLogin: user.lastLogin
  });
});

app.get('/admin', authenticate, authorize('admin'), (req, res) => {
  res.json({ message: 'Admin panel' });
});

app.get('/moderator', authenticate, authorize('moderator', 'admin'), (req, res) => {
  res.json({ message: 'Moderator panel' });
});

app.get('/logs', authenticate, authorize('admin'), (req, res) => {
  res.json(loginAttemptsLog);
});

app.post('/password-reset-request', (req, res) => {
  const { username } = req.body;
  const user = users.find(u => u.username === username);

  if (!user) {
    return res.json({
      message: 'Если пользователь существует, токен восстановления создан'
    });
  }

  const token = generateResetToken();
  const expiresAt = Date.now() + 10 * 60 * 1000;

  passwordResetTokens.push({
    userId: user.id,
    token,
    expiresAt,
    used: false
  });

  return res.json({
    message: 'Токен восстановления создан',
    resetToken: token,
    expiresIn: '10m'
  });
});

app.post('/password-reset-confirm', async (req, res) => {
  const { token, newPassword } = req.body;

  if (!token || !newPassword) {
    return res.status(400).json({ error: 'token и newPassword обязательны' });
  }

  const record = passwordResetTokens.find(t => t.token === token);

  if (!record) {
    return res.status(400).json({ error: 'Неверный токен' });
  }

  if (record.used) {
    return res.status(400).json({ error: 'Токен уже использован' });
  }

  if (Date.now() > record.expiresAt) {
    return res.status(400).json({ error: 'Срок действия токена истек' });
  }

  const user = users.find(u => u.id === record.userId);
  if (!user) {
    return res.status(404).json({ error: 'Пользователь не найден' });
  }

  user.passwordHash = await bcrypt.hash(newPassword, 10);
  record.used = true;

  delete activeSessions[user.id];

  return res.json({ message: 'Пароль успешно изменен' });
});

app.post('/refresh', authenticate, (req, res) => {
  const user = users.find(u => u.id === req.user.userId);

  if (!user) {
    return res.status(404).json({ error: 'Пользователь не найден' });
  }

  const newSessionId = generateSessionId();
  activeSessions[user.id] = newSessionId;

  const newToken = jwt.sign(
    {
      userId: user.id,
      username: user.username,
      role: user.role,
      sessionId: newSessionId
    },
    process.env.JWT_SECRET,
    { expiresIn: '15m' }
  );

  return res.json({
    message: 'Токен обновлен',
    token: newToken,
    expiresIn: '15m'
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server started on http://localhost:${PORT}`);
});