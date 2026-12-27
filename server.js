const express = require('express');
const path = require('path');
const crypto = require('crypto');
require('dotenv').config();
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const { OAuth2Client } = require('google-auth-library');

const app = express();

const PORT = process.env.PORT || 3000;
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const IS_PROD = process.env.NODE_ENV === 'production';

const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);
const usersByEmail = new Map();

app.use(express.json({ limit: '16kb' }));
app.use(cookieParser());

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'auth-portal.html'));
});

function setSessionCookie(res, payload) {
  const token = jwt.sign(payload, SESSION_SECRET, { expiresIn: '7d' });
  res.cookie('session_token', token, {
    httpOnly: true,
    secure: IS_PROD,
    sameSite: 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: '/',
  });
}

function readSessionCookie(req) {
  const token = req.cookies?.session_token;
  if (!token) return null;
  try {
    return jwt.verify(token, SESSION_SECRET);
  } catch {
    return null;
  }
}

app.post('/api/auth/google', async (req, res) => {
  try {
    const { credential } = req.body || {};
    if (!credential || typeof credential !== 'string') {
      return res.status(400).json({ message: 'ខ្វះ Google credential token។' });
    }
    if (!GOOGLE_CLIENT_ID) {
      return res.status(500).json({ message: 'Server មិនទាន់បានកំណត់ GOOGLE_CLIENT_ID។' });
    }

    const ticket = await googleClient.verifyIdToken({
      idToken: credential,
      audience: GOOGLE_CLIENT_ID,
    });

    const payload = ticket.getPayload();
    if (!payload || !payload.email || payload.email_verified === false) {
      return res.status(401).json({ message: 'អ៊ីមែល Google មិនទាន់ត្រូវបានផ្ទៀងផ្ទាត់។' });
    }

    const user = {
      id: payload.sub,
      email: payload.email.toLowerCase(),
      name: payload.name || 'អ្នកប្រើប្រាស់ Google',
      picture: payload.picture || null,
      provider: 'Google',
    };

    usersByEmail.set(user.email, {
      ...usersByEmail.get(user.email),
      ...user,
      updatedAt: new Date().toISOString(),
    });

    setSessionCookie(res, {
      sub: user.id,
      email: user.email,
      name: user.name,
      provider: user.provider,
    });

    return res.status(200).json({ user });
  } catch (err) {
    console.error('Google OAuth verification failed:', err);
    return res.status(401).json({ message: 'Google ID Token មិនត្រឹមត្រូវ ឬផុតកំណត់។' });
  }
});

app.get('/api/auth/session', (req, res) => {
  const session = readSessionCookie(req);
  if (!session) {
    return res.status(401).json({ message: 'មិនទាន់មានវគ្គប្រើប្រាស់។' });
  }
  return res.status(200).json({
    user: {
      id: session.sub,
      email: session.email,
      name: session.name,
      provider: session.provider || 'Google',
    },
  });
});

app.post('/api/auth/logout', (req, res) => {
  res.clearCookie('session_token', {
    httpOnly: true,
    secure: IS_PROD,
    sameSite: 'lax',
    path: '/',
  });
  return res.status(200).json({ message: 'បានចាកចេញដោយជោគជ័យ។' });
});

app.listen(PORT, () => {
  console.log(`Auth server running at http://localhost:${PORT}`);
});