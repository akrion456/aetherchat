const path = require('path');
const crypto = require('crypto');
const express = require('express');
const http = require('http');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const { Server } = require('socket.io');

const app = express();
app.set('trust proxy', 1);

const server = http.createServer(app);
const io = new Server(server);
const PORT = process.env.PORT || 3000;
const SESSION_COOKIE = 'aether_session';
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const SESSION_TTL_SECONDS = Math.floor(SESSION_TTL_MS / 1000);
const USERNAME_PATTERN = /^[a-z0-9_]{3,24}$/;
const DISPLAY_NAME_PATTERN = /^[\p{L}\p{M}\p{N} ._'’-]{1,40}$/u;
const AUTH_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const AUTH_LIMIT_MAX = 20;
let dummyPasswordHashPromise = null;

const pool = process.env.DATABASE_URL
    ? new Pool({ connectionString: process.env.DATABASE_URL, max: 5 })
    : null;
let databaseReady = false;

// Online users and chat relationship state are in memory for now.
const users = new Map();
const friendsMap = new Map();
const incomingRequests = new Map();

if (pool) {
    pool.on('error', (err) => console.error('Unexpected PostgreSQL pool error:', err.message));
}

app.use(express.json({ limit: '16kb' }));

function requireDatabase(req, res, next) {
    if (!databaseReady) {
        return res.status(503).json({
            error: 'Account database is not ready. Set DATABASE_URL in the Render service and redeploy.'
        });
    }
    next();
}

function normalizeUsername(value) {
    return String(value || '').trim().replace(/^@/, '').toLowerCase();
}

function readCookie(cookieHeader, name) {
    const prefix = name + '=';
    const cookies = String(cookieHeader || '').split(';');
    for (const part of cookies) {
        const cookie = part.trim();
        if (cookie.startsWith(prefix)) return cookie.slice(prefix.length);
    }
    return null;
}

function hashSessionToken(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
}

function serializeUser(row) {
    return {
        id: String(row.id),
        username: row.username,
        displayName: row.display_name,
        avatarUrl: row.avatar_url || null
    };
}

async function getUserForSessionToken(token) {
    if (!pool || !token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
    const tokenHash = hashSessionToken(token);
    const result = await pool.query(
        'SELECT u.id, u.username, u.display_name, u.avatar_url ' +
        'FROM aether_sessions s JOIN aether_users u ON u.id = s.user_id ' +
        'WHERE s.token_hash = $1 AND s.expires_at > NOW()',
        [tokenHash]
    );
    return result.rows[0] || null;
}

function setSessionCookie(req, res, token) {
    const secure = req.secure ? '; Secure' : '';
    res.setHeader(
        'Set-Cookie',
        SESSION_COOKIE + '=' + token +
        '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + SESSION_TTL_SECONDS + secure
    );
}

function clearSessionCookie(req, res) {
    const secure = req.secure ? '; Secure' : '';
    res.setHeader(
        'Set-Cookie',
        SESSION_COOKIE + '=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0' + secure
    );
}

function createSessionToken() {
    return crypto.randomBytes(32).toString('base64url');
}

async function saveSession(userId, client) {
    const token = createSessionToken();
    const tokenHash = hashSessionToken(token);
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
    await client.query('DELETE FROM aether_sessions WHERE expires_at <= NOW()');
    await client.query(
        'INSERT INTO aether_sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)',
        [tokenHash, userId, expiresAt]
    );
    return token;
}

const authAttemptsByIp = new Map();
function limitAuthAttempts(req, res, next) {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    let attempt = authAttemptsByIp.get(ip);
    if (!attempt || now >= attempt.resetAt) {
        attempt = { count: 0, resetAt: now + AUTH_LIMIT_WINDOW_MS };
        authAttemptsByIp.set(ip, attempt);
    }
    if (attempt.count >= AUTH_LIMIT_MAX) {
        return res.status(429).json({ error: 'Too many attempts. Try again in 15 minutes.' });
    }
    attempt.count += 1;
    next();
}

async function requireAuthenticatedUser(req, res, next) {
    try {
        const token = readCookie(req.headers.cookie, SESSION_COOKIE);
        const user = await getUserForSessionToken(token);
        if (!user) return res.status(401).json({ error: 'Please sign in again.' });
        req.authUser = user;
        next();
    } catch (err) {
        console.error('Session lookup failed:', err.message);
        res.status(500).json({ error: 'Could not check the current session.' });
    }
}

app.post('/api/auth/register', requireDatabase, limitAuthAttempts, async (req, res) => {
    const body = req.body || {};
    const username = normalizeUsername(body.username);
    const displayName = String(body.displayName || '').trim();
    const password = String(body.password || '');

    if (!USERNAME_PATTERN.test(username)) {
        return res.status(400).json({ error: 'Username must be 3–24 characters: lowercase letters, numbers, and underscores.' });
    }
    if (!DISPLAY_NAME_PATTERN.test(displayName)) {
        return res.status(400).json({ error: 'Display Name must be 1–40 letters, numbers, spaces, or simple punctuation.' });
    }
    if (password.length < 12 || Buffer.byteLength(password, 'utf8') > 72) {
        return res.status(400).json({ error: 'Password must be at least 12 characters and no more than 72 bytes.' });
    }

    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        const passwordHash = await bcrypt.hash(password, 12);
        const result = await client.query(
            'INSERT INTO aether_users (username, display_name, password_hash) ' +
            'VALUES ($1, $2, $3) RETURNING id, username, display_name, avatar_url',
            [username, displayName, passwordHash]
        );
        const user = result.rows[0];
        const token = await saveSession(user.id, client);
        await client.query('COMMIT');
        setSessionCookie(req, res, token);
        res.status(201).json({ user: serializeUser(user) });
    } catch (err) {
        if (client) await client.query('ROLLBACK').catch(() => {});
        if (err.code === '23505') {
            return res.status(409).json({ error: 'That username is already taken.' });
        }
        console.error('Account registration failed:', err.message);
        res.status(500).json({ error: 'Could not create the account right now.' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/auth/login', requireDatabase, limitAuthAttempts, async (req, res) => {
    const username = normalizeUsername(req.body && req.body.username);
    const password = String((req.body && req.body.password) || '');
    if (!USERNAME_PATTERN.test(username) || !password || Buffer.byteLength(password, 'utf8') > 72) {
        return res.status(401).json({ error: 'Username or password is incorrect.' });
    }

    try {
        const result = await pool.query(
            'SELECT id, username, display_name, password_hash, avatar_url ' +
            'FROM aether_users WHERE username = $1',
            [username]
        );
        const user = result.rows[0];
        if (!user && !dummyPasswordHashPromise) {
            dummyPasswordHashPromise = bcrypt.hash(crypto.randomBytes(32).toString('hex'), 12);
        }
        const candidateHash = user ? user.password_hash : await dummyPasswordHashPromise;
        const matches = await bcrypt.compare(password, candidateHash);
        if (!user || !matches) return res.status(401).json({ error: 'Username or password is incorrect.' });

        const token = await saveSession(user.id, pool);
        setSessionCookie(req, res, token);
        res.json({ user: serializeUser(user) });
    } catch (err) {
        console.error('Login failed:', err.message);
        res.status(500).json({ error: 'Could not sign in right now.' });
    }
});

app.get('/api/auth/me', requireDatabase, async (req, res) => {
    try {
        const token = readCookie(req.headers.cookie, SESSION_COOKIE);
        const user = await getUserForSessionToken(token);
        if (!user) return res.status(401).json({ error: 'No active session.' });
        res.json({ user: serializeUser(user) });
    } catch (err) {
        console.error('Session check failed:', err.message);
        res.status(500).json({ error: 'Could not check the current session.' });
    }
});

app.post('/api/auth/logout', requireDatabase, async (req, res) => {
    try {
        const token = readCookie(req.headers.cookie, SESSION_COOKIE);
        if (token && /^[A-Za-z0-9_-]{43}$/.test(token)) {
            await pool.query('DELETE FROM aether_sessions WHERE token_hash = $1', [hashSessionToken(token)]);
        }
        clearSessionCookie(req, res);
        res.status(204).end();
    } catch (err) {
        console.error('Logout failed:', err.message);
        res.status(500).json({ error: 'Could not sign out right now.' });
    }
});

app.patch('/api/profile', requireDatabase, requireAuthenticatedUser, async (req, res) => {
    const displayName = String((req.body && req.body.displayName) || '').trim();
    if (!DISPLAY_NAME_PATTERN.test(displayName)) {
        return res.status(400).json({ error: 'Display Name must be 1–40 letters, numbers, spaces, or simple punctuation.' });
    }

    try {
        const result = await pool.query(
            'UPDATE aether_users SET display_name = $2 WHERE id = $1 ' +
            'RETURNING id, username, display_name, avatar_url',
            [req.authUser.id, displayName]
        );
        const updated = result.rows[0];
        const onlineUser = users.get(updated.username);
        if (onlineUser) {
            onlineUser.displayName = updated.display_name;
            users.set(updated.username, onlineUser);
            getOrCreateFriendsSet(updated.username).forEach(emitSnapshotTo);
        }
        res.json({ user: serializeUser(updated) });
    } catch (err) {
        console.error('Profile update failed:', err.message);
        res.status(500).json({ error: 'Could not update the profile right now.' });
    }
});

app.use(express.static(__dirname));
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

function getOrCreateFriendsSet(username) {
    if (!friendsMap.has(username)) friendsMap.set(username, new Set());
    return friendsMap.get(username);
}

function getOrCreateRequestsSet(username) {
    if (!incomingRequests.has(username)) incomingRequests.set(username, new Set());
    return incomingRequests.get(username);
}

function serializeUserSummary(username) {
    const user = users.get(username);
    if (!user) {
        return {
            username,
            name: username,
            avatar: 'https://api.dicebear.com/9.x/glass/svg?seed=' + encodeURIComponent(username),
            status: 'offline',
            statusText: 'Не в сети',
            dmPinned: false
        };
    }
    return {
        username: user.username,
        name: user.displayName || user.username,
        avatar: user.avatar || 'https://api.dicebear.com/9.x/glass/svg?seed=' + encodeURIComponent(user.username),
        status: user.online ? (user.status || 'online') : 'offline',
        statusText: user.online ? 'В сети' : 'Не в сети',
        dmPinned: false
    };
}

function buildSnapshot(username) {
    const clean = normalizeUsername(username);
    return {
        friends: Array.from(getOrCreateFriendsSet(clean)).map(serializeUserSummary),
        pendingIncoming: Array.from(getOrCreateRequestsSet(clean)).map(serializeUserSummary)
    };
}

function emitSnapshotTo(username) {
    const user = users.get(username);
    if (user && user.socketId) {
        io.to(user.socketId).emit('friends:snapshot', buildSnapshot(username));
    }
}

io.use(async (socket, next) => {
    if (!databaseReady) return next(new Error('Account database is not ready.'));
    try {
        const token = readCookie(socket.handshake.headers.cookie, SESSION_COOKIE);
        const user = await getUserForSessionToken(token);
        if (!user) return next(new Error('Unauthorized.'));
        socket.data.authUser = user;
        next();
    } catch (err) {
        console.error('Socket authentication failed:', err.message);
        next(new Error('Could not authenticate this connection.'));
    }
});

io.on('connection', (socket) => {
    const authUser = socket.data.authUser;
    const boundUsername = authUser.username;

    users.set(boundUsername, {
        username: boundUsername,
        displayName: authUser.display_name || boundUsername,
        avatar: authUser.avatar_url || null,
        status: 'online',
        online: true,
        socketId: socket.id
    });
    socket.join('user:' + boundUsername);

    getOrCreateFriendsSet(boundUsername).forEach(emitSnapshotTo);
    socket.emit('friends:snapshot', buildSnapshot(boundUsername));

    socket.on('friend:request', async (payload = {}, cb) => {
        try {
            const targetUser = normalizeUsername(payload.to);
            if (!targetUser) {
                if (typeof cb === 'function') cb({ ok: false, error: 'Введите username пользователя' });
                return;
            }
            if (boundUsername === targetUser) {
                if (typeof cb === 'function') cb({ ok: false, error: 'Нельзя добавить самого себя' });
                return;
            }
            const target = await pool.query('SELECT 1 FROM aether_users WHERE username = $1', [targetUser]);
            if (!target.rowCount) {
                if (typeof cb === 'function') cb({ ok: false, error: 'Пользователь не найден' });
                return;
            }

            const myFriends = getOrCreateFriendsSet(boundUsername);
            if (myFriends.has(targetUser)) {
                if (typeof cb === 'function') cb({ ok: false, error: 'Этот пользователь уже в списке друзей' });
                return;
            }
            getOrCreateRequestsSet(targetUser).add(boundUsername);
            emitSnapshotTo(targetUser);
            emitSnapshotTo(boundUsername);
            if (typeof cb === 'function') cb({ ok: true });
        } catch (err) {
            console.error('Friend request failed:', err.message);
            if (typeof cb === 'function') cb({ ok: false, error: 'Не удалось отправить запрос' });
        }
    });

    socket.on('friend:accept', (payload = {}, cb) => {
        try {
            const requester = normalizeUsername(payload.from);
            if (!requester || !getOrCreateRequestsSet(boundUsername).has(requester)) {
                if (typeof cb === 'function') cb({ ok: false, error: 'Заявка не найдена' });
                return;
            }
            getOrCreateRequestsSet(boundUsername).delete(requester);
            getOrCreateFriendsSet(boundUsername).add(requester);
            getOrCreateFriendsSet(requester).add(boundUsername);
            emitSnapshotTo(boundUsername);
            emitSnapshotTo(requester);
            if (typeof cb === 'function') cb({ ok: true });
        } catch (err) {
            if (typeof cb === 'function') cb({ ok: false, error: 'Ошибка при принятии заявки' });
        }
    });

    socket.on('friend:decline', (payload = {}, cb) => {
        try {
            const requester = normalizeUsername(payload.from);
            getOrCreateRequestsSet(boundUsername).delete(requester);
            emitSnapshotTo(boundUsername);
            if (typeof cb === 'function') cb({ ok: true });
        } catch (err) {
            if (typeof cb === 'function') cb({ ok: false, error: 'Ошибка при отклонении заявки' });
        }
    });

    socket.on('dm:send', (payload = {}) => {
        const to = normalizeUsername(payload.to);
        const text = String(payload.text || '').trim();
        if (!to || !text || text.length > 5000) return;

        const user = users.get(boundUsername);
        const msg = {
            from: boundUsername,
            to,
            author: (user && user.displayName) || boundUsername,
            text,
            time: new Date().toTimeString().slice(0, 5)
        };
        io.to('user:' + to).emit('dm:receive', msg);
        io.to('user:' + boundUsername).emit('dm:receive', msg);
    });

    socket.on('disconnect', () => {
        const user = users.get(boundUsername);
        if (user && user.socketId === socket.id) {
            user.online = false;
            user.socketId = null;
            users.set(boundUsername, user);
            getOrCreateFriendsSet(boundUsername).forEach(emitSnapshotTo);
        }
    });
});

async function initializeDatabase() {
    await pool.query(
        'CREATE TABLE IF NOT EXISTS aether_users (' +
        'id BIGSERIAL PRIMARY KEY, ' +
        'username VARCHAR(24) NOT NULL UNIQUE, ' +
        'display_name VARCHAR(40) NOT NULL, ' +
        'password_hash TEXT NOT NULL, ' +
        'avatar_url TEXT, ' +
        'created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), ' +
        'CHECK (username ~ $$^[a-z0-9_]{3,24}$$)' +
        ')'
    );
    await pool.query(
        'CREATE TABLE IF NOT EXISTS aether_sessions (' +
        'token_hash CHAR(64) PRIMARY KEY, ' +
        'user_id BIGINT NOT NULL REFERENCES aether_users(id) ON DELETE CASCADE, ' +
        'expires_at TIMESTAMPTZ NOT NULL, ' +
        'created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()' +
        ')'
    );
    await pool.query('CREATE INDEX IF NOT EXISTS aether_sessions_user_expires_idx ON aether_sessions (user_id, expires_at)');
    await pool.query('DELETE FROM aether_sessions WHERE expires_at <= NOW()');
}

if (pool) {
    initializeDatabase()
        .then(() => {
            databaseReady = true;
            console.log('Authentication database ready.');
        })
        .catch((err) => {
            console.error('Authentication database initialization failed:', err.message);
        });
} else {
    console.warn('DATABASE_URL is not set. Authentication endpoints will return 503.');
}

server.listen(PORT, () => {
    console.log('Aether server listening on port ' + PORT);
});
