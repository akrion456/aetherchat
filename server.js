const path = require('path');
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
    cors: {
        origin: '*'
    }
});

const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(__dirname));

// Отдаём index.html по корню
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// Хранилище пользователей, связей друзей и входящих заявок в памяти сервера
// Ключ пользователя — username в нижнем регистре (например, "alex_99")
const users = new Map(); // username -> { username, displayName, avatar, status, socketId }
const friendsMap = new Map(); // username -> Set<string>
const incomingRequests = new Map(); // targetUsername -> Set<fromUsername>

function getOrCreateFriendsSet(username) {
    if (!friendsMap.has(username)) {
        friendsMap.set(username, new Set());
    }
    return friendsMap.get(username);
}

function getOrCreateRequestsSet(username) {
    if (!incomingRequests.has(username)) {
        incomingRequests.set(username, new Set());
    }
    return incomingRequests.get(username);
}

function serializeUserSummary(username) {
    const u = users.get(username);
    if (!u) {
        return {
            username,
            name: username,
            avatar: `https://api.dicebear.com/9.x/glass/svg?seed=${encodeURIComponent(username)}`,
            status: 'offline',
            statusText: 'Не в сети',
            dmPinned: false
        };
    }
    return {
        username: u.username,
        name: u.displayName || u.username,
        avatar: u.avatar || `https://api.dicebear.com/9.x/glass/svg?seed=${encodeURIComponent(u.username)}`,
        status: u.online ? (u.status || 'online') : 'offline',
        statusText: u.online ? 'В сети' : 'Не в сети',
        dmPinned: false
    };
}

function buildSnapshot(username) {
    const clean = (username || '').toLowerCase();
    const myFriends = Array.from(getOrCreateFriendsSet(clean)).map(serializeUserSummary);
    const pendingIncoming = Array.from(getOrCreateRequestsSet(clean)).map(serializeUserSummary);
    return {
        friends: myFriends,
        pendingIncoming
    };
}

function emitSnapshotTo(username) {
    const u = users.get(username);
    if (u && u.socketId) {
        io.to(u.socketId).emit('friends:snapshot', buildSnapshot(username));
    }
}

io.on('connection', (socket) => {
    let boundUsername = null;

    // Регистрация / вход пользователя на сервере
    socket.on('user:register', (payload = {}, cb) => {
        try {
            const rawUsername = String(payload.username || '').trim().replace(/^@/, '').toLowerCase();
            const displayName = String(payload.displayName || rawUsername).trim();
            const avatar = payload.avatar || `https://api.dicebear.com/9.x/glass/svg?seed=${encodeURIComponent(rawUsername)}`;

            if (!rawUsername) {
                if (typeof cb === 'function') cb({ ok: false, error: 'Укажите username' });
                return;
            }

            boundUsername = rawUsername;
            const existing = users.get(rawUsername) || {};
            users.set(rawUsername, {
                ...existing,
                username: rawUsername,
                displayName: displayName || existing.displayName || rawUsername,
                avatar: avatar || existing.avatar,
                status: existing.status || 'online',
                online: true,
                socketId: socket.id
            });

            socket.join(`user:${rawUsername}`);

            // Оповещаем друзей об изменении статуса
            const myFriends = getOrCreateFriendsSet(rawUsername);
            myFriends.forEach((friendUsername) => emitSnapshotTo(friendUsername));

            const snapshot = buildSnapshot(rawUsername);
            socket.emit('friends:snapshot', snapshot);
            if (typeof cb === 'function') cb({ ok: true, ...snapshot });
        } catch (err) {
            if (typeof cb === 'function') cb({ ok: false, error: 'Ошибка регистрации на сервере' });
        }
    });

    // Обновление профиля (имя / аватар / статус)
    socket.on('user:update', (payload = {}) => {
        if (!boundUsername) return;
        const u = users.get(boundUsername);
        if (!u) return;
        if (payload.displayName) u.displayName = String(payload.displayName).trim();
        if (payload.avatar) u.avatar = payload.avatar;
        if (payload.status) u.status = payload.status;
        users.set(boundUsername, u);

        const myFriends = getOrCreateFriendsSet(boundUsername);
        myFriends.forEach((friendUsername) => emitSnapshotTo(friendUsername));
    });

    // Отправка запроса в друзья по username
    socket.on('friend:request', (payload = {}, cb) => {
        try {
            const fromUser = String(payload.from || boundUsername || '').trim().replace(/^@/, '').toLowerCase();
            const targetUser = String(payload.to || '').trim().replace(/^@/, '').toLowerCase();

            if (!fromUser) {
                if (typeof cb === 'function') cb({ ok: false, error: 'Сначала войдите в аккаунт' });
                return;
            }
            if (!targetUser) {
                if (typeof cb === 'function') cb({ ok: false, error: 'Введите username пользователя' });
                return;
            }
            if (fromUser === targetUser) {
                if (typeof cb === 'function') cb({ ok: false, error: 'Нельзя добавить самого себя' });
                return;
            }
            if (!users.has(targetUser)) {
                if (typeof cb === 'function') cb({ ok: false, error: `Пользователь @${targetUser} не найден` });
                return;
            }

            const myFriends = getOrCreateFriendsSet(fromUser);
            if (myFriends.has(targetUser)) {
                if (typeof cb === 'function') cb({ ok: false, error: `@${targetUser} уже в списке ваших друзей` });
                return;
            }

            const targetRequests = getOrCreateRequestsSet(targetUser);
            targetRequests.add(fromUser);

            emitSnapshotTo(targetUser);
            emitSnapshotTo(fromUser);

            if (typeof cb === 'function') cb({ ok: true });
        } catch (err) {
            if (typeof cb === 'function') cb({ ok: false, error: 'Не удалось отправить запрос' });
        }
    });

    // Принятие входящего запроса в друзья
    socket.on('friend:accept', (payload = {}, cb) => {
        try {
            const me = String(payload.username || boundUsername || '').trim().replace(/^@/, '').toLowerCase();
            const requester = String(payload.from || '').trim().replace(/^@/, '').toLowerCase();

            const myRequests = getOrCreateRequestsSet(me);
            myRequests.delete(requester);

            getOrCreateFriendsSet(me).add(requester);
            getOrCreateFriendsSet(requester).add(me);

            emitSnapshotTo(me);
            emitSnapshotTo(requester);

            if (typeof cb === 'function') cb({ ok: true });
        } catch (err) {
            if (typeof cb === 'function') cb({ ok: false, error: 'Ошибка при принятии заявки' });
        }
    });

    // Отклонение входящего запроса в друзья
    socket.on('friend:decline', (payload = {}, cb) => {
        try {
            const me = String(payload.username || boundUsername || '').trim().replace(/^@/, '').toLowerCase();
            const requester = String(payload.from || '').trim().replace(/^@/, '').toLowerCase();

            getOrCreateRequestsSet(me).delete(requester);
            emitSnapshotTo(me);

            if (typeof cb === 'function') cb({ ok: true });
        } catch (err) {
            if (typeof cb === 'function') cb({ ok: false, error: 'Ошибка при отклонении заявки' });
        }
    });

    // Личные сообщения между пользователями
    socket.on('dm:send', (payload = {}) => {
        const from = String(payload.from || boundUsername || '').trim().toLowerCase();
        const to = String(payload.to || '').trim().toLowerCase();
        const text = String(payload.text || '').trim();
        if (!from || !to || !text) return;

        const time = new Date().toTimeString().slice(0, 5);
        const senderProfile = users.get(from);
        const msg = {
            from,
            to,
            author: (senderProfile && senderProfile.displayName) || from,
            text,
            time
        };

        io.to(`user:${to}`).emit('dm:receive', msg);
        io.to(`user:${from}`).emit('dm:receive', msg);
    });

    socket.on('disconnect', () => {
        if (boundUsername && users.has(boundUsername)) {
            const u = users.get(boundUsername);
            if (u.socketId === socket.id) {
                u.online = false;
                u.socketId = null;
                users.set(boundUsername, u);
                const myFriends = getOrCreateFriendsSet(boundUsername);
                myFriends.forEach((friendUsername) => emitSnapshotTo(friendUsername));
            }
        }
    });
});

server.listen(PORT, () => {
    console.log(`Aether server listening on port ${PORT}`);
});
