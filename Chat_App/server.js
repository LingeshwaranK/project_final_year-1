const express = require('express');
const http = require('http');
const path = require('path');
const { Server } = require('socket.io');

const app = express();
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// In-memory store
const clients = new Map();
const messages = []; // { id, from, to, text?, imageData?, filename?, timestamp, readBy: [] }

function makeId() {
  return `${Date.now()}-${Math.floor(Math.random() * 1e6)}`;
}

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.get('/health', (req, res) => res.json({ status: 'OK', clients: clients.size }));
app.get('/clients', (req, res) => res.json(Array.from(clients.values()).map(c => ({ id: c.id, username: c.username, connectedAt: c.connectedAt, hasKey: !!c.publicKey, publicKey: c.publicKey || null }))));
app.get('/messages', (req, res) => res.json(messages.slice(-200)));

// messages for a particular user (includes broadcast and messages to/from user)
app.get('/messages/:userId', (req, res) => {
  const userId = req.params.userId;
  const filtered = messages.filter(m => m.to === 'broadcast' || m.to === userId || m.from?.id === userId || m.to === userId || m.from?.id === userId);
  res.json(filtered.slice(-500));
});

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*', methods: ['GET','POST'] } });

io.on('connection', socket => {
  clients.set(socket.id, { id: socket.id, username: `User_${socket.id.substring(0,8)}`, connectedAt: new Date(), publicKey: null });
  socket.emit('welcome', { clientId: socket.id, totalClients: clients.size });

  // send recent history
  if (messages.length) socket.emit('message-history', messages.slice(-100));

  socket.on('set-username', name => {
    const c = clients.get(socket.id);
    if (c && name) { c.username = String(name).trim(); socket.emit('username-set', c.username); io.emit('user-updated', { id: socket.id, username: c.username }); }
  });

  socket.on('set-public-key', pk => { const c = clients.get(socket.id); if (c) { c.publicKey = pk; socket.broadcast.emit('user-public-key', { userId: socket.id, publicKey: pk, username: c.username }); } });

  socket.on('send-stego-message', payload => {
    try {
      const sender = clients.get(socket.id);
      if (!sender) return socket.emit('error', { message: 'sender not found' });
      const m = {
        id: payload.messageId || makeId(),
        from: { id: socket.id, username: sender.username },
        to: payload.recipientId || 'broadcast',
        encryptedMessage: payload.encryptedMessage || null,
        stegoImageData: payload.stegoImageData || null,
        filename: payload.filename || null,
        timestamp: new Date().toISOString(),
        readBy: []
      };
      messages.push(m);
  // deliver: for public messages broadcast to all; for private, send only to recipient and sender
      if (m.to === 'broadcast') {
        io.emit('new-message', m);
        socket.broadcast.emit('receive-stego-message', m);
      } else {
        // send to sender and recipient only
        socket.emit('new-message', m);
        socket.to(m.to).emit('new-message', m);
        socket.to(m.to).emit('receive-stego-message', m);
      }
      socket.emit('message-sent', { messageId: m.id, timestamp: m.timestamp });

      // handle self-destruct if requested (do this inside the send handler where m and payload exist)
      if (payload.selfDestructSeconds && Number(payload.selfDestructSeconds) > 0) {
        const secs = Number(payload.selfDestructSeconds);
        setTimeout(() => {
          // remove message from memory
          const idx = messages.findIndex(x => x.id === m.id);
          if (idx !== -1) messages.splice(idx, 1);
          // notify clients
          if (m.to === 'broadcast') io.emit('message-deleted', { messageId: m.id });
          else {
            // notify sender and recipient
            socket.emit('message-deleted', { messageId: m.id });
            socket.to(m.to).emit('message-deleted', { messageId: m.id });
          }
        }, secs * 1000);
      }
    } catch (err) {
      console.error(err);
      socket.emit('error', { message: 'failed to send' });
    }
  });
  socket.on('message-ack', ({ messageId }) => {
    const msg = messages.find(x => x.id === messageId);
    if (msg && !msg.readBy.includes(socket.id)) {
      msg.readBy.push(socket.id);
      io.emit('message-read', { messageId, readerId: socket.id, readerUsername: clients.get(socket.id)?.username });
    }
  });

  socket.on('react-message', ({ messageId, emoji }) => {
    const msg = messages.find(x => x.id === messageId);
    if (!msg) return;
    msg.reactions = msg.reactions || {};
    msg.reactions[emoji] = (msg.reactions[emoji] || 0) + 1;
    io.emit('message-reacted', { messageId, emoji, count: msg.reactions[emoji] });
  });

  socket.on('request-decryption', data => {
    const { senderId } = data || {};
    if (senderId) socket.to(senderId).emit('decryption-request', Object.assign({}, data, { requesterId: socket.id, requesterUsername: clients.get(socket.id)?.username }));
  });

  socket.on('send-decryption-result', data => {
    const { recipientId } = data || {};
    if (recipientId) socket.to(recipientId).emit('receive-decrypted-message', data);
  });

  socket.on('get-clients', () => {
  const list = Array.from(clients.entries()).map(([id,c]) => ({ id, username: c.username, connectedAt: c.connectedAt, hasKey: !!c.publicKey, publicKey: c.publicKey || null }));
  socket.emit('clients-list', list);
  });

  socket.on('disconnect', () => {
    clients.delete(socket.id);
    socket.broadcast.emit('user-disconnected', { userId: socket.id });
  });

  socket.on('typing', (data) => {
    // data: { to: recipientId|'broadcast', typing: true/false }
    const sender = clients.get(socket.id);
    const payload = { userId: socket.id, username: sender?.username, typing: !!(data && data.typing) };
    if (data && data.to && data.to !== 'broadcast') {
      socket.to(data.to).emit('typing', payload);
    } else {
      socket.broadcast.emit('typing', payload);
    }
  });
});

const BASE_PORT = Number(process.env.PORT) || 3000;

function startServer(port, attemptsLeft = 8) {
  server.listen(port, () => console.log(`Server running: http://localhost:${port}`));
  server.once('error', (err) => {
    if (err && err.code === 'EADDRINUSE') {
      console.warn(`Port ${port} in use, trying ${port + 1}...`);
      if (attemptsLeft > 0) {
        // small delay then retry on next port
        setTimeout(() => startServer(port + 1, attemptsLeft - 1), 200);
      } else {
        console.error('No free ports available; exiting.');
        process.exit(1);
      }
    } else {
      console.error('Server error', err);
      process.exit(1);
    }
  });
}

startServer(BASE_PORT);

module.exports = { app, server, io, clients };
