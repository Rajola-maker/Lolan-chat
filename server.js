import 'dotenv/config';
import { installFeatures, featureIndexes, locationValue } from './features.js';
import http from 'node:http';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { isIP } from 'node:net';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import sharp from 'sharp';
import { MongoClient, ObjectId } from 'mongodb';
import { cert, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { WebSocketServer, WebSocket } from 'ws';
import { HttpError, fail, text, username, id, clientId, publicUser, publicMessage, originList, limiter } from './policy.js';

export async function ensureIndexes(db) {
  await Promise.all([
    db.collection('users').createIndex({ username: 1 }, { unique: true }),
    db.collection('contacts').createIndex({ ownerId: 1, userId: 1 }, { unique: true }),
    db.collection('chats').createIndex({ directKey: 1 }, { unique: true, partialFilterExpression: { kind: 'direct' } }),
    db.collection('chats').createIndex({ memberIds: 1, updatedAt: -1 }),
    db.collection('messages').createIndex({ chatId: 1, _id: -1 }),
    db.collection('messages').createIndex({ chatId: 1, senderId: 1, clientMessageId: 1 }, { unique: true }),
    db.collection('readStates').createIndex({ chatId: 1, userId: 1 }, { unique: true })
  ]);
}

// Dependencies are injected solely for automated boundary checks; the actual
// entry point below always supplies Firebase Admin and a connected MongoDB.
export function createService({ db, auth, allowedOrigins }) {
  const users = db.collection('users');
  const contacts = db.collection('contacts');
  const chats = db.collection('chats');
  const messages = db.collection('messages');
  const avatars = db.collection('avatars');
  const readStates = db.collection('readStates');
  const sessions = new Map();
  const allowIp = limiter(240, 60000);
  const allowUser = limiter(240, 60000);
  const allowWrite = limiter(60, 60000);
  const allowUpgrade = limiter(30, 60000);
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1); // One Render ingress. Revisit when adding proxies.
  app.use(helmet());
  app.use((req, res, next) => {
    const origin = req.get('origin');
    if (origin && !allowedOrigins.has(origin)) return next(new HttpError(403, 'origin_not_allowed', 'This site is not allowed to access LOLAN.'));
    next();
  });
  app.use(cors({ origin: [...allowedOrigins], credentials: false, methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'], allowedHeaders: ['Authorization', 'Content-Type'] }));
  app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    if (req.path !== '/health' && !allowIp(req.ip)) return next(new HttpError(429, 'rate_limited', 'Too many requests. Try again in a minute.'));
    next();
  });
  app.use(express.json({ limit: '32kb' }));
  app.get('/health', async (req, res) => {
    try { await db.command({ ping: 1 }); res.json({ ok: true, service: 'lolan-chat', version: '0.4.0' }); }
    catch { res.status(503).json({ ok: false, service: 'lolan-chat' }); }
  });

  async function verified(token) {
    if (typeof token !== 'string' || token.length < 20 || token.length > 8192) fail(401, 'sign_in_required', 'Sign in to continue.');
    let claims;
    try { claims = await auth.verifyIdToken(token, true); }
    catch { fail(401, 'session_expired', 'Your session expired. Sign in again.'); }
    const provider = claims.firebase?.sign_in_provider;
    const validIdentity = provider === 'phone'
      ? typeof claims.phone_number === 'string' && claims.phone_number.length >= 8
      : provider === 'password'
        ? typeof claims.email === 'string' && claims.email.includes('@')
        : provider === 'google.com'
          ? claims.email_verified === true && typeof claims.email === 'string'
          : false;
    if (!claims.uid || !validIdentity) fail(401, 'provider_not_allowed', 'Use Google, email/password or phone sign-in.');
    return claims;
  }

  app.use('/api/v1', async (req, res, next) => {
    const header = req.get('authorization') || '';
    req.claims = await verified(header.startsWith('Bearer ') ? header.slice(7) : '');
    req.uid = req.claims.uid; // Never trust a user ID from query/body/header.
    if (!allowUser(req.uid)) fail(429, 'rate_limited', 'Too many requests. Try again in a minute.');
    next();
  });

  app.get('/api/v1/me', async (req, res) => res.json({ user: publicUser(await users.findOne({ _id: req.uid })) }));
  app.get('/api/v1/usernames/:username', async (req, res) => {
    const candidate = username(req.params.username);
    res.json({ username: candidate, available: !(await users.findOne({ username: candidate }, { projection: { _id: 1 } })) });
  });
  app.post('/api/v1/me', async (req, res) => {
    const profile = {
      _id: req.uid, username: username(req.body?.username),
      name: text(req.body?.name, 'Display name', 60), bio: text(req.body?.bio || '', 'Bio', 240, 0),
      createdAt: new Date(), updatedAt: new Date()
    };
    try { await users.insertOne(profile); }
    catch (error) {
      if (error.code !== 11000) throw error;
      if (await users.findOne({ _id: req.uid })) fail(409, 'profile_exists', 'Your profile already exists. Reload to open it.');
      fail(409, 'username_taken', 'That username has just been taken. Choose another.');
    }
    res.status(201).json({ user: publicUser(profile) });
  });

  app.use('/api/v1', async (req, res, next) => {
    req.profile = await users.findOne({ _id: req.uid });
    if (!req.profile) fail(403, 'profile_required', 'Finish setting up your LOLAN profile.');
    next();
  });
  const features = installFeatures({ app, db, member, broadcast, sessions });
  app.patch('/api/v1/me', async (req, res) => {
    const name = text(req.body?.name, 'Display name', 60);
    const bio = text(req.body?.bio || '', 'Bio', 240, 0);
    const updated = await users.findOneAndUpdate({ _id: req.uid }, { $set: { name, bio, updatedAt: new Date() } }, { returnDocument: 'after' });
    res.json({ user: publicUser(updated) });
  });
  app.put('/api/v1/me/avatar', express.raw({ type: ['image/jpeg', 'image/png', 'image/webp'], limit: '512kb' }), async (req, res) => {
    if (!Buffer.isBuffer(req.body) || !req.body.length) fail(422, 'invalid_photo', 'Choose a JPEG, PNG or WebP photo.');
    let photo;
    try { photo = await sharp(req.body, { limitInputPixels: 16000000 }).rotate().resize(256, 256, { fit: 'cover' }).jpeg({ quality: 82 }).toBuffer(); }
    catch { fail(422, 'invalid_photo', 'That image could not be read. Choose another photo.'); }
    await avatars.updateOne({ _id: req.uid }, { $set: { bytes: photo } }, { upsert: true });
    const updated = await users.findOneAndUpdate({ _id: req.uid }, { $set: { avatarVersion: Date.now(), updatedAt: new Date() } }, { returnDocument: 'after' });
    res.json({ user: publicUser(updated) });
  });
  app.get('/api/v1/avatars/:userId', async (req, res) => {
    const record = await avatars.findOne({ _id: text(req.params.userId, 'User', 128) }, { promoteBuffers: true });
    if (!record) fail(404, 'not_found', 'Profile photo unavailable.');
    res.type('image/jpeg').send(Buffer.from(record.bytes));
  });
  app.get('/api/v1/users', async (req, res) => {
    const query = text(req.query.q, 'Search', 24, 2).replace(/^@/, '').toLowerCase();
    if (!/^[a-z0-9_]{2,24}$/.test(query)) fail(422, 'invalid_search', 'Search using a LOLAN username.');
    const found = await users.find({ username: { $regex: `^${query}` }, _id: { $ne: req.uid } }).sort({ username: 1 }).limit(20).toArray();
    res.json({ users: found.map(publicUser) });
  });
  app.get('/api/v1/contacts', async (req, res) => {
    const saved = await contacts.find({ ownerId: req.uid }).limit(500).toArray();
    const found = await users.find({ _id: { $in: saved.map(item => item.userId) } }).sort({ username: 1 }).toArray();
    res.json({ users: found.map(publicUser) });
  });
  app.put('/api/v1/contacts/:userId', async (req, res) => {
    const userId = text(req.params.userId, 'User', 128);
    if (userId === req.uid || !(await users.findOne({ _id: userId }))) fail(404, 'not_found', 'LOLAN user not found.');
    try { await contacts.updateOne({ ownerId: req.uid, userId }, { $setOnInsert: { ownerId: req.uid, userId, createdAt: new Date() } }, { upsert: true }); }
    catch (error) { if (error.code !== 11000) throw error; }
    res.json({ saved: true });
  });
  app.delete('/api/v1/contacts/:userId', async (req, res) => {
    await contacts.deleteOne({ ownerId: req.uid, userId: text(req.params.userId, 'User', 128) });
    res.json({ saved: false });
  });

  async function member(chatId, uid) {
    const chat = await chats.findOne({ _id: new ObjectId(id(chatId)), memberIds: uid });
    if (!chat) fail(404, 'chat_not_found', 'Conversation unavailable.');
    return chat;
  }
  function broadcast(memberIds, event) {
    const payload = JSON.stringify(event);
    for (const uid of memberIds) for (const socket of sessions.get(uid) || []) {
      if (socket.readyState !== WebSocket.OPEN) continue;
      if (socket.bufferedAmount > 1024 * 1024) { socket.close(1013, 'Slow connection'); continue; }
      socket.send(payload);
    }
  }
  async function presenceChanged(uid) {
    try {
      const related = await chats.find({memberIds:uid}).limit(100).toArray();
      const peers = [...new Set(related.flatMap(c => c.memberIds))].filter(other => other !== uid);
      broadcast(peers, {type:'presence.changed',userId:uid,online:Boolean(sessions.get(uid)?.size)});
    } catch { /* HTTP presence refresh remains available. */ }
  }
  async function chatView(chat, uid) {
    const last = await messages.findOne({ chatId: chat._id, hiddenFor: { $ne: uid } }, { sort: { _id: -1 } });
    const read = await readStates.findOne({ chatId: chat._id, userId: uid });
    const unreadFilter = { chatId: chat._id, senderId: { $ne: uid }, hiddenFor: { $ne: uid } };
    if (read?.messageId) unreadFilter._id = { $gt: read.messageId };
    const unread = await messages.countDocuments(unreadFilter, { limit: 100 });
    return { id: String(chat._id), kind: chat.kind, memberIds: chat.memberIds, name: chat.name || null, updatedAt: chat.updatedAt.toISOString(), lastMessage: last ? publicMessage(last) : null, unread };
  }
  app.get('/api/v1/chats', async (req, res) => {
    const found = await chats.find({ memberIds: req.uid }).sort({ updatedAt: -1 }).limit(100).toArray();
    const memberIds = [...new Set(found.flatMap(chat => chat.memberIds))];
    const peers = await users.find({ _id: { $in: memberIds } }).toArray();
    res.json({ chats: await Promise.all(found.map(chat => chatView(chat, req.uid))), users: peers.map(publicUser) });
  });
  app.post('/api/v1/chats/direct', async (req, res) => {
    const other = text(req.body?.userId, 'Recipient', 128);
    if (other === req.uid || !(await users.findOne({ _id: other }))) fail(404, 'recipient_not_found', 'LOLAN user not found.');
    const memberIds = [req.uid, other].sort();
    const directKey = createHash('sha256').update(JSON.stringify(memberIds)).digest('hex');
    let chat = await chats.findOne({ kind: 'direct', directKey });
    if (!chat) {
      const candidate = { _id: new ObjectId(), kind: 'direct', directKey, memberIds, createdAt: new Date(), updatedAt: new Date() };
      try { await chats.insertOne(candidate); chat = candidate; }
      catch (error) { if (error.code !== 11000) throw error; chat = await chats.findOne({ kind: 'direct', directKey }); }
    }
    const peers = await users.find({ _id: { $in: memberIds } }).toArray();
    broadcast(memberIds, { type: 'chats.changed' });
    res.json({ chat: await chatView(chat, req.uid), users: peers.map(publicUser) });
  });
  app.get('/api/v1/chats/:chatId/messages', async (req, res) => {
    const chat = await member(req.params.chatId, req.uid);
    const filter = { chatId: chat._id, hiddenFor: { $ne: req.uid } };
    if (req.query.before) filter._id = { $lt: new ObjectId(id(req.query.before)) };
    const found = await messages.find(filter).sort({ _id: -1 }).limit(51).toArray();
    const hasMore = found.length > 50; const page = found.slice(0, 50);
    res.json({ messages: page.reverse().map(publicMessage), before: hasMore ? String(page[0]._id) : null });
  });
  app.post('/api/v1/chats/:chatId/messages', async (req, res) => {
    if (!allowWrite(req.uid)) fail(429, 'slow_down', 'Please wait before sending more messages.');
    const chat = await member(req.params.chatId, req.uid);
    await features.assertNotBlocked(req.uid, chat);
    const content = text(req.body?.text || '', 'Message', 4000, 0);
    const attachment = await features.attachment(req.uid, req.body?.attachmentId);
    const location = locationValue(req.body?.location);
    if (!content && !attachment && !location) fail(422, 'empty_message', 'Add text, media or a location.');
    const nonce = clientId(req.body?.clientMessageId);
    let replyTo = null;
    if (req.body?.replyId) {
      const reply = await messages.findOne({ _id: new ObjectId(id(req.body.replyId)), chatId: chat._id, hiddenFor: { $ne: req.uid } });
      if (!reply) fail(422, 'reply_unavailable', 'The message you are replying to is unavailable.');
      const author = await users.findOne({ _id: reply.senderId });
      replyTo = { id: String(reply._id), username: author?.username || 'user', text: reply.deleted ? 'Message deleted' : reply.text.slice(0, 240) };
    }
    const signalReply = await features.signalContext(req.uid, req.body?.signalId, chat);
    const candidate = { signalReply, _id: new ObjectId(), chatId: chat._id, senderId: req.uid, clientMessageId: nonce, text: content, attachment, location, createdAt: new Date(), replyTo, hiddenFor: [], reactions: [] };
    let item = candidate; let inserted = true;
    try { await messages.insertOne(candidate); }
    catch (error) {
      if (error.code !== 11000) throw error;
      inserted = false;
      item = await messages.findOne({ chatId: chat._id, senderId: req.uid, clientMessageId: nonce });
      if (!item) throw error;
      // Retries use the same nonce. The previous server result wins, even if
      // the message has since been edited or deleted on another device.
    }
    await chats.updateOne({ _id: chat._id }, { $max: { updatedAt: item.createdAt } });
    if (inserted) {
      await features.retain(attachment);
      (async () => {
        const who = await users.findOne({ _id: req.uid });
        const ids = await features.unmuted(chat, chat.memberIds.filter(uid => uid !== req.uid));
        const label = content ? content.slice(0, 120) : attachment?.kind === 'image' ? '📷 Photo' : attachment?.kind === 'video' ? '🎬 Video' : attachment?.kind === 'audio' ? '🎤 Voice message' : attachment ? `📎 ${attachment.name}` : 'New message';
        await features.push(ids, { kind: 'message', title: who?.name || 'New LOLAN message', body: label, tag: String(chat._id), path: `/#/chats/${chat._id}` });
      })().catch(() => {});
    }
    if (inserted) broadcast(chat.memberIds, { type: 'message.created', chatId: String(chat._id), message: publicMessage(item) });
    res.status(inserted ? 201 : 200).json({ message: publicMessage(item) });
  });
  app.patch('/api/v1/chats/:chatId/messages/:messageId', async (req, res) => {
    const chat = await member(req.params.chatId, req.uid);
    const value = text(req.body?.text, 'Message', 4000);
    const result = await messages.findOneAndUpdate({ _id: new ObjectId(id(req.params.messageId)), chatId: chat._id, senderId: req.uid, deleted: { $ne: true }, hiddenFor: { $ne: req.uid } }, { $set: { text: value, edited: true }, $inc: { revision: 1 } }, { returnDocument: 'after' });
    if (!result) fail(403, 'edit_not_allowed', 'Only the sender can edit an available message.');
    broadcast(chat.memberIds.filter(uid => !result.hiddenFor?.includes(uid)), { type: 'message.updated', chatId: String(chat._id), message: publicMessage(result) });
    res.json({ message: publicMessage(result) });
  });
  app.delete('/api/v1/chats/:chatId/messages/:messageId', async (req, res) => {
    const chat = await member(req.params.chatId, req.uid);
    const messageId = new ObjectId(id(req.params.messageId));
    if (req.query.scope === 'me') {
      const result = await messages.updateOne({ _id: messageId, chatId: chat._id }, { $addToSet: { hiddenFor: req.uid } });
      if (!result.matchedCount) fail(404, 'message_not_found', 'Message unavailable.');
      broadcast([req.uid], { type: 'message.hidden', chatId: String(chat._id), messageId: String(messageId) });
      return res.json({ hidden: true });
    }
    if (req.query.scope !== 'everyone') fail(422, 'invalid_scope', 'Choose who to delete the message for.');
    const result = await messages.findOneAndUpdate({ _id: messageId, chatId: chat._id, senderId: req.uid }, { $set: { text: '', deleted: true, reactions: [], replyTo: null }, $inc: { revision: 1 } }, { returnDocument: 'after' });
    if (!result) fail(403, 'delete_not_allowed', 'Only the sender can delete this message for everyone.');
    broadcast(chat.memberIds.filter(uid => !result.hiddenFor?.includes(uid)), { type: 'message.updated', chatId: String(chat._id), message: publicMessage(result) });
    res.json({ message: publicMessage(result) });
  });
  app.put('/api/v1/chats/:chatId/messages/:messageId/reaction', async (req, res) => {
    const chat = await member(req.params.chatId, req.uid);
    const emoji = req.body?.emoji;
    if (!['', '👍', '❤️', '😂', '👏', '😮', '😢'].includes(emoji)) fail(422, 'invalid_reaction', 'Choose a supported reaction.');
    const filtered = { $filter: { input: { $ifNull: ['$reactions', []] }, as: 'reaction', cond: { $ne: ['$$reaction.userId', { $literal: req.uid }] } } };
    const result = await messages.findOneAndUpdate({ _id: new ObjectId(id(req.params.messageId)), chatId: chat._id, deleted: { $ne: true }, hiddenFor: { $ne: req.uid } }, [{ $set: { reactions: { $concatArrays: [filtered, { $literal: emoji ? [{ userId: req.uid, emoji }] : [] }] }, revision: { $add: [{ $ifNull: ['$revision', 0] }, 1] } } }], { returnDocument: 'after' });
    if (!result) fail(404, 'message_not_found', 'Message unavailable.');
    broadcast(chat.memberIds.filter(uid => !result.hiddenFor?.includes(uid)), { type: 'message.updated', chatId: String(chat._id), message: publicMessage(result) });
    res.json({ message: publicMessage(result) });
  });
  app.put('/api/v1/chats/:chatId/read', async (req, res) => {
    const chat = await member(req.params.chatId, req.uid);
    const seen = new ObjectId(id(req.body?.messageId));
    if (!(await messages.findOne({ _id: seen, chatId: chat._id }))) fail(422, 'invalid_read_position', 'Message unavailable.');
    try { await readStates.updateOne({ chatId: chat._id, userId: req.uid }, { $max: { messageId: seen } }, { upsert: true }); }
    catch (error) { if (error.code !== 11000) throw error; await readStates.updateOne({ chatId: chat._id, userId: req.uid }, { $max: { messageId: seen } }); }
    broadcast([req.uid], { type: 'chats.read', chatId: String(chat._id) });
    res.json({ read: true });
  });

  app.use((req, res) => res.status(404).json({ error: { code: 'not_found', message: 'Endpoint not found.' } }));
  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    let status = error instanceof HttpError ? error.status : 500;
    let code = error instanceof HttpError ? error.code : 'server_error';
    let message = error instanceof HttpError ? error.message : 'LOLAN could not complete that request. Please retry.';
    if (error.type === 'entity.too.large') { status = 413; code = 'too_large'; message = 'That upload is too large.'; }
    if (error.type === 'entity.parse.failed') { status = 400; code = 'invalid_json'; message = 'Invalid request format.'; }
    if (status === 500) console.error('Request failed', { name: error.name, code: error.code || 'internal' });
    // Do not return token, database URI, stack traces or Firebase internals.
    res.status(status).json({ error: { code, message } });
  });

  const server = http.createServer(app);
  server.requestTimeout = 30000;
  const wss = new WebSocketServer({ noServer: true, maxPayload: 16384, perMessageDeflate: false });
  server.on('upgrade', (req, socket, head) => {
    let url;
    try { url = new URL(req.url, 'http://localhost'); } catch { socket.destroy(); return; }
    // Match the one trusted Render ingress used by Express above. Use the
    // nearest forwarded address, not arbitrary earlier client-supplied entries.
    const forwarded = typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'].split(',').at(-1).trim() : '';
    const address = isIP(forwarded) ? forwarded : req.socket.remoteAddress;
    if (url.pathname !== '/ws' || !allowedOrigins.has(req.headers.origin) || !allowUpgrade(address) || wss.clients.size >= 500) { socket.destroy(); return; }
    // No token in URLs or logs. Authenticate in the first frame over WSS.
    wss.handleUpgrade(req, socket, head, client => wss.emit('connection', client));
  });
  wss.on('connection', socket => {
    let checking = false;
    let expiresTimer;
    let busy = false;
    socket.alive = true;
    let eventWindow = Date.now();
    let eventCount = 0;
    const authTimeout = setTimeout(() => socket.close(4001, 'Authentication required'), 10000);
    authTimeout.unref?.();
    socket.on('pong', () => { socket.alive = true; });
    socket.on('error', () => {});
    socket.on('close', () => {
      clearTimeout(authTimeout); clearTimeout(expiresTimer);
      const active = sessions.get(socket.uid);
      active?.delete(socket);
      if (active?.size === 0) sessions.delete(socket.uid);
      presenceChanged(socket.uid);
    });
    socket.on('message', async raw => {
      if (Date.now() - eventWindow >= 60000) { eventWindow = Date.now(); eventCount = 0; }
      if (++eventCount > 60) { socket.close(1008, 'Too many events'); return; }
      let event;
      try { event = JSON.parse(raw.toString()); } catch { socket.close(1008, 'Invalid event'); return; }
      if (!event || typeof event !== 'object' || Array.isArray(event)) { socket.close(1008, 'Invalid event'); return; }
      try {
        if (!socket.uid) {
          if (checking || event.type !== 'auth') { socket.close(4001, 'Authentication required'); return; }
          checking = true;
          const claims = await verified(event.token);
          if (!(await users.findOne({ _id: claims.uid }))) { socket.close(4003, 'Profile required'); return; }
          if (socket.readyState !== WebSocket.OPEN) return;
          const active = sessions.get(claims.uid) || new Set();
          if (active.size >= 6) { socket.close(4008, 'Too many sessions'); return; }
          socket.uid = claims.uid; active.add(socket); sessions.set(claims.uid, active);
          clearTimeout(authTimeout);
          expiresTimer = setTimeout(() => socket.close(4001, 'Refresh session'), Math.max(1000, claims.exp * 1000 - Date.now()));
          expiresTimer.unref?.();
          socket.send(JSON.stringify({ type: 'ready', userId: socket.uid }));
          presenceChanged(socket.uid);
          return;
        }
        if (event.type !== 'typing' || busy) return;
        busy = true;
        const chat = await member(event.chatId, socket.uid);
        broadcast(chat.memberIds.filter(uid => uid !== socket.uid), { type: 'typing', chatId: String(chat._id), userId: socket.uid, active: event.active === true });
      } catch (error) {
        if (!socket.uid) socket.close(4001, 'Authentication failed');
        else if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ type: 'error', code: error instanceof HttpError ? error.code : 'event_failed' }));
      } finally { busy = false; }
    });
  });
  const heartbeat = setInterval(() => {
    for (const socket of wss.clients) {
      if (socket.readyState !== WebSocket.OPEN) continue;
      if (!socket.alive) { socket.terminate(); continue; }
      socket.alive = false; socket.ping();
    }
  }, 30000);
  heartbeat.unref?.();

  async function close() {
    features.close();
    clearInterval(heartbeat);
    for (const allowed of [allowIp, allowUser, allowWrite, allowUpgrade]) allowed.close();
    for (const socket of wss.clients) socket.terminate();
    await new Promise(resolve => wss.close(resolve));
    if (server.listening) { server.closeIdleConnections(); await new Promise(resolve => server.close(resolve)); }
  }
  return { server, close };
}

async function start() {
  if (!process.env.MONGODB_URI) throw new Error('Set MONGODB_URI in Render.');
  const secretPath = process.env.FIREBASE_SERVICE_ACCOUNT_PATH || '/etc/secrets/firebase-admin.json';
  const serviceAccount = JSON.parse(fs.readFileSync(secretPath, 'utf8'));
  if (!serviceAccount.project_id || !serviceAccount.private_key || !serviceAccount.client_email) throw new Error('The Firebase service account file is incomplete.');
  const allowedOrigins = originList(process.env.CLIENT_ORIGINS);
  initializeApp({ credential: cert(serviceAccount) });
  const client = new MongoClient(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 10000, maxPoolSize: 20 });
  await client.connect();
  const db = client.db(process.env.MONGODB_DB || 'lolan');
  await featureIndexes(db);
  await ensureIndexes(db); // Fail closed if identity/message uniqueness is unavailable.
  const service = createService({ db, auth: getAuth(), allowedOrigins });
  const port = Number(process.env.PORT || 10000);
  service.server.listen(port, '0.0.0.0', () => console.log(`LOLAN chat service ready on port ${port}`));
  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return; shuttingDown = true;
    const timer = setTimeout(() => process.exit(1), 10000); timer.unref();
    await service.close(); await client.close(); clearTimeout(timer);
  };
  process.on('SIGTERM', shutdown); process.on('SIGINT', shutdown);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  start().catch(error => {
    console.error('Startup failed. Check MongoDB access, CLIENT_ORIGINS and the Firebase secret file.', { name: error.name, code: error.code || 'configuration' });
    process.exit(1);
  });
}
