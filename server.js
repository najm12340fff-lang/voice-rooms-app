const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 2e6 });
app.use(express.static('.'));

const DEFAULT_ROOMS = ['ملتقى الأحبة', 'عمار شهد نتالي', 'ملتقى الأحبة عمار شهد نتالي'];
let seq = 0;
const rooms = DEFAULT_ROOMS.map((name, i) => ({
  id: 'room' + (i + 1), name, owner: null, fixed: true,
  seats: Array(9).fill(null), users: {}
}));

const clean = (v, n) => String(v == null ? '' : v).trim().slice(0, n);
const roomList = () => rooms.map(r => ({
  id: r.id, name: r.name, owner: r.owner, count: Object.keys(r.users).length
}));
const broadcastRooms = () => io.emit('rooms', roomList());
const findRoom = s => rooms.find(x => x.id === s.data.roomId);

function sync(r) {
  io.to(r.id).emit('sync', {
    roomId: r.id, roomName: r.name,
    seats: r.seats.map(id => (id && r.users[id]) ? r.users[id].name : null),
    seatIds: r.seats,
    users: Object.entries(r.users).map(([id, u]) => ({ id, name: u.name, seat: u.seat }))
  });
}

function leaveRoom(s) {
  const r = findRoom(s);
  if (!r) return;
  const u = r.users[s.id];
  if (u && u.seat !== null) r.seats[u.seat] = null;
  delete r.users[s.id];
  s.leave(r.id);
  s.data.roomId = null;
  if (!r.fixed && Object.keys(r.users).length === 0) {
    rooms.splice(rooms.indexOf(r), 1);
  } else {
    sync(r);
  }
  broadcastRooms();
}

io.on('connection', s => {
  s.data = { roomId: null, name: 'ضيف' };
  s.emit('rooms', roomList());

  s.on('createRoom', (payload, ack) => {
    const name = clean(payload && payload.name, 40);
    const owner = clean(payload && payload.owner, 30) || 'ضيف';
    if (!name) { if (ack) ack({ ok: false, error: 'اكتب اسم الروم' }); return; }
    if (rooms.length >= 100) { if (ack) ack({ ok: false, error: 'الرومات مليانة الحين' }); return; }
    const r = {
      id: 'room-' + Date.now().toString(36) + '-' + (++seq),
      name, owner, fixed: false, seats: Array(9).fill(null), users: {}
    };
    rooms.push(r);
    broadcastRooms();
    if (ack) ack({ ok: true, room: { id: r.id, name: r.name } });
  });

  s.on('join', ({ roomId, name } = {}) => {
    const r = rooms.find(x => x.id === roomId);
    if (!r) return;
    if (s.data.roomId && s.data.roomId !== roomId) leaveRoom(s);
    s.data = { roomId, name: clean(name, 30) || 'ضيف' };
    r.users[s.id] = { name: s.data.name, seat: null };
    s.join(roomId);
    sync(r);
    broadcastRooms();
  });

  s.on('leave', () => leaveRoom(s));

  s.on('rename', name => {
    s.data.name = clean(name, 30) || s.data.name;
    const r = findRoom(s);
    if (r && r.users[s.id]) { r.users[s.id].name = s.data.name; sync(r); }
  });

  s.on('seat', n => {
    const r = findRoom(s);
    if (!r) return;
    const u = r.users[s.id];
    if (!u) return;
    if (n === null) {
      if (u.seat !== null) r.seats[u.seat] = null;
      u.seat = null;
    } else if (Number.isInteger(n) && n >= 0 && n < 9 && r.seats[n] === null) {
      if (u.seat !== null) r.seats[u.seat] = null;
      r.seats[n] = s.id;
      u.seat = n;
    } else {
      return;
    }
    sync(r);
  });

  s.on('signal', ({ to, data } = {}) => {
    if (to && data) io.to(to).emit('signal', { from: s.id, data });
  });

  s.on('chat', text => {
    const r = findRoom(s);
    const t = clean(text, 300);
    if (r && t) io.to(r.id).emit('chat', { name: s.data.name, text: t });
  });

  s.on('gift', gift => {
    const r = findRoom(s);
    const g = clean(gift, 8);
    if (r && g) io.to(r.id).emit('gift', { name: s.data.name, gift: g });
  });

  s.on('voice', dataUrl => {
    const r = findRoom(s);
    if (r && typeof dataUrl === 'string' && dataUrl.startsWith('data:audio/') && dataUrl.length < 1500000) {
      io.to(r.id).emit('voice', { name: s.data.name, data: dataUrl });
    }
  });

  s.on('dm', ({ to, text } = {}) => {
    const t = clean(text, 300);
    if (to && t) io.to(to).emit('dm', { from: s.id, name: s.data.name, text: t });
  });

  s.on('disconnect', () => leaveRoom(s));
});

server.listen(process.env.PORT || 3000, () => console.log('Listening on ' + (process.env.PORT || 3000)));
