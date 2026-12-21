const express=require('express'),http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const {Server}=require('socket.io');
const app=express(),server=http.createServer(app);
const io=new Server(server,{maxHttpBufferSize:2e6});
app.use(express.json({limit:'1mb'}));
const ICON=Buffer.from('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','base64');
app.get('/icon-512.png',(q,r)=>r.type('png').send(ICON));
app.get('/manifest.json',(q,r)=>r.type('application/manifest+json').json({name:'ملتقى الأحبة',short_name:'ملتقى الأحبة',lang:'ar',dir:'rtl',start_url:'/',scope:'/',display:'standalone',background_color:'#341c63',theme_color:'#341c63',icons:[{src:'/icon-512.png',sizes:'512x512',type:'image/png',purpose:'any maskable'}]}));
app.get('/sw.js',(q,r)=>r.type('application/javascript').send("self.addEventListener('install',e=>{e.waitUntil(caches.open('v2').then(c=>c.add('/')));self.skipWaiting();});self.addEventListener('activate',e=>e.waitUntil(clients.claim()));self.addEventListener('fetch',e=>{if(e.request.method!=='GET')return;e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)));});"));
app.use(express.static('.'));
const DBF=process.env.DATA_FILE||path.join(__dirname,'data.json');
let db={users:[],sessions:{},rooms:[],reports:[],dms:[],seq:1000,roomSeq:0};
try{if(fs.existsSync(DBF))db=Object.assign(db,JSON.parse(fs.readFileSync(DBF,'utf8')));}catch(e){console.error('db load',e.message);}
let saveT=null;function save(){clearTimeout(saveT);saveT=setTimeout(()=>{try{fs.writeFileSync(DBF,JSON.stringify(db));}catch(e){console.error('db save',e.message);}},200);}
const clean=(v,n)=>String(v==null?'':v).trim().slice(0,n);
const hash=p=>{const s=crypto.randomBytes(16).toString('hex');return s+':'+crypto.scryptSync(p,s,32).toString('hex');};
const verify=(p,h)=>{if(!h||!h.includes(':'))return false;const[s,x]=h.split(':');try{return crypto.timingSafeEqual(Buffer.from(x,'hex'),crypto.scryptSync(p,s,32));}catch(e){return false;}};
const COLORS=['#7c3aed','#db2777','#ea580c','#059669','#0284c7','#ca8a04','#dc2626','#4f46e5'];
const pub=u=>({id:u.id,username:u.username,name:u.name,color:u.color,bio:u.bio||'',points:u.points||0,isAdmin:!!u.isAdmin,followers:db.users.filter(x=>(x.following||[]).includes(u.id)).length,following:(u.following||[]).length,created:u.created});
const byId=id=>db.users.find(u=>u.id===id);
function notify(userId,text,type){const u=byId(userId);if(!u)return;u.notifs=u.notifs||[];u.notifs.unshift({id:Date.now()+Math.random(),text:clean(text,200),type:type||'info',at:Date.now(),read:false});u.notifs=u.notifs.slice(0,50);save();for(const s of io.sockets.sockets.values())if(s.data.userId===userId)s.emit('notif',u.notifs[0]);}
function auth(q,r,next){const t=(q.headers.authorization||'').replace('Bearer ','');const id=db.sessions[t];const u=id&&byId(id);if(!u)return r.status(401).json({error:'سجل دخولك أول'});q.user=u;q.token=t;next();}
app.post('/api/register',(q,r)=>{const username=clean(q.body.username,30).toLowerCase(),name=clean(q.body.name,30),pass=String(q.body.password||'');
 if(!/^[a-z0-9_.-]{3,30}$/.test(username))return r.status(400).json({error:'اسم المستخدم إنجليزي 3 أحرف على الأقل'});
 if(!name||pass.length<6)return r.status(400).json({error:'اكتب الاسم وكلمة سر 6 أحرف على الأقل'});
 if(db.users.some(u=>u.username===username))return r.status(400).json({error:'اسم المستخدم مستخدم'});
 const u={id:++db.seq,username,name,pass:hash(pass),color:COLORS[db.seq%COLORS.length],bio:'',points:0,following:[],blocked:[],notifs:[],isAdmin:db.users.length===0,created:Date.now()};
 db.users.push(u);const token=crypto.randomBytes(24).toString('hex');db.sessions[token]=u.id;save();
 r.json({token,user:pub(u),following:u.following,blocked:u.blocked});});
app.post('/api/login',(q,r)=>{const u=db.users.find(x=>x.username===clean(q.body.username,30).toLowerCase());
 if(!u||!verify(String(q.body.password||''),u.pass))return r.status(401).json({error:'اسم المستخدم أو كلمة السر غلط'});
 const token=crypto.randomBytes(24).toString('hex');db.sessions[token]=u.id;save();
 r.json({token,user:pub(u),following:u.following||[],blocked:u.blocked||[]});});
app.post('/api/logout',auth,(q,r)=>{delete db.sessions[q.token];save();r.json({ok:true});});
app.get('/api/me',auth,(q,r)=>r.json({user:pub(q.user),following:q.user.following||[],blocked:q.user.blocked||[],notifs:q.user.notifs||[]}));
app.post('/api/profile',auth,(q,r)=>{if(q.body.name)q.user.name=clean(q.body.name,30);if(q.body.bio!==undefined)q.user.bio=clean(q.body.bio,120);if(COLORS.includes(q.body.color))q.user.color=q.body.color;save();r.json({user:pub(q.user)});});
app.post('/api/password',auth,(q,r)=>{if(!verify(String(q.body.old||''),q.user.pass))return r.status(400).json({error:'كلمة السر الحالية غلط'});
 if(String(q.body.next||'').length<6)return r.status(400).json({error:'الجديدة 6 أحرف على الأقل'});q.user.pass=hash(String(q.body.next));save();r.json({ok:true});});
app.post('/api/delete-account',auth,(q,r)=>{if(!verify(String(q.body.password||''),q.user.pass))return r.status(400).json({error:'كلمة السر غلط'});
 db.users=db.users.filter(u=>u.id!==q.user.id);for(const t in db.sessions)if(db.sessions[t]===q.user.id)delete db.sessions[t];save();r.json({ok:true});});
app.get('/api/users',auth,(q,r)=>{const s=clean(q.query.q,30).toLowerCase();r.json(db.users.filter(u=>u.id!==q.user.id&&(!s||u.name.toLowerCase().includes(s)||u.username.includes(s))).slice(0,50).map(pub));});
app.post('/api/follow',auth,(q,r)=>{const t=byId(+q.body.id);if(!t||t.id===q.user.id)return r.status(400).json({error:'مستخدم غير موجود'});
 q.user.following=q.user.following||[];const i=q.user.following.indexOf(t.id);
 if(i>=0)q.user.following.splice(i,1);else{q.user.following.push(t.id);notify(t.id,q.user.name+' تابعك','follow');}
 save();r.json({following:q.user.following});});
app.post('/api/block',auth,(q,r)=>{const t=byId(+q.body.id);if(!t)return r.status(400).json({error:'غير موجود'});
 q.user.blocked=q.user.blocked||[];const i=q.user.blocked.indexOf(t.id);
 if(i>=0)q.user.blocked.splice(i,1);else q.user.blocked.push(t.id);save();r.json({blocked:q.user.blocked});});
app.post('/api/report',auth,(q,r)=>{db.reports.unshift({id:Date.now(),from:q.user.id,fromName:q.user.name,about:+q.body.id||null,reason:clean(q.body.reason,200),at:Date.now(),done:false});db.reports=db.reports.slice(0,200);save();r.json({ok:true});});
app.post('/api/notifs/read',auth,(q,r)=>{(q.user.notifs||[]).forEach(n=>n.read=true);save();r.json({ok:true});});
app.get('/api/myrooms',auth,(q,r)=>r.json(db.rooms.filter(x=>x.ownerId===q.user.id).map(x=>({id:x.id,name:x.name,private:!!x.passHash}))));
const admin=(q,r,n)=>{if(!q.user.isAdmin)return r.status(403).json({error:'للمشرف فقط'});n();};
app.get('/api/admin',auth,admin,(q,r)=>r.json({stats:{users:db.users.length,rooms:rooms.length,reports:db.reports.filter(x=>!x.done).length,online:[...io.sockets.sockets.values()].filter(s=>s.data.userId).length},users:db.users.map(pub),reports:db.reports.slice(0,50),rooms:roomList()}));
app.post('/api/admin/delete-user',auth,admin,(q,r)=>{db.users=db.users.filter(u=>u.id!==+q.body.id);save();r.json({ok:true});});
app.post('/api/admin/report-done',auth,admin,(q,r)=>{const x=db.reports.find(v=>v.id===+q.body.id);if(x)x.done=true;save();r.json({ok:true});});
app.post('/api/admin/delete-room',auth,admin,(q,r)=>{const i=rooms.findIndex(x=>x.id===q.body.id&&!x.fixed);if(i>=0){io.to(rooms[i].id).emit('kicked','أغلق المشرف الروم');rooms.splice(i,1);db.rooms=db.rooms.filter(x=>x.id!==q.body.id);save();broadcastRooms();}r.json({ok:true});});
const FIXED=['ملتقى الأحبة','عمار شهد نتالي','ملتقى الأحبة عمار شهد نتالي'];
let rooms=FIXED.map((name,i)=>({id:'room'+(i+1),name,ownerId:null,ownerName:'نجم',fixed:true,passHash:null,seats:Array(9).fill(null),users:{},muted:{},requests:[],quiz:null}));
for(const x of db.rooms)rooms.push({id:x.id,name:x.name,ownerId:x.ownerId,ownerName:x.ownerName,fixed:false,passHash:x.passHash,seats:Array(9).fill(null),users:{},muted:{},requests:[],quiz:null});
const roomList=()=>rooms.map(r=>({id:r.id,name:r.name,ownerId:r.ownerId,ownerName:r.ownerName,count:Object.keys(r.users).length,private:!!r.passHash,fixed:r.fixed}));
const broadcastRooms=()=>io.emit('rooms',roomList());
const findRoom=s=>rooms.find(x=>x.id===s.data.roomId);
const hostId=r=>r.ownerId||(r.seats[0]&&r.users[r.seats[0]]?r.users[r.seats[0]].userId:null);
function sync(r){io.to(r.id).emit('sync',{roomId:r.id,roomName:r.name,hostId:hostId(r),
 seats:r.seats.map(id=>(id&&r.users[id])?{name:r.users[id].name,userId:r.users[id].userId,color:r.users[id].color,muted:!!r.muted[id]}:null),seatIds:r.seats,
 users:Object.entries(r.users).map(([id,u])=>({id,name:u.name,userId:u.userId,color:u.color,seat:u.seat,muted:!!r.muted[id]})),requests:r.requests});}
function leaveRoom(s){const r=findRoom(s);if(!r)return;const u=r.users[s.id];
 if(u&&u.seat!==null)r.seats[u.seat]=null;delete r.users[s.id];delete r.muted[s.id];
 r.requests=r.requests.filter(x=>x.socketId!==s.id);s.leave(r.id);s.data.roomId=null;sync(r);broadcastRooms();}
const QUESTIONS=[['عاصمة السعودية؟',['الرياض','جدة','مكة'],0],['كم عدد أيام الأسبوع؟',['5','7','10'],1],['أكبر كوكب؟',['الأرض','المريخ','المشتري'],2],['لون السماء الصافية؟',['أزرق','أخضر','أحمر'],0],['كم 5+7؟',['10','12','14'],1],['أسرع حيوان بري؟',['الأسد','الفهد','الحصان'],1],['عاصمة مصر؟',['القاهرة','الإسكندرية','الجيزة'],0],['كم شهر بالسنة؟',['10','11','12'],2],['أكبر محيط؟',['الأطلسي','الهادئ','الهندي'],1],['لون الليمون؟',['أصفر','بنفسجي','أسود'],0]];
io.on('connection',s=>{
 const token=s.handshake.auth&&s.handshake.auth.token;const uid=token&&db.sessions[token];const me=uid&&byId(uid);
 s.data={roomId:null,userId:me?me.id:null,name:me?me.name:'ضيف',color:me?me.color:'#888',lastChat:0};
 function broadcastActive(){const seen={};for(const x of io.sockets.sockets.values())if(x.data.userId)seen[x.data.userId]={id:x.data.userId,name:x.data.name,color:x.data.color};io.emit('active',Object.values(seen));}
 s.emit('rooms',roomList());broadcastActive();
 s.on('setName',n=>{if(!s.data.userId)s.data.name=clean(n,30)||'ضيف';});
 s.on('createRoom',(p,ack)=>{if(!s.data.userId)return ack&&ack({ok:false,error:'سجل دخولك لإنشاء روم'});
  const name=clean(p&&p.name,40);if(!name)return ack&&ack({ok:false,error:'اكتب اسم الروم'});
  const id='room-'+(++db.roomSeq)+'-'+Date.now().toString(36);
  const meta={id,name,ownerId:s.data.userId,ownerName:s.data.name,passHash:p.password?hash(String(p.password).slice(0,50)):null};
  db.rooms.push(meta);save();rooms.push({...meta,fixed:false,seats:Array(9).fill(null),users:{},muted:{},requests:[],quiz:null});
  broadcastRooms();ack&&ack({ok:true,room:{id,name}});});
 s.on('join',(p,ack)=>{const r=rooms.find(x=>x.id===(p&&p.roomId));if(!r)return ack&&ack({ok:false,error:'الروم غير موجود'});
  if(r.passHash&&r.ownerId!==s.data.userId&&!verify(String(p.password||''),r.passHash))return ack&&ack({ok:false,error:'كلمة سر الروم غلط',needPass:true});
  if(s.data.roomId&&s.data.roomId!==r.id)leaveRoom(s);
  if(!s.data.userId&&p.name)s.data.name=clean(p.name,30);
  s.data.roomId=r.id;r.users[s.id]={name:s.data.name,userId:s.data.userId,color:s.data.color,seat:null};
  s.join(r.id);sync(r);broadcastRooms();ack&&ack({ok:true});});
 s.on('leave',()=>leaveRoom(s));
 s.on('seat',n=>{const r=findRoom(s);if(!r||!r.users[s.id])return;const u=r.users[s.id];
  if(n===null){if(u.seat!==null)r.seats[u.seat]=null;u.seat=null;}
  else if(Number.isInteger(n)&&n>=0&&n<9&&r.seats[n]===null){if(u.seat!==null)r.seats[u.seat]=null;r.seats[n]=s.id;u.seat=n;}
  else return;sync(r);});
 s.on('micRequest',()=>{const r=findRoom(s);if(!r||!r.users[s.id]||r.users[s.id].seat!==null)return;
  if(!r.requests.some(x=>x.socketId===s.id))r.requests.push({socketId:s.id,name:s.data.name,userId:s.data.userId});sync(r);});
 s.on('micDecision',({socketId,accept}={})=>{const r=findRoom(s);if(!r||hostId(r)!==s.data.userId)return;
  r.requests=r.requests.filter(x=>x.socketId!==socketId);
  if(accept&&r.users[socketId]){const free=r.seats.indexOf(null);if(free>=0){r.seats[free]=socketId;r.users[socketId].seat=free;io.to(socketId).emit('micGranted',free);}}
  else io.to(socketId).emit('micDenied');sync(r);});
 s.on('adminMute',socketId=>{const r=findRoom(s);if(!r||hostId(r)!==s.data.userId)return;r.muted[socketId]=!r.muted[socketId];io.to(socketId).emit('forceMute',!!r.muted[socketId]);sync(r);});
 s.on('kick',socketId=>{const r=findRoom(s);if(!r||hostId(r)!==s.data.userId)return;const t=io.sockets.sockets.get(socketId);if(t){t.emit('kicked','طلعك المضيف من الروم');leaveRoom(t);}});
 s.on('signal',({to,data}={})=>{if(to&&data&&findRoom(s))io.to(to).emit('signal',{from:s.id,data});});
 const rate=()=>{const now=Date.now();if(now-s.data.lastChat<400)return false;s.data.lastChat=now;return true;};
 s.on('chat',text=>{const r=findRoom(s),t=clean(text,300);if(r&&t&&rate())io.to(r.id).emit('chat',{name:s.data.name,userId:s.data.userId,color:s.data.color,text:t});});
 s.on('image',d=>{const r=findRoom(s);if(r&&typeof d==='string'&&d.startsWith('data:image/')&&d.length<900000)io.to(r.id).emit('image',{name:s.data.name,userId:s.data.userId,data:d});});
 s.on('gift',g=>{const r=findRoom(s),x=clean(g,8);if(r&&x)io.to(r.id).emit('gift',{name:s.data.name,gift:x});});
 s.on('react',e=>{const r=findRoom(s),x=clean(e,8);if(r&&x)io.to(r.id).emit('react',{name:s.data.name,emoji:x});});
 s.on('voice',d=>{const r=findRoom(s);if(r&&typeof d==='string'&&d.startsWith('data:audio/')&&d.length<1500000)io.to(r.id).emit('voice',{name:s.data.name,data:d});});
 s.on('dm',({toUserId,to,text,image}={})=>{const t=clean(text,300);const img=(typeof image==='string'&&image.startsWith('data:image/')&&image.length<900000)?image:null;
  if(!t&&!img)return;
  if(toUserId){const target=byId(+toUserId);if(!target)return;
   if((target.blocked||[]).includes(s.data.userId))return s.emit('dmBlocked');
   db.dms.push({from:s.data.userId,to:target.id,text:t,image:img?'(صورة)':null,at:Date.now()});db.dms=db.dms.slice(-500);save();
   let online=false;for(const x of io.sockets.sockets.values())if(x.data.userId===target.id){x.emit('dm',{from:s.id,fromUserId:s.data.userId,name:s.data.name,text:t,image:img});online=true;}
   if(!online)notify(target.id,'رسالة خاصة من '+s.data.name,'dm');
  }else if(to)io.to(to).emit('dm',{from:s.id,fromUserId:s.data.userId,name:s.data.name,text:t,image:img});});
 s.on('invite',({userId}={})=>{const r=findRoom(s);if(!r||!userId)return;notify(+userId,s.data.name+' دعاك لروم '+r.name,'invite');
  for(const x of io.sockets.sockets.values())if(x.data.userId===+userId)x.emit('invite',{from:s.data.name,roomId:r.id,roomName:r.name});});
 s.on('quizStart',()=>{const r=findRoom(s);if(!r||r.quiz)return;const q=QUESTIONS[Math.floor(Math.random()*QUESTIONS.length)];
  r.quiz={q:q[0],opts:q[1],answer:q[2],answered:{}};io.to(r.id).emit('quiz',{q:q[0],opts:q[1],by:s.data.name});
  setTimeout(()=>{if(r.quiz){io.to(r.id).emit('quizEnd',{answer:r.quiz.opts[r.quiz.answer]});r.quiz=null;}},30000);});
 s.on('quizAnswer',i=>{const r=findRoom(s);if(!r||!r.quiz||!s.data.userId||r.quiz.answered[s.data.userId])return;
  r.quiz.answered[s.data.userId]=true;const ok=i===r.quiz.answer;
  if(ok){const u=byId(s.data.userId);if(u){u.points=(u.points||0)+10;save();}}
  s.emit('quizResult',{ok,points:ok?10:0});
  io.to(r.id).emit('chat',{name:'🎮 اللعبة',text:s.data.name+(ok?' جاوب صح +10 نقاط':' جاوب غلط')});});
 s.on('disconnect',()=>{leaveRoom(s);broadcastActive();});
});
server.listen(process.env.PORT||3000,()=>console.log('Listening on '+(process.env.PORT||3000)));
