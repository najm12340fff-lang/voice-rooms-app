const express=require('express'),http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto'),zlib=require('zlib');
const {Server}=require('socket.io');
const app=express(),server=http.createServer(app);app.disable('x-powered-by');app.set('env','production'); /* 4.67: لا stack من finalhandler */
app.set('trust proxy',1);
app.use((q,r,n)=>{r.set({'X-Content-Type-Options':'nosniff','X-Frame-Options':'SAMEORIGIN','Referrer-Policy':'no-referrer','Permissions-Policy':'microphone=(self),camera=(self),geolocation=()','Cross-Origin-Opener-Policy':'same-origin','Cross-Origin-Resource-Policy':'same-origin','X-Permitted-Cross-Domain-Policies':'none','Content-Security-Policy':"default-src 'self'; script-src 'self' https://cdn.moyasar.com; script-src-attr 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://cdn.moyasar.com; style-src-attr 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' data: blob:; connect-src 'self' https://api.moyasar.com https://cdn.moyasar.com; font-src 'self' data:; frame-src https://api.moyasar.com https://cdn.moyasar.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self' https://api.moyasar.com"});if(q.secure||q.headers['x-forwarded-proto']==='https')r.set('Strict-Transport-Security','max-age=31536000; includeSubDomains');n();});
/* 4.65 (77): نقل مشفر — أي طلب وصل البروكسي بـhttp يُحوَّل https (المحلي مستثنى) */
app.use((q,r,n)=>{try{const _proto=String(q.headers['x-forwarded-proto']||'').split(',')[0].trim();
 const _host=String(q.headers.host||'').split(':')[0].toLowerCase();
 if(_proto==='http'&&_host&&(_host.endsWith('.onrender.com')||_host===(process.env.APP_HOST||'').toLowerCase())&&!['localhost','127.0.0.1','::1'].includes(_host))
  return r.redirect(308,'https://'+q.headers.host+q.originalUrl);}catch(e){}n();});
function tokHash(t){return crypto.createHash('sha256').update(String(t||'')).digest('hex');}
/* 4.77: جلسات آمنة — كوكي HttpOnly+Secure+SameSite=Strict + CSRF مزدوج + ترحيل/تدوير + كشف إعادة استخدام.
   Bearer يبقى مقبولًا للترحيل والعملاء غير المتصفح؛ المتصفح (Origin موجود) لا يستلم التوكن في الجسم أبدًا. */
const SESS_COOKIE477='mltq_session',CSRF_COOKIE477='mltq_csrf';
function parseCookies477(hdr){const o={};for(const p of String(hdr||'').split(';')){const i=p.indexOf('=');if(i>0){try{o[p.slice(0,i).trim()]=decodeURIComponent(p.slice(i+1).trim());}catch(e){o[p.slice(0,i).trim()]=p.slice(i+1).trim();}}}return o;}
function reqToken477(q){const b=String((q.headers&&q.headers.authorization)||'').replace(/^Bearer\s+/i,'').trim();if(b&&b!=='cookie')return{token:b,via:'bearer'};const c=parseCookies477(q.headers&&q.headers.cookie)[SESS_COOKIE477];return{token:c||'',via:c?'cookie':''};}
function cookieSecure477(q){const proto=String((q.headers&&q.headers['x-forwarded-proto'])||'').split(',')[0].trim();const host=String((q.headers&&q.headers.host)||'').split(':')[0].toLowerCase();return proto==='https'||!!q.secure||!['localhost','127.0.0.1','::1',''].includes(host);} /* 4.86: Secure دائمًا إلا المحلي */
function setSessionCookies477(q,r,token,maxAgeSec){const sec=cookieSecure477(q)?'; Secure':'';const csrf=crypto.randomBytes(32).toString('hex');
 r.append('Set-Cookie',SESS_COOKIE477+'='+token+'; Path=/; HttpOnly'+sec+'; SameSite=Strict; Max-Age='+Math.max(0,Math.floor(maxAgeSec)));
 r.append('Set-Cookie',CSRF_COOKIE477+'='+csrf+'; Path=/;'+sec+'; SameSite=Strict; Max-Age='+Math.max(0,Math.floor(maxAgeSec)));return csrf;}
function clearSessionCookies477(q,r){const sec=cookieSecure477(q)?'; Secure':'';for(const n of[SESS_COOKIE477,CSRF_COOKIE477])r.append('Set-Cookie',n+'=; Path=/;'+(n===SESS_COOKIE477?' HttpOnly':'')+sec+'; SameSite=Strict; Max-Age=0');}
function tombstone477(hash,userId,reason,ip){if(!hash)return;db.revokedSessions477=(db.revokedSessions477&&typeof db.revokedSessions477==='object')?db.revokedSessions477:{};
 db.revokedSessions477[hash]={userId:userId||null,at:Date.now(),reason:String(reason||'revoked'),ip:String(ip||'')};
 const ks=Object.keys(db.revokedSessions477);if(ks.length>5000)for(const k of ks.slice(0,ks.length-5000))delete db.revokedSessions477[k];}
function reuseCheck477(token,ip){/* 4.77 (6): إعادة استخدام توكن مُدوَّر/ملغى — تسجيل مهدّأ، وإلغاء الكل إن جاء من IP مختلف بعد فترة السماح */
 try{const h=tokHash(token);const t=db.revokedSessions477&&db.revokedSessions477[h];if(!t||!t.userId)return false;
  const age=Date.now()-(t.at||0);
  if(typeof secLogThrottle470==='function')secLogThrottle470('reuse|'+h,'session-reuse',t.userId,t.userId,'محاولة استعمال جلسة ملغاة/مُدوَّرة ('+t.reason+')',ip,'high');
  if(age>120000&&t.ip&&ip&&String(ip)!==String(t.ip)&&(t.reason==='migrate'||t.reason==='password'||t.reason==='recover')){
   let n=0;for(const k in db.sessions)if(db.sessions[k]===t.userId){tombstone477(k,t.userId,'reuse-revoke',ip);delete db.sessions[k];if(db.sessionMeta)delete db.sessionMeta[k];n++;}
   if(n){if(typeof disconnectSessions417==='function')disconnectSessions417(t.userId,null);
    if(typeof secLog417==='function')secLog417('session-reuse-revoke',t.userId,t.userId,'أُلغيت كل الجلسات ('+n+') لإعادة استخدام جلسة مُدوَّرة من اتصال مختلف',ip,'high');
    if(typeof notify==='function')notify(t.userId,'أُلغيت كل جلساتك لاشتباه سرقة جلسة 🔐 سجل دخولك من جديد وغيّر كلمة السر','security');save();}}
  return true;}catch(e){return false;}}
function issueSession477(q,r,userId){const token=crypto.randomBytes(32).toString('hex');db.sessions[tokHash(token)]=userId;noteSession(q,token,userId);
 if(typeof capSessions454==='function')capSessions454(userId,tokHash(token));
 const csrf=setSessionCookies477(q,r,token,SESSION_TTL_MS/1000);return{token,csrf};}
function browserReq477(q){return !!q.headers.origin;} /* المتصفح يرسل Origin دائمًا في POST؛ غيابه = عميل غير متصفح/اختبار */
function loginFailIp477(ip){db.loginFails=db.loginFails||{};const k='ipfail|'+(ip||'');const x=db.loginFails[k]||{n:0,until:0,level:0,lastAt:0};
 if(x.lastAt&&Date.now()-x.lastAt>3600000){x.n=0;x.level=0;}x.lastAt=Date.now();x.n++;
 if(x.n>=20){const d=[10,30,60,180,360];x.until=Date.now()+d[Math.min(x.level||0,4)]*60000;x.level=(x.level||0)+1;x.n=0;
  try{if(typeof secLog417==='function')secLog417('login-ip-lockout',null,null,'قفل دخول اتصال بعد 20 فشلًا على حسابات متعددة',ip,'high');}catch(e){}}
 db.loginFails[k]=x;save();}

const io=new Server(server,{pingInterval:25000,pingTimeout:60000,maxHttpBufferSize:2e6,cors:{origin:false},allowRequest:(q,cb)=>{try{const o=q.headers.origin;if(!o)return cb(null,true);const h=new URL(o).host;return cb(null,h===q.headers.host);}catch(e){return cb(null,false);}}});
app.use((q,r,n)=>{try{const p=q.path||'';if(/^\/api\/(login|register|recover|client-error)/.test(p)&&+(q.headers['content-length']||0)>65536)return r.status(413).json({error:'الطلب كبير زيادة'});}catch(e){}n();});
/* 4.85 (13): حدود جسم فعلية أثناء القراءة — chunked لا يتجاوزها */
app.use(['/api/login','/api/register','/api/recover','/api/recover/code','/api/client-error'],express.json({limit:'64kb'}));
const _authHits485=new Map();
app.use(['/api/login','/api/register','/api/recover','/api/recover/code'],(q,r,n)=>{const now=Date.now();const k=q.ip||'x';const a=(_authHits485.get(k)||[]).filter(x=>now-x<60000);if(a.length>=30){r.set('Retry-After','60');return r.status(429).json({error:'محاولات كثيرة بسرعة، انتظر لحظة'});}a.push(now);_authHits485.set(k,a);if(_authHits485.size>5000){for(const kk of _authHits485.keys()){if(_authHits485.size<=4000)break;_authHits485.delete(kk);}}n();});
app.use('/api/owner/backup-restore',express.json({limit:'32mb'})); /* 4.67: نسخة كبيرة قابلة للاستعادة — خلف auth+ownerOnly+step-up في المسار */app.use(express.json({limit:'12mb'}));app.use((err,q,r,n)=>{if(err&&(err.type==='entity.too.large'||err.status===413))return r.status(413).json({error:'الطلب كبير زيادة'});if(err&&(err.type==='entity.parse.failed'||err instanceof SyntaxError))return r.status(400).json({error:'بيانات غير صالحة'});return n(err);});
/* 4.85 (14): نزع بيانات وصفية (EXIF/GPS/XMP/نصوص) من الصور المرفوعة خادميًا
   قبل أي مسار — الواجهة تضغط بـcanvas، لكن API مباشرة كان ينشر EXIF كما هو */
function stripImgMeta485(v){
 try{
  const m=/^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(v);if(!m)return v;
  const type=m[1];let b=Buffer.from(m[2],'base64');let out=null;
  if(type==='jpeg'||type==='jpg'){
   if(b.length<4||b[0]!==0xff||b[1]!==0xd8)return v;
   const parts=[b.subarray(0,2)];let o=2,changed=false;
   while(o+4<=b.length){
    if(b[o]!==0xff)break;const mk=b[o+1];
    if(mk===0xda){parts.push(b.subarray(o));o=b.length;break;} /* SOS: الباقي بيانات صورة */
    if(mk===0xd9){parts.push(b.subarray(o,o+2));o+=2;break;}
    const len=b.readUInt16BE(o+2);if(len<2||o+2+len>b.length)break;
    if(mk===0xe1||mk===0xed||mk===0xfe){changed=true;} /* APP1 EXIF/XMP، APP13، تعليق */
    else parts.push(b.subarray(o,o+2+len));
    o+=2+len;
   }
   if(o<b.length)parts.push(b.subarray(o));
   if(!changed)return v;out=Buffer.concat(parts);
  }else if(type==='png'){
   if(b.length<8)return v;const parts=[b.subarray(0,8)];let o=8,changed=false;
   while(o+12<=b.length){
    const len=b.readUInt32BE(o);const tag=b.toString('latin1',o+4,o+8);
    if(o+12+len>b.length)break;
    if(['eXIf','tEXt','iTXt','zTXt','tIME'].includes(tag))changed=true;
    else parts.push(b.subarray(o,o+12+len));
    o+=12+len;if(tag==='IEND')break;
   }
   if(o<b.length)parts.push(b.subarray(o));
   if(!changed)return v;out=Buffer.concat(parts);
  }else if(type==='webp'){
   if(b.length<12||b.toString('latin1',0,4)!=='RIFF')return v;
   const parts=[];let o=12,changed=false;
   while(o+8<=b.length){
    const tag=b.toString('latin1',o,o+4);const len=b.readUInt32LE(o+4);
    const total=8+len+(len%2);if(o+total>b.length)break;
    if(tag==='EXIF'||tag==='XMP '){changed=true;}
    else{const chunk=Buffer.from(b.subarray(o,o+total));
     if(tag==='VP8X'&&chunk.length>8)chunk[8]=chunk[8]&~0x0c; /* مسح علمي EXIF/XMP */
     parts.push(chunk);}
    o+=total;
   }
   if(!changed)return v;
   const body=Buffer.concat(parts);out=Buffer.alloc(12+body.length);
   out.write('RIFF',0,'latin1');out.writeUInt32LE(4+body.length,4);out.write('WEBP',8,'latin1');body.copy(out,12);
  }
  if(!out)return v;
  return 'data:image/'+type+';base64,'+out.toString('base64');
 }catch(e){return v;}
}
function stripBodyMeta485(o,d){
 if(!o||typeof o!=='object'||d>6)return;
 for(const k of Object.keys(o)){
  const v=o[k];
  if(typeof v==='string'&&v.length>100&&v.startsWith('data:image/'))o[k]=stripImgMeta485(v);
  else if(v&&typeof v==='object')stripBodyMeta485(v,d+1);
 }
}
app.use('/api',(q,r,n)=>{try{if(q.body&&typeof q.body==='object')stripBodyMeta485(q.body,0);}catch(e){}n();});

/* 4.55.0: CSRF/origin + prototype-pollution + no-store + password input caps */
const _COMMON_PW454=new Set(['12345678a','abc1234','qwerty123','password123','123456789a','secret1234','123456','1234567','12345678','123456789','password','password1','qwerty','abc123','111111','000000','123123','admin','letmein','iloveyou','multaqa','najm123']);
function _stripProto454(v,d){if(!v||typeof v!=='object'||(d||0)>8)return v;for(const k of Object.keys(v)){if(k==='__proto__'||k==='constructor'||k==='prototype'){delete v[k];continue;}_stripProto454(v[k],(d||0)+1);}return v;}
app.use('/api',(q,r,n)=>{r.set('Cache-Control','no-store');
 try{_stripProto454(q.body);_stripProto454(q.query);}catch(e){}
 const p=String(q.originalUrl||q.url||'').split('?')[0];
 if(['POST','PUT','PATCH','DELETE'].includes(q.method)&&p!=='/api/moyasar/webhook'){
  const o=q.headers.origin;
  if(o){let oh='';try{oh=new URL(o).host;}catch(e){}
   if(!oh||oh!==q.headers.host){try{if(typeof secLogThrottle470==='function')secLogThrottle470('csrf|'+(q.ip||''),'csrf-origin-blocked',null,null,'طلب مرفوض: أصل غير مطابق '+q.method+' '+p,q.ip,'high');}catch(e){}
    return r.status(403).json({error:'طلب مرفوض لأسباب أمنية (أصل غير مطابق)'});}}
   /* 4.77 (7): كتابة مصادقة بالكوكي = Origin إلزامي مطابق + رمز CSRF مزدوج */
   const _rt477=reqToken477(q);
   if(_rt477.via==='cookie'&&db.sessions&&db.sessions[tokHash(_rt477.token)]&&!/^\/api\/(login|register|recover)/.test(p)){
    const _ck477=parseCookies477(q.headers.cookie);const _hdr477=String(q.headers['x-csrf-token']||'');
    const _ok477=o&&_ck477[CSRF_COOKIE477]&&_hdr477&&_ck477[CSRF_COOKIE477].length===_hdr477.length&&crypto.timingSafeEqual(Buffer.from(_ck477[CSRF_COOKIE477]),Buffer.from(_hdr477));
    if(!_ok477){try{if(typeof secLogThrottle470==='function')secLogThrottle470('csrf477|'+(q.ip||''),'csrf-blocked',db.sessions[tokHash(_rt477.token)],db.sessions[tokHash(_rt477.token)],'طلب مرفوض: CSRF ناقص/غير مطابق '+q.method+' '+p,q.ip,'high');}catch(e){}
     return r.status(403).json({error:'طلب مرفوض لأسباب أمنية (CSRF)',csrf:true});}}}
 if(q.body&&typeof q.body==='object'){
  for(const k of ['password','old','next','confirmPassword','stepUpPassword'])
   if(typeof q.body[k]==='string'&&q.body[k].length>128&&['/api/login','/api/register','/api/password','/api/profile','/api/delete-account','/api/account/reactivate','/api/recover/code'].includes(p))
    return r.status(400).json({error:'كلمة السر طويلة زيادة'});
  const np=p==='/api/register'?q.body.password:(p==='/api/password'?q.body.next:null);
  if(np&&_COMMON_PW454.has(String(np).toLowerCase()))
   return r.status(400).json({error:'كلمة السر شائعة وسهلة التخمين — اختر أقوى 🔐'});}
 n();});
const _apiHits=new Map();
app.use('/api',(q,r,n)=>{try{if(typeof secGuard417==='function'&&secGuard417(q,r))return;}catch(e){console.error('secGuard fail-closed',e&&e.message);return r.status(500).json({error:'صار خطأ بالخادم'});}n();}); /* 4.85 (15): الحارس الأمني fail-closed */
app.use('/api',(q,r,n)=>{const now=Date.now();const key=(q.ip||'x')+(q.method==='GET'?':g':':w');
 const lim=q.method==='GET'?900:240;let a=(_apiHits.get(key)||[]).filter(x=>now-x<60000);
 if(a.length>=lim){r.set('Retry-After','60');return r.status(429).json({error:'طلبات كثيرة بسرعة، انتظر لحظة وحاول مرة ثانية'});}
 a.push(now);_apiHits.set(key,a);if(_apiHits.size>5000){for(const k of _apiHits.keys()){if(_apiHits.size<=4000)break;_apiHits.delete(k);}}n();});
const ICON=Buffer.from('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','base64');
const _ICON_ETAG482='"icon-'+crypto.createHash('sha256').update(ICON).digest('hex').slice(0,16)+'"'; /* 4.82 (13) */
app.get('/icon-512.png',(q,r)=>{r.set({'Cache-Control':'public, max-age=86400','ETag':_ICON_ETAG482});if(q.headers['if-none-match']===_ICON_ETAG482)return r.status(304).end();r.type('png').send(ICON);});
app.get('/manifest.json',(q,r)=>{const st=(typeof db!=='undefined'&&db.appSettings)||{};r.type('application/manifest+json').json({name:st.appName||'ملتقى الأحبة',short_name:st.appName||'ملتقى الأحبة',lang:'ar',dir:'rtl',start_url:'/',scope:'/',display:'standalone',background_color:'#341c63',theme_color:'#341c63',icons:[{src:'/icon-512.png',sizes:'512x512',type:'image/png',purpose:'any maskable'}]});});
app.get('/sw.js',(q,r)=>{r.set('Cache-Control','no-cache');r.type('application/javascript').send("self.addEventListener('install',e=>{e.waitUntil(caches.open('v"+APP_VERSION.replace(/\./g,'')+"').then(c=>c.add('/')));self.skipWaiting();});self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!=='v"+APP_VERSION.replace(/\./g,'')+"').map(k=>caches.delete(k)))).then(()=>clients.claim())));});self.addEventListener('push',e=>{e.waitUntil(self.registration.showNotification('ملتقى الأحبة 🎙️',{body:'عندك إشعار جديد — افتح التطبيق لعرضه',tag:'multaqa-notif',renotify:false}));});self.addEventListener('notificationclick',e=>{e.notification.close();e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(cs=>{for(const c of cs){if('focus' in c)return c.focus();}return clients.openWindow('/');}));});self.addEventListener('fetch',e=>{if(e.request.method!=='GET')return;e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)));});");});

/* 4.84 (6/7): تقسيم الصفحة عند التقديم — كتل CSS/JS المضمّنة تصير ملفات
   /assets/* ببصمة محتوى وتخزين مؤقت طويل، بنفس الترتيب والمواضع، فتعمل
   CSP بلا unsafe-inline في script-src دون تغيير شكل أو سلوك.
   4.84.1 إصلاح عاجل: style-src يبقى فيه unsafe-inline لأن الواجهة تحقن
   39 كتلة <style> وقت التشغيل (طبقات التصميم: تنقل/حسابي/محفظة...)،
   وإزالته في 4.84.0 حجبها كلها فصارت الأيقونات والمربعات عملاقة.
   4.87 (5): إزالة آمنة بالـnonce — سكربت خارجي صغير (csp487.js) يُحقن
   أول رأس الصفحة ويختم كل <style> يُنشأ وقت التشغيل بـnonce الطلب،
   فتُحذف unsafe-inline من style-src في رد الصفحة فقط. تبقى في
   style-src-attr (سمات style مولّدة) وscript-src-attr (761 onclick)
   — إزالتهما إعادة كتابة واجهة تدريجية، بند لاحق صريح. */
let _assets484=new Map();
function extractAssets484(html){
 const assets=new Map();let n=0;
 const out=html.replace(/<style>([\s\S]*?)<\/style>|<script>([\s\S]*?)<\/script>/g,(m,css,js)=>{
  const isCss=css!==undefined,body=isCss?css:js;
  const hash=crypto.createHash('sha256').update(body).digest('hex').slice(0,16);
  const name='a'+(n++)+(isCss?'.css':'.js');
  const buf=Buffer.from(body,'utf8');
  let br=null;try{br=zlib.brotliCompressSync(buf,{params:{[zlib.constants.BROTLI_PARAM_QUALITY]:9}});}catch(e){}
  assets.set(name,{buf,type:isCss?'text/css; charset=utf-8':'application/javascript; charset=utf-8',
   etag:'"'+hash+'"',gzip:zlib.gzipSync(buf,{level:6}),brotli:br,hash});
  return isCss?'<link rel="stylesheet" href="/assets/'+name+'?v='+hash+'">'
              :'<script src="/assets/'+name+'?v='+hash+'"></script>';});
 /* 4.87 (5): خاتم nonce لطبقات CSS وقت التشغيل — يُقرأ من data-nonce
    في وسم السكربت نفسه (قيمة لكل طلب يضعها sendIndex)، فيعمل أيضًا
    مع نسخة Service Worker المخزنة لأن nonceها يطابق ترويستها المخزنة */
 const _csp487=Buffer.from("(function(){var cs=document.currentScript;var n=cs&&cs.dataset?cs.dataset.nonce:'';if(!n)return;var orig=document.createElement.bind(document);document.createElement=function(tag,opts){var el=orig(tag,opts);if(String(tag).toLowerCase()==='style'){try{el.nonce=n;}catch(e){}}return el;};})();",'utf8');
 const _cspHash487=crypto.createHash('sha256').update(_csp487).digest('hex').slice(0,16);
 assets.set('csp487.js',{buf:_csp487,type:'application/javascript; charset=utf-8',
  etag:'"'+_cspHash487+'"',gzip:zlib.gzipSync(_csp487,{level:6}),brotli:null,hash:_cspHash487});
 _assets484=assets;
 return out.replace(/<head>/i,'<head><script src="/assets/csp487.js?v='+_cspHash487+'" data-nonce="__CSP_NONCE487__"></script>');}
app.get('/assets/:name',(q,r)=>{const a=_assets484.get(String(q.params.name||''));
 if(!a)return r.status(404).send('not found');
 r.set({'Content-Type':a.type,'Cache-Control':'public, max-age=31536000, immutable','ETag':a.etag,'Vary':'Accept-Encoding'});
 if(q.headers['if-none-match']===a.etag)return r.status(304).end();
 const ae=String(q.headers['accept-encoding']||'');
 if(a.brotli&&/\bbr\b/.test(ae)&&!/\bbr\s*;\s*q=0/.test(ae)){r.set('Content-Encoding','br');return r.send(a.brotli);}
 if(/gzip/.test(ae)){r.set('Content-Encoding','gzip');return r.send(a.gzip);}
 return r.send(a.buf);});
let _indexCache=null,_indexMtime=0,_indexGzip=null,_indexBrotli482=null; /* 4.82 (12) */
function sendIndex(q,r){try{const f=path.join(__dirname,'index.html');const st=fs.statSync(f);
 if(!_indexCache||st.mtimeMs!==_indexMtime){_indexCache=Buffer.from(extractAssets484(fs.readFileSync(f,'utf8').split('0.00.0').join(APP_VERSION)),'utf8'); /* 4.83 حقن الإصدار */_indexMtime=st.mtimeMs;_indexGzip=zlib.gzipSync(_indexCache,{level:6});try{_indexBrotli482=zlib.brotliCompressSync(_indexCache,{params:{[zlib.constants.BROTLI_PARAM_QUALITY]:9}});}catch(e){_indexBrotli482=null;}} /* 4.82 (12): Brotli أصغر بنحو الربع من gzip، يُحسب مرة ويُخزَّن */
 /* 4.87 (5): nonce جديد لكل طلب صفحة + CSP بلا unsafe-inline في style-src.
    لا 304 ولا تخزين للهيكل حتى لا يختلف nonce المخزن عن الترويسة */
 const _nonce487=crypto.randomBytes(18).toString('base64');
 r.set({'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Vary':'Accept-Encoding',
  'Content-Security-Policy':"default-src 'self'; script-src 'self' https://cdn.moyasar.com; script-src-attr 'unsafe-inline'; style-src 'self' 'nonce-"+_nonce487+"' https://cdn.moyasar.com; style-src-attr 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' data: blob:; connect-src 'self' https://api.moyasar.com https://cdn.moyasar.com; font-src 'self' data:; frame-src https://api.moyasar.com https://cdn.moyasar.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self' https://api.moyasar.com"});
 const _shell487=Buffer.from(_indexCache.toString('utf8').split('__CSP_NONCE487__').join(_nonce487),'utf8');
 const _ae482=String(q.headers['accept-encoding']||'');
 if(/\bbr\b/.test(_ae482)&&!/\bbr\s*;\s*q=0/.test(_ae482)){r.set('Content-Encoding','br');return r.send(zlib.brotliCompressSync(_shell487,{params:{[zlib.constants.BROTLI_PARAM_QUALITY]:5}}));}
 if(/gzip/.test(_ae482)){r.set('Content-Encoding','gzip');return r.send(zlib.gzipSync(_shell487,{level:6}));}
 return r.send(_shell487);}catch(e){return r.sendFile(path.join(__dirname,'index.html'));}}
app.get('/',sendIndex);
app.get('/payment-return',sendIndex);
// ICE servers for WebRTC voice. STUN always; TURN only if configured in env
// (TURN_URLS comma-separated, TURN_USERNAME, TURN_CREDENTIAL) — never hardcode keys.
app.get('/api/ice',(q,r)=>{
 const iceServers=[{urls:['stun:stun.l.google.com:19302','stun:stun1.l.google.com:19302','stun:stun.cloudflare.com:3478']}];
 const _t=reqToken477(q).token;
 const _uid418=(typeof db!=='undefined'&&db.sessions)?db.sessions[tokHash(_t)]:null;
 const _u418=_uid418&&typeof byId==='function'?byId(_uid418):null;
 const _authed=!!(_u418&&!_u418.suspended&&!(_u418.selfSuspendedUntil&&_u418.selfSuspendedUntil>Date.now())
  &&!(typeof sessionExpired==='function'&&sessionExpired(_t))
  &&!(typeof sessionIdleExpired418==='function'&&sessionIdleExpired418(_t)));
 const _inRoom462=_authed&&typeof io!=='undefined'&&[...io.sockets.sockets.values()].some(x=>x.data&&x.data.userId===_u418.id&&x.data.roomId);
 const urls=(_authed&&_inRoom462)?(process.env.TURN_URLS||'').split(',').map(x=>x.trim()).filter(x=>/^turns?:/.test(x)):[];
 const _ts=(process.env.TURN_SECRET||'').trim();
 const _un=(process.env.TURN_USERNAME||'').trim(),_cr=(process.env.TURN_CREDENTIAL||'').trim();
 const _turnOk475=!!(urls.length&&(_ts||(_un&&_cr))); /* 4.75: روابط بلا بيانات اعتماد لا تعني TURN يعمل — لا relay أمام باب مقفل */
 if(_turnOk475){const turn={urls};
  if(_ts){const exp=Math.floor(Date.now()/1000)+3600;turn.username=exp+':'+crypto.createHash('sha256').update(String(_u418.id)).digest('hex').slice(0,12);
   turn.credential=crypto.createHmac('sha1',_ts).update(turn.username).digest('base64');turn.ttl=3600;}
  else{turn.username=_un;turn.credential=_cr;}
  iceServers.push(turn);}
 const _protos475=[...new Set(urls.map(u=>/^turns:/.test(u)?'tls':(/transport=tcp/i.test(u)?'tcp':'udp')))];
 r.set('Cache-Control','no-store');r.json({iceServers,turn:_turnOk475,turnBroken:!!(urls.length&&!_turnOk475),turnProtos:_turnOk475?_protos475:[]}); /* 4.75: بروتوكولات فقط، بلا مضيف/بيانات */
});
app.get('/.well-known/apple-developer-merchantid-domain-association',(q,r)=>{const v=(process.env.APPLE_PAY_DOMAIN_ASSOCIATION||'').trim();if(!v)return r.status(404).send('not found');r.type('text/plain').send(v);});
const DBF=process.env.DATA_FILE||path.join(__dirname,'data.json');
/* 4.88 (6): DB_ENC_REQUIRED=1 يعني التشفير إلزامي — غياب/قصر المفتاح يمنع الإقلاع
   بدل العمل صريحًا واعتبار البيئة آمنة. بلا المتغير يبقى اختياريًا مع تحذير مالك. */
const DB_ENC_REQUIRED488=process.env.DB_ENC_REQUIRED==='1';
if(DB_ENC_REQUIRED488&&(process.env.DB_ENC_KEY||'').trim().length<16){
 console.error('FATAL: DB_ENC_REQUIRED=1 but DB_ENC_KEY missing/short (<16) — refusing to run with plaintext db');
 process.exit(1);}
let _localPlain488=false;
let db={users:[],sessions:{},rooms:[],reports:[],dms:[],orders:[],gifts:[],seq:1000,roomSeq:0,announcements:[],adminLog:[],customGifts:[],content:{backgrounds:[],frames:[],badges:[],categories:[]},errorLog:[]};
try{if(fs.existsSync(DBF)){const _raw465=JSON.parse(fs.readFileSync(DBF,'utf8'));
 if(_raw465&&(_raw465._enc465===1||_raw465._enc465===2)){const _k465=(process.env.DB_ENC_KEY||'').trim();
  if(_k465.length<16)throw new Error('local db encrypted but DB_ENC_KEY missing/short');
  const _key465=crypto.createHash('sha256').update(_k465).digest();
  const _d465=crypto.createDecipheriv('aes-256-gcm',_key465,Buffer.from(_raw465.iv,'base64'));
  if(_raw465._enc465===2)_d465.setAAD(Buffer.from('app_state:rev:'+(_raw465._rev484||0))); /* 4.88 (7): المراجعة الخارجية مربوطة بالتشفير */
  _d465.setAuthTag(Buffer.from(_raw465.tag,'base64'));
  db=Object.assign(db,JSON.parse(Buffer.concat([_d465.update(Buffer.from(_raw465.ct,'base64')),_d465.final()]).toString('utf8')));}
 else{_localPlain488=true;db=Object.assign(db,_raw465);}}}
catch(e){console.error('db load',e.message);
 /* 4.65: قاعدة مشفرة لا تُفك = لا نخدم قاعدة فارغة (أول مسجل يصير مالكًا) */
 try{if(fs.existsSync(DBF)&&[1,2].includes(JSON.parse(fs.readFileSync(DBF,'utf8'))._enc465)){console.error('FATAL: cannot decrypt local db, refusing to start empty');process.exit(1);}}catch(_e){}}
db.sessions=(db.sessions&&typeof db.sessions==='object')?db.sessions:{};db.sessionMeta=(db.sessionMeta&&typeof db.sessionMeta==='object')?db.sessionMeta:{};
/* 4.56.0: تكست الغرف ينحذف بعد ساعة من وقت الإرسال */
const ROOM_CHAT_TTL456=3600000;
function roomChatExpired456(m,now){const at=+((m&&m.at)||0);return !at||(now||Date.now())-at>=ROOM_CHAT_TTL456;}
function scrubReply456(list,ids){for(const m of list||[])if(m&&m.replyTo&&ids.has(String(m.replyTo.id)))m.replyTo=null;}
function pruneDbRoomChat456(now){now=now||Date.now();let changed=false;
 if(db.roomChat&&typeof db.roomChat==='object'&&!Array.isArray(db.roomChat))for(const rid of Object.keys(db.roomChat)){
  const list=Array.isArray(db.roomChat[rid])?db.roomChat[rid]:[];
  const dead=new Set(list.filter(m=>roomChatExpired456(m,now)).map(m=>String(m&&m.id)));
  if(dead.size){changed=true;const keep=list.filter(m=>!roomChatExpired456(m,now));scrubReply456(keep,dead);
   if(keep.length)db.roomChat[rid]=keep.slice(-500);else delete db.roomChat[rid];}}
 if(db.roomPinned&&typeof db.roomPinned==='object')for(const rid of Object.keys(db.roomPinned)){
  if(roomChatExpired456(db.roomPinned[rid],now)){delete db.roomPinned[rid];changed=true;}}
 for(const meta of db.rooms||[])if(meta&&meta.pinned&&roomChatExpired456(meta.pinned,now)){meta.pinned=null;changed=true;}
 return changed;}
/* 4.76: مالك رئيسي واحد من إعدادات الخادم — APP_OWNER_USERNAME (أو OWNER_USERNAME) اختياري.
   إن غاب: يبقى المالك المخزّن db.firstAdminId كما هو (نجم الحالي لا يفقد شيئًا).
   إن وُجد وطابق حسابًا موجودًا: ذاك الحساب وحده المالك. إن لم يطابق أحدًا بعد: لا تجريد للحالي،
   ويُعيَّن عند تسجيل صاحب الاسم. لا يُستدعى من normalizeDb حتى لا تزرع الاستعادة مالكًا. */
function ownerEnv476(){const v=String(process.env.APP_OWNER_USERNAME||process.env.OWNER_USERNAME||'').trim().toLowerCase();return /^[a-z0-9_.-]{3,30}$/.test(v)?v:'';}
function applyEnvOwner476(source,body485){
 /* 4.85 (2): ادّعاء اسم مالك البيئة عند التسجيل لا يحدث إلا بلا مالك مخزّن
    وكان الحساب أول حساب إطلاقًا، أو بسر إقلاع APP_OWNER_BOOTSTRAP_SECRET
    يطابق ownerBootstrap في الطلب — لا سباق على اسم متوقَّع بعد وجود مالك/مستخدمين */
 if(source==='register'){
  if(db.firstAdminId)return false;
  const _sec485=String(process.env.APP_OWNER_BOOTSTRAP_SECRET||'');
  const _given485=String((body485&&body485.ownerBootstrap)||'');
  const _secretOk485=_sec485.length>=16&&_given485.length===_sec485.length&&crypto.timingSafeEqual(Buffer.from(_given485),Buffer.from(_sec485));
  if(!_secretOk485&&(db.users||[]).length!==1)return false;
 }
 const un=ownerEnv476();if(!un)return false;
 const u=(db.users||[]).find(x=>String(x.username||'').toLowerCase()===un);
 if(!u)return false;
 const prev=db.firstAdminId||null;
 /* 4.86 (1-6): لا نقل ملكية من مالك مخزّن عند إعادة التشغيل لمجرد حجز الاسم —
    النقل الموثّق يحتاج APP_OWNER_BOOTSTRAP_SECRET مضبوطًا في البيئة أيضًا */
 if(source!=='register'&&prev&&prev!==u.id&&String(process.env.APP_OWNER_BOOTSTRAP_SECRET||'').length<16){
  try{if(typeof secLog417==='function')secLog417('perm-change',prev,prev,'رُفض نقل ملكية التطبيق عند الإقلاع لاسم البيئة @'+u.username+' بلا سر إقلاع موثّق','','high');}catch(e){}
  return false;}
 u.isAdmin=true;u.verified=true;u.suspended=false;u.vip=10;
 if(prev===u.id)return false;
 db.firstAdminId=u.id;
 try{if(typeof logAdmin==='function')logAdmin(u,'owner-env-assign','@'+u.username+' ('+(source||'env')+') prev='+(prev||'none'));}catch(e){}
 try{if(typeof secLog417==='function')secLog417('perm-change',prev||u.id,u.id,'تعيين مالك التطبيق من إعدادات الخادم (env/'+(source||'env')+') @'+u.username+' السابق='+(prev||'لا أحد'),'','high');}catch(e){}try{if(prev&&prev!==u.id&&typeof notify==='function')notify(prev,'⚠️ تغيّرت ملكية التطبيق من إعدادات الخادم إلى @'+u.username,'security');}catch(e){} /* 4.86: إشعار المالك السابق */
 return true;}
function normalizeDb(){
 db.users=Array.isArray(db.users)?db.users:[];db.rooms=Array.isArray(db.rooms)?db.rooms:[];
 db.reports=Array.isArray(db.reports)?db.reports:[];db.dms=Array.isArray(db.dms)?db.dms:[];
 db.orders=Array.isArray(db.orders)?db.orders:[];db.gifts=Array.isArray(db.gifts)?db.gifts:[];
 db.announcements=Array.isArray(db.announcements)?db.announcements:[];
 db.adminLog=Array.isArray(db.adminLog)?db.adminLog:[];db.customGifts=Array.isArray(db.customGifts)?db.customGifts:[];
 db.errorLog=Array.isArray(db.errorLog)?db.errorLog:[];db.balanceLog=Array.isArray(db.balanceLog)?db.balanceLog:[];
 if(!db.roomChat||typeof db.roomChat!=='object'||Array.isArray(db.roomChat))db.roomChat={};
 try{pruneDbRoomChat456();}catch(e){}
 if(!db.content||typeof db.content!=='object')db.content={backgrounds:[],frames:[],badges:[],categories:[]};
 db.users.forEach(u=>{if(u.isAdmin)u.vip=10;else if(typeof u.vip!=='number')u.vip=0;
  if(typeof u.coins!=='number'||!isFinite(u.coins)||u.coins<0)u.coins=0;if(typeof u.diamonds!=='number'||!isFinite(u.diamonds)||u.diamonds<0)u.diamonds=0; /* 4.86: لا رصيد سالب من استعادة */u.verified=!!u.verified||!!u.isAdmin;u.favRooms=Array.isArray(u.favRooms)?u.favRooms:[];u.lastEventDay=u.lastEventDay||'';if(typeof u.points!=='number')u.points=0;
  if(typeof u.xp!=='number')u.xp=u.points||0;
  u.following=Array.isArray(u.following)?u.following:[];u.blocked=Array.isArray(u.blocked)?u.blocked:[];
  u.notifs=Array.isArray(u.notifs)?u.notifs:[];u.friends=Array.isArray(u.friends)?u.friends:[];
  u.friendReqIn=Array.isArray(u.friendReqIn)?u.friendReqIn:[];u.friendReqOut=Array.isArray(u.friendReqOut)?u.friendReqOut:[];
  u.badges=Array.isArray(u.badges)?u.badges:[];u.badgeLog=Array.isArray(u.badgeLog)?u.badgeLog:[];u.title=u.title||'';u.frame=u.frame||'none';u.avatar=u.avatar||'';u.avatarEmoji=u.avatarEmoji||'';u.lastDaily=u.lastDaily||'';
  u.email=u.email||'';u.phone=u.phone||'';u.suspended=!!u.suspended;u.gender=u.gender||'';u.country=u.country||'';u.city=u.city||'';u.birthdate=u.birthdate||'';u.favPeople=Array.isArray(u.favPeople)?u.favPeople:[];u.profileViews=u.profileViews||0;u.profileViewLog=(u.profileViewLog&&typeof u.profileViewLog==='object')?u.profileViewLog:{};
  if(!u.privacy||typeof u.privacy!=='object')u.privacy={showProfile:true,allowDm:false,showLastSeen:true,dmFrom:'follow'} /* 4.82: حساب قديم بلا خصوصية لا يبدأ مفتوحًا للكل */;if(u.privacy.showLastSeen===undefined)u.privacy.showLastSeen=true;if(u.privacy.showDetails===undefined)u.privacy.showDetails=false;if(u.privacy.showFollowers===undefined)u.privacy.showFollowers=true;if(u.privacy.showFollowing===undefined)u.privacy.showFollowing=true;if(u.privacy.showOnline===undefined)u.privacy.showOnline=true;if(u.privacy.hideMsgPreview===undefined)u.privacy.hideMsgPreview=true; /* 4.67: إخفاء معاينة الرسائل افتراضيًا */u.interests=Array.isArray(u.interests)?u.interests:[];{const _np=normalizePhone(u.phone);if(_np)u.phone=_np;}if(!['all','friends','none'].includes(u.privacy.followFrom))u.privacy.followFrom='all';if(!['all','follow','friends','none'].includes(u.privacy.dmFrom))u.privacy.dmFrom=u.privacy.allowDm===false?'friends':'all';u.privacy.allowDm=u.privacy.dmFrom==='all';
  if(!u.notifPrefs||typeof u.notifPrefs!=='object')u.notifPrefs={friend:true,invite:true,gift:true,dm:true,announce:true,payment:true,follow:true,roomJoin:true,roomLeave:true,friendRoom:true,vip:true,grant:true,event:true,security:true,support:true,badge:true,level:true,info:true};});
 /* 4.76: لا مالك تلقائي من أصغر مدير — المالك هو firstAdminId المخزّن أو اسم البيئة فقط */
 if(db.firstAdminId&&!db.users.some(u=>u.id===db.firstAdminId)){const _dangling476=db.firstAdminId;db.firstAdminId=null;try{if(typeof secLog417==='function')secLog417('perm-change',null,null,'مالك معلّق بلا حساب صُفّر: '+_dangling476,'','high');}catch(e){}}
 if(db.firstAdminId){const fa=db.users.find(u=>u.id===db.firstAdminId);if(fa){fa.isAdmin=true;fa.verified=true;fa.suspended=false;fa.vip=10;}}
}
normalizeDb();applyEnvOwner476('startup');
// --- Supabase persistence (optional) ---
// If SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are set, the whole db object is
// stored in public.app_state (id=1, data jsonb) so accounts survive redeploys.
// Without them, the app keeps using the local data.json file exactly as before.
// The service_role key stays on the server only; it is never sent to clients.
const SUPA_URL_RAW=(process.env.SUPABASE_URL||'').trim().replace(/\/+$/,'');
/* 4.65 (77/80): رابط قاعدة البيانات https إجباريًا (المحلي للاختبار فقط) حتى لا يسافر
   مفتاح الخدمة والقاعدة مكشوفين؛ ومسارات PostgREST ثابتة بلا مدخلات مستخدم (لا حقن) */
const SUPA_URL=(()=>{if(!SUPA_URL_RAW)return '';try{const u=new URL(SUPA_URL_RAW);
 if(u.protocol==='https:'&&(u.hostname.endsWith('.supabase.co')||process.env.SUPABASE_ALLOW_CUSTOM==='1'))return SUPA_URL_RAW;
 if(u.protocol==='http:'&&['localhost','127.0.0.1','::1'].includes(u.hostname))return SUPA_URL_RAW;
}catch(e){}console.error('SUPABASE_URL rejected (must be https): cloud db disabled');return '';})();
const SUPA_KEY=(process.env.SUPABASE_SERVICE_ROLE_KEY||'').trim();
const SUPA_ON=!!(SUPA_URL&&SUPA_KEY);
function supaHeaders(extra){return Object.assign({apikey:SUPA_KEY,Authorization:'Bearer '+SUPA_KEY,'Content-Type':'application/json'},extra||{});}
async function supaFetch(url,opts){
 /* 4.50.0: المهلة تشمل قراءة الجسم كاملًا لا الترويسات فقط — جسم متوقف كان يمنع فتح المنفذ في Render */
 const ctl=new AbortController();const t=setTimeout(()=>ctl.abort(),20000);if(t.unref)t.unref();
 try{return await fetch(url,Object.assign({},opts,{signal:ctl.signal}));}catch(e){clearTimeout(t);throw e;}
}
/* 4.65 (77): تشفير القاعدة كاملة عند التخزين بمفتاح DB_ENC_KEY من البيئة فقط.
   بدونه تبقى كما هي (كلمات السر/TOTP/المالية مشفرة أصلًا)؛ وبمفتاح خاطئ/مفقود
   يفشل التحميل مغلقًا ولا تُكتب فوق البيانات. فقدان المفتاح = فقدان البيانات. */
const DB_ENC_KEY465=(process.env.DB_ENC_KEY||'').trim();
const _dbEncOn465=DB_ENC_KEY465.length>=16;
if(DB_ENC_KEY465&&!_dbEncOn465)console.error('DB_ENC_KEY too short (<16): db encryption OFF');
function dbEnc465(obj){if(!_dbEncOn465)return obj;
 const key=crypto.createHash('sha256').update(DB_ENC_KEY465).digest();
 const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',key,iv);
 /* 4.88 (7): غلاف v2 — _rev484 خارج النص المشفر ليعمل CAS مع التشفير،
    ومربوط بـAAD فالعبث بالمراجعة الخارجية يفشل الفك */
 const _rev488=(obj&&typeof obj._rev484==='number')?obj._rev484:0;
 c.setAAD(Buffer.from('app_state:rev:'+_rev488));
 const ct=Buffer.concat([c.update(JSON.stringify(obj),'utf8'),c.final()]);
 return {_enc465:2,_rev484:_rev488,iv:iv.toString('base64'),tag:c.getAuthTag().toString('base64'),ct:ct.toString('base64')};}
function dbDec465(obj){if(!obj||(obj._enc465!==1&&obj._enc465!==2))return obj;
 if(!_dbEncOn465)throw new Error('db encrypted but DB_ENC_KEY missing');
 const key=crypto.createHash('sha256').update(DB_ENC_KEY465).digest();
 const d=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(obj.iv,'base64'));
 if(obj._enc465===2)d.setAAD(Buffer.from('app_state:rev:'+(obj._rev484||0)));
 d.setAuthTag(Buffer.from(obj.tag,'base64'));
 return JSON.parse(Buffer.concat([d.update(Buffer.from(obj.ct,'base64')),d.final()]).toString('utf8'));}
let supaDirty=false,supaRunning=false,supaLoaded=!SUPA_ON,supaLoadFailed=false;
/* 4.84 (4): CAS بمراجعة _rev484 — معطّل افتراضيًا (DB_CAS484=1 بعد SQL والتحقق)،
   ومن 4.88 يعمل مع التشفير بغلاف v2. التعارض يوقف الحفظ السحابي بدل الكتابة فوق الأحدث. */
const CAS484=process.env.DB_CAS484==='1';
let _casRev484=0,supaCasConflict484=false,_casOuterRev488=null; /* 4.88 (7): مراجعة ظاهرة في jsonb (صريح أو غلاف v2)؛ null = غلاف v1/صف غائب */
/* 4.50.0: المنفذ يفتح فورًا، والـAPI والسوكت ينتظران اكتمال تحميل Supabase (أو فشله) حتى لا تُخدم بيانات فارغة */
app.use('/api',(q,r,n)=>{if(SUPA_ON&&!supaLoaded){r.set('Retry-After','5');return r.status(503).json({error:'جاري تحميل البيانات، حاول بعد لحظات'});}n();});
io.use((s,n)=>{if(SUPA_ON&&!supaLoaded)return n(new Error('loading'));n();});
function supaSave(){
 if(!SUPA_ON||!supaLoaded||supaCasConflict484)return; // never overwrite cloud before a successful load / after CAS conflict
 supaDirty=true;
 if(supaRunning)return;
 supaRunning=true;
 (async()=>{
  let attempts=0;
  while(supaDirty){
   supaDirty=false;
   try{
    db._rev484=(typeof db._rev484==='number'?db._rev484:0)+1;
    if(CAS484){ /* 4.88 (7): CAS يعمل مع التشفير أيضًا (مراجعة خارجية في غلاف v2) */
     const filt=_casOuterRev488===null?'data->>_rev484=is.null':'data->>_rev484=eq.'+_casOuterRev488;
     const res=await supaFetch(SUPA_URL+'/rest/v1/app_state?id=eq.1&'+filt,{method:'PATCH',headers:supaHeaders({Prefer:'return=representation'}),body:JSON.stringify({data:dbEnc465(db)})});
     if(!res.ok)throw new Error('HTTP '+res.status);
     let rows=await res.json().catch(()=>[]);
     if((!Array.isArray(rows)||!rows.length)&&_casOuterRev488===null){
      /* صف غائب أصلًا: إنشاء مشروط لا يدهس صفًا أنشأه غيرنا */
      const ins=await supaFetch(SUPA_URL+'/rest/v1/app_state',{method:'POST',headers:supaHeaders({Prefer:'resolution=ignore-duplicates,return=representation'}),body:JSON.stringify([{id:1,data:dbEnc465(db)}])});
      if(ins.ok)rows=await ins.json().catch(()=>[]);}
     if(!Array.isArray(rows)||!rows.length){supaCasConflict484=true;
      console.error('CAS conflict: cloud save halted, owner action required');
      try{if(typeof secLog417==='function')secLog417('db-cas-conflict',null,null,'تعارض مراجعة قاعدة البيانات — توقف الحفظ السحابي حمايةً للبيانات الأحدث',null,'high');}catch(e){}
      break;}
     _casRev484=db._rev484;_casOuterRev488=db._rev484;
    }else{
     const res=await supaFetch(SUPA_URL+'/rest/v1/app_state',{method:'POST',headers:supaHeaders({Prefer:'resolution=merge-duplicates,return=minimal'}),body:JSON.stringify([{id:1,data:dbEnc465(db)}])});
     if(!res.ok)throw new Error('HTTP '+res.status);
     _casRev484=db._rev484;_casOuterRev488=db._rev484;
    }
    attempts=0;
   }catch(e){
    console.error('supabase save failed:',e.message);
    // Retry a few times (e.g. table not created yet); a later save() also retries.
    if(++attempts<=12){supaDirty=true;await new Promise(r=>setTimeout(r,5000));}
   }
  }
  supaRunning=false;
 })();
}
async function supaLoad(){
 if(!SUPA_ON){supaLoaded=true;return;}
 try{
  const res=await supaFetch(SUPA_URL+'/rest/v1/app_state?id=eq.1&select=data',{headers:supaHeaders()});
  if(!res.ok)throw new Error('HTTP '+res.status);
  const rows=await res.json();
  const _stored488=rows&&rows[0]&&rows[0].data;
  _casOuterRev488=(_stored488&&typeof _stored488._rev484==='number')?_stored488._rev484:null;
  const _remotePlain488=!!(_stored488&&typeof _stored488==='object'&&!_stored488._enc465);
  const remote=dbDec465(_stored488);
  const hasRemote=!!(remote&&typeof remote==='object'&&Array.isArray(remote.users));
  if(remote&&typeof remote._rev484==='number')_casRev484=remote._rev484; /* 4.84: المراجعة من السحابة في كل الفروع */
  if(hasRemote&&(remote.users.length||!db.users.length)){
   db=Object.assign({users:[],sessions:{},rooms:[],reports:[],dms:[],orders:[],gifts:[],seq:1000,roomSeq:0,announcements:[],adminLog:[],customGifts:[],content:{backgrounds:[],frames:[],badges:[],categories:[]},errorLog:[]},remote);
   _casRev484=(typeof db._rev484==='number'?db._rev484:0);console.log('Loaded data from Supabase ('+db.users.length+' users)');
   supaLoaded=true;supaLoadFailed=false;
   if(_dbEncOn465&&_remotePlain488){console.log('Encrypting stored db (was plaintext)');supaSave();} /* 4.88 (6): ترحيل فوري عند التفعيل، لا انتظار أول تعديل */
  }else if(db.users.length){supaLoaded=true;supaLoadFailed=false;
   console.log('Migrating local data to Supabase ('+db.users.length+' users)');
   supaSave();
  }else{supaLoaded=true;supaLoadFailed=false;
   supaSave(); // create the initial row
  }
 }catch(e){console.error('supabase load failed:',e.message);supaLoadFailed=true;
  // keep retrying load in background; saves to cloud stay blocked until it succeeds
  setTimeout(()=>{supaLoad().catch(()=>{});},30000).unref?.();
  db.sessions=db.sessions||{};return;}
 db.sessions=(db.sessions&&typeof db.sessions==='object')?db.sessions:{};db.sessionMeta=(db.sessionMeta&&typeof db.sessionMeta==='object')?db.sessionMeta:{}; // hashed sessions survive restart; 90-day TTL enforced
 normalizeDb();applyEnvOwner476('supabase-load');
 if(typeof rebuildRooms==='function')rebuildRooms();
 if(typeof ensureExt==='function')ensureExt(true);
 if(_dbEncOn465&&_localPlain488){try{_writeDb465();_localPlain488=false;console.log('Local db file encrypted (was plaintext)');}catch(e){console.error('local db encrypt migrate',e.message);}} /* 4.88 (6): لا يبقى ملف محلي صريح مع التشفير */
}
let saveT=null;function _writeDb465(){const _tmp=DBF+'.tmp';
 fs.writeFileSync(_tmp,JSON.stringify(dbEnc465(db)),{mode:0o600});fs.renameSync(_tmp,DBF);
 try{fs.chmodSync(DBF,0o600);}catch(e){}}
function save(){clearTimeout(saveT);saveT=setTimeout(()=>{try{_writeDb465();}catch(e){console.error('db save',e.message);}supaSave();},200);}
function flushSync(){clearTimeout(saveT);try{_writeDb465();}catch(e){}
 if(SUPA_ON&&supaLoaded){try{/* best-effort final cloud flush */supaSave();}catch(e){}}}
if(_dbEncOn465&&_localPlain488&&!SUPA_ON){try{_writeDb465();console.log('Local db encrypted (was plaintext)');}catch(e){console.error('local db encrypt migrate',e.message);}} /* 4.88 (6) */
process.on('unhandledRejection',e=>{try{console.error('unhandledRejection',e&&e.message);}catch(_){}});
process.on('uncaughtException',e=>{try{console.error('uncaughtException',e&&e.message);flushSync();}catch(_){}setTimeout(()=>process.exit(1),500);}); /* 4.86 */
process.on('SIGTERM',()=>{flushSync();setTimeout(()=>process.exit(0),2500);}); /* 4.47: مهلة لحفظ Supabase قبل الخروج */
process.on('SIGINT',()=>{flushSync();setTimeout(()=>process.exit(0),2500);});
const clean=(v,n)=>String((typeof v==='string'||typeof v==='number')?v:'').trim().slice(0,n);
function normalizePhone(v){let x=String(v||'').replace(/[\s\-()]/g,'');if(!x)return '';
 if(x.startsWith('00'))x='+'+x.slice(2);
 if(/^05\d{8}$/.test(x))x='+966'+x.slice(1);
 else if(/^5\d{8}$/.test(x))x='+966'+x;
 else if(/^9665\d{8}$/.test(x))x='+'+x;
 return /^\+[1-9]\d{7,14}$/.test(x)?x:null;}
const _abuseSeen=new Map();
function abuseCheck(userId,text){
 const t=String(text||'');if(!t)return null;
 const links=(t.match(/https?:\/\/|www\./gi)||[]).length;
 if(links>3)return 'روابط كثيرة برسالة واحدة، قلّلها وحاول مرة ثانية';
 const low=t.toLowerCase();
 if(/(?:javascript|vbscript|data\s*:\s*text\/html|file)\s*:/i.test(t))return 'رابط خطير ممنوع 🔗';
 const extra=(typeof db!=='undefined'&&db.appSettings&&Array.isArray(db.appSettings.bannedWords))?db.appSettings.bannedWords:[];
 const words=['شرموط','قحبة','fuck','bitch'].concat(extra.map(w=>String(w).toLowerCase()).filter(Boolean));
 if(words.some(w=>w&&low.includes(w)))return 'رسالتك فيها كلمات مسيئة، عدّلها وحاول مرة ثانية';
 if(userId){const now=Date.now();const key=userId+':'+require('crypto').createHash('sha256').update(low.replace(/\s+/g,' ')).digest('hex');
  const arr=(_abuseSeen.get(key)||[]).filter(x=>now-x<60000);
  if(arr.length>=3)return 'نفس الرسالة تكررت كثير، انتظر شوي';
  arr.push(now);_abuseSeen.set(key,arr);
  if(_abuseSeen.size>3000){let _i=0;for(const _k of _abuseSeen.keys()){if(++_i>1500)break;_abuseSeen.delete(_k);}}}
 return null;}
/* 4.68.0 نقاط 101-110: بلاغات/سبام/روابط ضارة + لوحة أمان */
function badScheme468(t){return /(?:javascript|vbscript|data\s*:\s*text\/html|file)\s*:/i.test(String(t||''));}
const _acctRate468=new Map();
function acctRate468(key,limit,winMs){const now=Date.now();const a=(_acctRate468.get(key)||[]).filter(x=>now-x<winMs);
 if(a.length>=limit)return false;a.push(now);_acctRate468.set(key,a);
 if(_acctRate468.size>5000){for(const kk of _acctRate468.keys()){if(_acctRate468.size<=4000)break;_acctRate468.delete(kk);}}return true;} /* 4.85 (13): لا تصفير جماعي للحدود */
function reportRate468(u){u._rep455=(u._rep455||[]).filter(t=>Date.now()-t<3600000);
 if(u._rep455.length>=10)return false;u._rep455.push(Date.now());return true;}
function notifyModerators468(text){try{for(const u of db.users){
 const staff=(db.staffPerms439||{})[u.id]||[];
 if(u.isAdmin||staff.includes('reports')||staff.includes('moderation'))notify(u.id,text,'info');}}catch(e){}}
function linkBlock468(u,text){if(!u||!u.created||Date.now()-u.created>=86400000)return null;
 const t=String(text||'');
 if(/https?:\/\/|hxxps?:\/\/|www\s*\.\s*\w|\b[a-z0-9-]+\s*\.\s*(?:com|net|org|io|xyz|top|click|link|site|online|info|me|co)\b/i.test(t))
  return 'الروابط غير مسموحة للحسابات الجديدة أول يوم 🔗';return null;}
function trimReports468(){if((db.reports||[]).length<=2000)return;
 const open=db.reports.filter(x=>!x.done),done=db.reports.filter(x=>x.done);
 db.reports=open.concat(done.slice(0,Math.max(0,2000-open.length)));}
function pwGate468(q,pass,ctx){ /* قفل تخمين كلمة السر في العمليات الحساسة بجلسة قائمة */
 db.pwFails468=db.pwFails468||{};const rec=db.pwFails468[q.user.id]||{n:0,until:0};
 if(rec.until&&rec.until>Date.now())return {ok:false,locked:true};
 if(!pass)return {ok:false,missing:true}; /* 4.71-review: الفراغ لا يُحسب تخمينًا */
 if(verify(String(pass||''),q.user.pass)){if(db.pwFails468[q.user.id]){delete db.pwFails468[q.user.id];save();}return {ok:true};}
 rec.n=(rec.n||0)+1;
 if(rec.n>=5){rec.until=Date.now()+10*60*1000;rec.n=0;db.pwFails468[q.user.id]=rec;
  if(typeof secLog417==='function')secLog417('password-guess-lockout',q.user.id,q.user.id,'انقفل تأكيد كلمة السر 10 دقائق بعد محاولات غلط ('+(ctx||'')+')',q.ip,'high');save();
  return {ok:false,locked:true};}
 db.pwFails468[q.user.id]=rec;save();return {ok:false};}
/* 4.58 batch1: scrypt قوي بمعاملات مصرّحة (N=32768) بصيغة مرقّمة + توافق القديم وترقية عند الدخول.
   لا Argon2id/bcrypt حرفيًا: لا اعتماديات جديدة (الرفع ملفان فقط) — scrypt بهذه المعاملات بديل آمن معتمد. */
const _SC458={N:32768,r:8,p:1,maxmem:96*1024*1024};
const hash=p=>{const s=crypto.randomBytes(16).toString('hex');return 'sc2$'+_SC458.N+'$8$1$'+s+'$'+crypto.scryptSync(String(p),s,32,_SC458).toString('hex');};
const verify=(p,h)=>{if(!h||typeof h!=='string')return false;try{
 if(h.startsWith('sc2$')){const a=h.split('$');const N=+a[1],r=+a[2],pp=+a[3];
  if(!(N>=16384&&N<=262144&&(N&(N-1))===0&&r>=1&&r<=32&&pp>=1&&pp<=8))return false;
  const x=Buffer.from(a[5]||'','hex');if(x.length!==32)return false;
  return crypto.timingSafeEqual(x,crypto.scryptSync(String(p),a[4],32,{N,r,p:pp,maxmem:256*1024*1024}));}
 if(!h.includes(':'))return false;const[s,x]=h.split(':');const xb=Buffer.from(x,'hex');if(xb.length!==32)return false;
 return crypto.timingSafeEqual(xb,crypto.scryptSync(String(p),s,32));}catch(e){return false;}};
const hashNeedsUpgrade458=h=>!(typeof h==='string'&&h.startsWith('sc2$32768$'));
const _DUMMY_HASH458=hash(crypto.randomBytes(16).toString('hex'));
const COLORS=['#7c3aed','#db2777','#ea580c','#059669','#0284c7','#ca8a04','#dc2626','#4f46e5'];
const vipLevel=u=>u?(u.isAdmin?10:((u.vipExpiresAt&&u.vipExpiresAt<Date.now())?0:Math.max(0,Math.min(10,Math.floor(u.vip||0))))):0;
/* 4.60.0: عمليات ذاتية حساسة تتطلب TOTP إن كان مفعّلًا (الواجهة تعيد الطلب بالرمز) */
function totpSelf460(q,r,ctx){if(!q.user.totpEnabled)return false;
 const g=(typeof totpGate418==='function')?totpGate418(q.user,String((q.body&&q.body.totp)||''),q.ip,ctx):{ok:false};
 if(g.ok)return false;
 r.status(g.locked?429:403).json({error:g.locked?'انقفل رمز التحقق مؤقتًا، انتظر 10 دقائق':'عملية حساسة: اكتب رمز التحقق بخطوتين 🔐',needStepUp:true,needTotp:true,locked:!!g.locked});return true;}
/* 4.65 (79): إخفاء الصورة إعداد مستقل ويُحترم في كل مسار يرسل صورة لغير صاحبها */
function onlineVisible465(u){return !!u&&(!u.privacy||u.privacy.showOnline!==false)&&u.presenceStatus!=='invisible';}
function avatarOf465(u){if(!u)return '';const p=u.privacy||{};
 if(p.showAvatar===false||p.showProfile===false||p.accountPrivate)return '';return u.avatar||'';}
const pub=(u,full)=>({id:u.id,username:u.username,name:u.name,color:u.color,bio:(full||!(u.privacy&&(u.privacy.accountPrivate||u.privacy.showProfile===false)))?(u.bio||''):'',points:u.points||0,coins:full?(u.coins||0):undefined,diamonds:full?(u.diamonds||0):undefined,verified:!!u.verified||!!u.isAdmin,favRooms:full?(u.favRooms||[]):undefined,xp:u.xp||0,level:typeof levelOf==='function'?levelOf(u):1,title:u.title||'',frame:u.frame||'none',badges:u.badges||[],badgeLog:full?(u.badgeLog||[]):undefined,avatar:full?(u.avatar||''):avatarOf465(u),avatarEmoji:u.avatarEmoji||'',pinSet:full?!!u.walletPinHash:undefined,lastDaily:full?(u.lastDaily||''):undefined,suspended:!!u.suspended,isAdmin:!!u.isAdmin,vip:vipLevel(u),presenceStatus:(u.privacy&&u.privacy.showOnline===false)?'invisible':(u.presenceStatus||'available'),followers:(full||!u.privacy||u.privacy.showFollowers!==false)?db.users.filter(x=>(x.following||[]).includes(u.id)).length:undefined,following:(full||!u.privacy||u.privacy.showFollowing!==false)?(u.following||[]).length:undefined,friends:(full||!u.privacy||u.privacy.showFollowers!==false)?(u.friends||[]).length:undefined,created:u.created,lastSeen:(full||!u.privacy||u.privacy.showLastSeen!==false)?(u.lastSeen||null):null,cover:(full||!(u.privacy&&(u.privacy.showProfile===false||u.privacy.accountPrivate)))?(u.cover||''):'',coverBg:full?(u.coverBg||''):undefined,email:full?(u.email||''):undefined,phone:full?(u.phone||''):undefined,privacy:full?(u.privacy||{}):undefined,notifPrefs:full?(u.notifPrefs||{}):undefined,age:full?(u.age||null):undefined,nameColor:u.nameColor||'',vipExpiresAt:full?(u.vipExpiresAt||null):undefined,lang:full?(u.lang||'ar'):undefined,ownedItems:full?(u.ownedItems||[]):undefined,coverBg:full?(u.coverBg||''):undefined,staffRole:full?((db.staffRoles||{})[u.id]||''):undefined,staffPerms:full?((db.staffPerms439||{})[u.id]||[]):undefined,favPeople:full?(u.favPeople||[]):undefined,profileViews:full?(u.profileViews||0):undefined,gender:(full||(u.privacy&&u.privacy.showDetails===true))?(u.gender||''):undefined,country:(full||(u.privacy&&u.privacy.showDetails===true))?(u.country||''):undefined,city:(full||(u.privacy&&u.privacy.showDetails===true))?(u.city||''):undefined,birthdate:full?(u.birthdate||''):undefined,agePublic:(u.privacy&&u.privacy.showDetails===true)?(u.age||null):undefined,mutedChats:full?(u.mutedChats||[]):undefined,hostBadge:!!u.hostBadge,isOwner:u.id===db.firstAdminId,entranceId:u.entranceId||'',entranceOff:!!u.entranceOff,frameCss:(typeof frameCssOf==='function'?frameCssOf(u):''),roomEffect:u.roomEffect||'',roomBgItem:u.roomBgItem||'',itemGrants:full?(u.itemGrants||{}):undefined,interests:(full||!(u.privacy&&(u.privacy.accountPrivate||u.privacy.showProfile===false)))?(u.interests||[]):[],giftsReceivedCount:full?((typeof db!=='undefined'&&Array.isArray(db.gifts))?db.gifts.filter(g=>g.toId===u.id&&g.type==='gift').length:0):undefined,online:(full||onlineVisible465(u))?undefined:false,showOnline:onlineVisible465(u),badgeNames:(u.badges||[]).map(b=>({first:'أول خطوة 🌱',social:'اجتماعي 🤝',star:'نجم الرومات ⭐','legend':'أسطورة 🏆',giver:'كريم 🎁',supporter:'داعم 💎','vip-shop':'شارة VIP 👑','crown-shop':'شارة التاج 👑','gem-shop':'شارة الجوهرة 💠','star-shop':'شارة النجمة ⭐','event-shop':'شارة المناسبة 🌙'}[b]||b))});
const byId=id=>db.users.find(u=>u.id===id);
let _chatSaveT=null;
function persistRoomChat(r){if(!r||!r.id)return;if(!db.roomChat||typeof db.roomChat!=='object')db.roomChat={};
 const _now=Date.now();const _dead=new Set((r.chatLog||[]).filter(m=>roomChatExpired456(m,_now)).map(m=>String(m&&m.id)));
 if(_dead.size){r.chatLog=(r.chatLog||[]).filter(m=>!roomChatExpired456(m,_now));scrubReply456(r.chatLog,_dead);}
 db.roomChat[r.id]=(r.chatLog||[]).slice(-500).map(m=>{const c=Object.assign({},m);delete c.socketId;return c;});
 if(!db.roomChat[r.id].length)delete db.roomChat[r.id];
 clearTimeout(_chatSaveT);_chatSaveT=setTimeout(()=>save(),1500);}
function pruneRoomChat456(r,now){now=now||Date.now();if(!r)return[];
 const dead=(r.chatLog||[]).filter(m=>roomChatExpired456(m,now));
 const ids=new Set(dead.map(m=>String(m&&m.id)));
 let pinnedGone=false;
 if(r.pinned&&roomChatExpired456(r.pinned,now)){ids.add(String(r.pinned.id));r.pinned=null;pinnedGone=true;}
 if(!dead.length&&!pinnedGone)return[];
 r.chatLog=(r.chatLog||[]).filter(m=>!roomChatExpired456(m,now));scrubReply456(r.chatLog,ids);
 for(const rep of db.reports||[])if(rep&&ids.has(String(rep.roomMessageId)))rep.roomText='';
 persistRoomChat(r);save();
 try{for(const id of ids)io.to(r.id).emit('chatDelete',{id,expired:true});
  io.to(r.id).emit('chatExpire456',{roomId:r.id,ids:[...ids],at:now});
  if(pinnedGone){if(typeof savePinned==='function')savePinned(r);if(typeof emitPinned==='function')emitPinned(r);}}catch(e){}
 return [...ids];}
function pruneAllRoomChat456(now){now=now||Date.now();let changed=false;
 try{for(const r of rooms)if(pruneRoomChat456(r,now).length)changed=true;}catch(e){}
 try{if(pruneDbRoomChat456(now))changed=true;}catch(e){}
 if(changed)save();return changed;}
function pruneNotifs471(u){u.notifs=u.notifs||[];
 while(u.notifs.length>200){let idx=-1;
  for(let i=u.notifs.length-1;i>=0;i--){if(u.notifs[i].read&&u.notifs[i].type!=='security'){idx=i;break;}}
  if(idx<0)for(let i=u.notifs.length-1;i>=0;i--){if(u.notifs[i].read){idx=i;break;}}
  if(idx<0)for(let i=u.notifs.length-1;i>=0;i--){if(u.notifs[i].type!=='security'){idx=i;break;}}
  if(idx<0)idx=u.notifs.length-1;u.notifs.splice(idx,1);}} /* 4.71-review: تنبيه أمني غير مقروء لا يُطرد بإشعارات عادية */
function notify(userId,text,type,target){const u=byId(userId);if(!u)return;if(type&&type!=='security'&&u.notifPrefs&&u.notifPrefs[type]===false)return; /* 4.69 (113): تنبيهات الأمان لا تُكتم */u.notifs=u.notifs||[];if(type==='dm'){const ex=u.notifs.find(n=>n.type==='dm'&&!n.read&&n.text===clean(text,200));if(ex){ex.at=Date.now();save();for(const s of io.sockets.sockets.values())if(s.data.userId===userId&&s.data.tokenHash&&db.sessions[s.data.tokenHash]===userId)s.emit('notif',ex); /* 4.67: جلسة ملغاة لا تستلم إشعارات */return;}}u.notifs.unshift({id:Date.now()+Math.random(),text:clean(text,200),type:type||'info',target:(target&&typeof target==='object')?{kind:clean(target.kind,30),id:clean(String(target.id||''),60)}:null,at:Date.now(),read:false});pruneNotifs471(u);save();for(const s of io.sockets.sockets.values())if(s.data.userId===userId&&s.data.tokenHash&&db.sessions[s.data.tokenHash]===userId)s.emit('notif',u.notifs[0]); /* 4.67 */}
const SESSION_TTL_MS=Math.max(1000,+process.env.SESSION_TTL_MS||90*86400000);
const SESSION_IDLE_MS=Math.max(60000,+process.env.SESSION_IDLE_MS||14*86400000);
function sessionIdleExpired418(tok){const m=db.sessionMeta&&db.sessionMeta[tokHash(tok)];if(!m)return true;const last=m.lastActivity||m.at||0;return last>0&&Date.now()-last>SESSION_IDLE_MS;}
function sessionExpired(tok){const m=db.sessionMeta&&db.sessionMeta[tokHash(tok)];if(!m)return true; /* 4.55: جلسة بلا بيانات لا تعيش للأبد */const exp=m.expiresAt||((m.at||0)+SESSION_TTL_MS);return Date.now()>exp;}
function auth(q,r,next){const _rt477=reqToken477(q);const t=_rt477.token;const id=t?db.sessions[tokHash(t)]:null;const u=id&&byId(id);
 if(!u){if(t){reuseCheck477(t,q.ip);try{if(typeof secLogThrottle470==='function')secLogThrottle470('badtok|'+(q.ip||''),'session-invalid',null,null,'توكن جلسة غير صالح/ملغى قُدّم ('+_rt477.via+')',q.ip,'warn');}catch(e){}}
  if(_rt477.via==='cookie')clearSessionCookies477(q,r);return r.status(401).json({error:'سجل دخولك أول'});}
 if(sessionExpired(t)||sessionIdleExpired418(t)){delete db.sessions[tokHash(t)];if(db.sessionMeta)delete db.sessionMeta[tokHash(t)];save();return r.status(401).json({error:'انتهت جلستك لطول الخمول، سجل دخولك من جديد'});}
 if(u.suspended&&u.suspendUntil&&u.suspendUntil<Date.now()){u.suspended=false;u.suspendUntil=null;u.suspendReason='';save();}
 if(u.suspended)return r.status(403).json({error:'حسابك موقوف من الإدارة'+(u.suspendReason?': '+u.suspendReason:'')+(u.suspendUntil?' حتى '+new Date(u.suspendUntil).toLocaleString('ar'):'')});
 if(db.sessionMeta&&db.sessionMeta[tokHash(t)]&&Date.now()-(db.sessionMeta[tokHash(t)].lastActivity||0)>60000){db.sessionMeta[tokHash(t)].lastActivity=Date.now();save();}if(u.selfSuspendedUntil&&u.selfSuspendedUntil>Date.now())return r.status(403).json({error:'حسابك موقوف مؤقتًا بطلبك حتى '+new Date(u.selfSuspendedUntil).toLocaleDateString('ar')});q.user=u;q.token=t;q.authVia477=_rt477.via;next();}

/* 4.85 (8): تطبيع أسماء ضد انتحال الإدارة بصيغ قريبة (مسافات/ترقيم/تشكيل) */
function normName485(s){
 return String(s||'').toLowerCase()
  .replace(/[ً-ٰٟـ]/g,'')
  .replace(/[​-‏‪-‮﻿]/g,'')
  .replace(/[أإآ]/g,'ا').replace(/ى/g,'ي').replace(/ة/g,'ه').replace(/ؤ/g,'و').replace(/ئ/g,'ي')
  .replace(/[^a-z0-9\u0600-\u06ff]+/g,' ')
  .replace(/\s+/g,' ').trim();
}
const RESERVED_NAMES485=new Set(['نجم','نجم الدين','المالك','صاحب التطبيق','المشرف','المشرف العام','الاداره','اداره التطبيق','الدعم','دعم فني','فريق الدعم','admin','owner','support','system','moderator','official','security','staff','help'].map(normName485));
function reservedName485(name){const n=normName485(name);if(RESERVED_NAMES485.has(n))return true;
 /* 4.86: صيغ الاحتواء لعبارات الإدارة الطويلة (نجم الدين الرسمي...) */
 for(const r of RESERVED_NAMES485)if(r.length>=7&&n.includes(r))return true;return false;}
function reservedUsername486(username){const base=String(username||'').toLowerCase().replace(/[0-9_.-]+$/,'');
 return ['admin','owner','support','system','moderator','official','najm','root','security','supervisor'].includes(base);} /* 4.86: admin1/najm1 محجوزة */
const regHits=new Map();
app.post('/api/register',(q,r)=>{const _ip=q.ip||'';const _now=Date.now();const _hits=(regHits.get(_ip)||[]).filter(x=>_now-x<3600000);if(_hits.length>=10)return r.status(429).json({error:'محاولات تسجيل كثيرة، حاول بعد ساعة'});_hits.push(_now);regHits.set(_ip,_hits);
 const username=clean(q.body.username,30).toLowerCase(),name=clean(q.body.name,30),pass=String(q.body.password||'');
 const email=clean(q.body.email,80).toLowerCase(),age=Math.floor(+q.body.age||0);const phoneRaw=clean(q.body.phone,25);const phone=phoneRaw?normalizePhone(phoneRaw):'';
 if(!/^[a-z0-9_.-]{3,30}$/.test(username))return r.status(400).json({error:'اسم المستخدم إنجليزي 3 أحرف على الأقل'});
 if(!name||pass.length<8||pass.length>128)return r.status(400).json({error:'اكتب الاسم وكلمة سر من 8 إلى 128 حرفًا'});if(pass.toLowerCase()===username||pass.toLowerCase()===name.toLowerCase())return r.status(400).json({error:'كلمة السر ما تكون اسم المستخدم أو الاسم 🔐'});
 if(email&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return r.status(400).json({error:'البريد الإلكتروني غير صحيح'});
 if(phoneRaw&&!phone)return r.status(400).json({error:'رقم الجوال غير صحيح، اكتبه بصيغة 05xxxxxxxx أو +9665xxxxxxxx'});
 if(q.body.terms!==true)return r.status(400).json({error:'لازم توافق على شروط الاستخدام وسياسة الخصوصية'});
 if(!(age>=13&&age<=120))return r.status(400).json({error:'اكتب عمرك الصحيح (التطبيق لمن هم 13 سنة فأكثر)'});
 if(email&&db.users.some(u=>(u.email||'')===email))return r.status(400).json({error:'تعذر إنشاء الحساب بهذه البيانات — جرّب بيانات مختلفة أو سجل دخولك إن كان عندك حساب'});
 if(phone&&db.users.some(u=>normalizePhone(u.phone)===phone))return r.status(400).json({error:'تعذر إنشاء الحساب بهذه البيانات — جرّب بيانات مختلفة أو سجل دخولك إن كان عندك حساب'});
 if(db.users.some(u=>u.username===username))return r.status(400).json({error:'تعذر إنشاء الحساب بهذه البيانات — جرّب بيانات مختلفة أو سجل دخولك إن كان عندك حساب'});
 const _envOwn486=ownerEnv476();const _boot486=String(process.env.APP_OWNER_BOOTSTRAP_SECRET||'');const _given486=String(q.body.ownerBootstrap||'');
 const _bootOk486=_boot486.length>=16&&_given486.length===_boot486.length&&crypto.timingSafeEqual(Buffer.from(_given486),Buffer.from(_boot486));
 /* 4.86 (1-5): لا حجز اسم مالك البيئة بعد وجود مستخدمين/مالك إلا بسر الإقلاع */
 if(_envOwn486&&username===_envOwn486&&!_bootOk486&&(db.firstAdminId||db.users.length))return r.status(400).json({error:'اسم المستخدم هذا محجوز لإدارة التطبيق، اختر اسمًا ثانيًا'});
 if(!(username===_envOwn486&&(_bootOk486||!db.users.length))&&reservedName485(name))return r.status(400).json({error:'هذا الاسم محجوز لإدارة التطبيق، اختر اسمًا ثانيًا'}); /* 4.76/4.86: الحجز دائم */
 if(username!==_envOwn486&&reservedUsername486(username))return r.status(400).json({error:'اسم المستخدم هذا محجوز لإدارة التطبيق، اختر اسمًا ثانيًا'}); /* 4.86 */
 const avatar=(validImg(q.body.avatar)&&q.body.avatar.length<400000)?q.body.avatar:'';
 const u={id:++db.seq,username,name,pass:hash(pass),color:COLORS[db.seq%COLORS.length],bio:'',points:0,coins:0,diamonds:0,verified:false /* 4.76: لا توثيق تلقائي لأول حساب */,favRooms:[],xp:0,title:'',frame:'none',badges:[],avatar,email,phone:phone||'',age,interests:Array.isArray(q.body.interests)?q.body.interests.map(x=>clean(x,30)).filter(Boolean).slice(0,10):[],termsAt:Date.now(),following:[],blocked:[],notifs:[],friends:[],friendReqIn:[],friendReqOut:[],privacy:{showProfile:true,showAvatar:true,allowDm:false,showLastSeen:true,showOnline:true,showRoomPresence:true,showDetails:false,showFollowers:true,showFollowing:true,accountPrivate:age<18,dmFrom:age<18?'friends':'follow',followFrom:age<18?'friends':'all',roomInviteFrom:age<18?'friends':'all',mentionFrom:age<18?'friends':'all',commentFrom:age<18?'friends':'all',hideMsgPreview:true} /* 4.82 (10): حساب القاصر يبدأ بأشد خصوصية، ويغيّرها بنفسه لاحقًا */,notifPrefs:{friend:true,invite:true,gift:true,dm:true,announce:true,payment:true,follow:true,roomJoin:true,roomLeave:true,friendRoom:true,vip:true,grant:true,event:true,security:true,support:true,badge:true,level:true,info:true},suspended:false,isAdmin:false,vip:0, /* 4.76: أول حساب يسجل عضو عادي — المالك من إعدادات الخادم فقط */created:Date.now(),lastSeen:Date.now()};
 db.users.push(u);applyEnvOwner476('register',q.body); /* 4.76: صاحب اسم البيئة وحده يُعيَّن مالكًا عند تسجيله */if(typeof secLog417==='function')secLog417('account-created',u.id,u.id,'إنشاء حساب جديد @'+u.username,q.ip,'info'); /* 4.70 (126) */const _iss477=issueSession477(q,r,u.id);u.lastLoginIp477=q.ip||'';save();
  r.json({...(browserReq477(q)?{}:{token:_iss477.token}),user:pub(u,true),following:u.following,blocked:u.blocked});});
app.post('/api/login',async(q,r)=>{const ident=clean(q.body.username,80).toLowerCase();
 const lk=(q.ip||'')+'|'+ident;
 const _ph=normalizePhone(q.body.username);const u=db.users.find(x=>x.username===ident||(x.email&&x.email===ident)||(_ph&&normalizePhone(x.phone)===_ph));
 if(typeof loginBlocked==='function'&&loginBlocked(lk)){if(typeof secLogThrottle470==='function')secLogThrottle470('lb|'+lk,'login-blocked',u?u.id:null,u?u.id:null,'محاولة دخول أثناء القفل (معرّف مجرّب #'+(typeof identHash470==='function'?identHash470(ident):'')+')',q.ip,'warn');return r.status(429).json({error:'محاولات كثيرة، انتظر 10 دقائق وحاول مرة ثانية'});} /* 4.70 (125) */
 if(u&&typeof loginBlocked==='function'&&loginBlocked('acct|'+u.id)&&!(u.lastLoginIp477&&q.ip&&u.lastLoginIp477===q.ip)){if(typeof secLogThrottle470==='function')secLogThrottle470('lb|acct|'+u.id,'login-blocked',u.id,u.id,'محاولة دخول أثناء قفل الحساب',q.ip,'warn');return r.status(429).json({error:'محاولات كثيرة على هذا الحساب، انتظر وحاول مرة ثانية'});} /* 4.77: قفل الحساب لا يحجب صاحبه من اتصاله المعروف */
 if(typeof loginBlocked==='function'&&loginBlocked('ipfail|'+(q.ip||''))){if(typeof secLogThrottle470==='function')secLogThrottle470('lbf|'+(q.ip||''),'login-blocked',u?u.id:null,u?u.id:null,'محاولة دخول أثناء قفل اتصال لكثرة الفشل على حسابات متعددة',q.ip,'high');return r.status(429).json({error:'محاولات كثيرة من هذا الاتصال، انتظر وحاول مرة ثانية'});} /* 4.77 (4/5): حشو بيانات عبر حسابات متعددة */
 if(!u){verify(String(q.body.password||''),_DUMMY_HASH458);}if(!u||!verify(String(q.body.password||''),u.pass)){if(typeof loginFail==='function'){loginFail(lk);if(u)loginFail('acct|'+u.id);loginFailIp477(q.ip);} /* 4.77: 20 فشلًا من اتصال واحد عبر حسابات = قفل تصاعدي */
  await new Promise(res=>setTimeout(res,Math.min(2000,250*((db.loginFails&&db.loginFails[lk]&&db.loginFails[lk].n)||1))));
  if(u&&db.loginFails&&db.loginFails[lk]&&db.loginFails[lk].until>Date.now()){
   if(typeof secLog417==='function')secLog417('login-lockout',u.id,u.id,'قفل دخول 10 دقائق بعد 5 محاولات فاشلة على حساب '+u.username,q.ip,'high');
   notify(u.id,'انقفل الدخول لحسابك 10 دقائق بعد محاولات فاشلة 🔐 إذا مو أنت غيّر كلمة السر بعد الدخول','security');}if(typeof secLog417==='function')secLog417('login-fail',u?u.id:null,u?u.id:null,'محاولة دخول فاشلة ('+(u?'كلمة سر غلط':'حساب غير موجود')+'، معرّف مجرّب #'+(typeof identHash470==='function'?identHash470(ident):'')+')',q.ip,'warn') /* 4.70 (125) */;return r.status(401).json({error:'اسم المستخدم أو كلمة السر غلط'});}
 if(u.totpEnabled){const _tg=(typeof totpGate418==='function')?totpGate418(u,String(q.body.totp||''),q.ip,'login'):{ok:typeof totpVerify417==='function'&&totpVerify417(totpSecretOf418(u),String(q.body.totp||''))};
  if(!_tg.ok){if(typeof secLog417==='function')secLog417('login-2fa-fail',u.id,u.id,_tg.locked?'رمز التحقق مقفل مؤقتًا لكثرة المحاولات':'رمز تحقق بخطوتين غلط/ناقص',q.ip,_tg.locked?'high':'warn');
   return r.status(_tg.locked?429:401).json({error:_tg.locked?'انقفل رمز التحقق مؤقتًا لكثرة المحاولات، انتظر 10 دقائق':'اكتب رمز التحقق بخطوتين من تطبيق المصادقة 🔐',needTotp:true,locked:!!_tg.locked});}}
 if(u.suspended){if(typeof secLog417==='function')secLog417('login-suspended',u.id,u.id,'دخول صحيح لحساب موقوف من الإدارة',q.ip,'warn');return r.status(403).json({error:'حسابك موقوف من الإدارة'});} /* 4.70 (125) */
 if(u.selfSuspendedUntil&&u.selfSuspendedUntil>Date.now()){if(typeof secLog417==='function')secLog417('login-suspended',u.id,u.id,'دخول صحيح لحساب موقوف ذاتيًا',q.ip,'info');return r.status(403).json({error:'حسابك موقوف مؤقتًا بطلبك، فعّله من زر إعادة التفعيل'});}
 const _hadSession=Object.values(db.sessions||{}).includes(u.id);u.lastSeen=Date.now();
 if(hashNeedsUpgrade458(u.pass))u.pass=hash(String(q.body.password||''));
 if(db.loginFails){delete db.loginFails[lk];delete db.loginFails['acct|'+u.id];}
 const _iss477=issueSession477(q,r,u.id);const token=_iss477.token;u.lastLoginIp477=q.ip||'';if(typeof secLog417==='function')secLog417('login-ok',u.id,u.id,_hadSession?'دخول جديد (عنده جلسات سابقة)':'تسجيل دخول',q.ip,'info');save();if(_hadSession)notify(u.id,'تم تسجيل دخول جديد لحسابك 🔐 إذا مو أنت غيّر كلمة السر','security');
 r.json({...(browserReq477(q)?{}:{token}),user:pub(u,true),following:u.following||[],blocked:u.blocked||[]});});
app.post('/api/logout',auth,(q,r)=>{if(typeof secLog417==='function')secLog417('logout',q.user.id,q.user.id,'تسجيل خروج',q.ip,'info'); /* 4.71 (135) */const _h=tokHash(q.token);if(db.pushTokens467)for(const k of Object.keys(db.pushTokens467))if(db.pushTokens467[k].sessionHash===_h)delete db.pushTokens467[k]; /* 4.67: إلغاء رمز الجهاز مع الخروج */tombstone477(_h,q.user.id,'logout',q.ip);delete db.sessions[_h];if(db.sessionMeta)delete db.sessionMeta[_h];if(typeof disconnectSessions417==='function')disconnectSessions417(q.user.id,null,_h);clearSessionCookies477(q,r);save();r.json({ok:true});});
app.post('/api/session/migrate',auth,(q,r)=>{/* 4.77: ترحيل آمن — تدوير التوكن القديم (localStorage) إلى كوكي HttpOnly دون طرد، مع حفظ بيانات الجلسة وانتهائها الأصلي */
 if(q.authVia477==='cookie')return r.json({ok:true,migrated:false});
 const _oldH477=tokHash(q.token);const _meta477=(db.sessionMeta||{})[_oldH477]||null;
 tombstone477(_oldH477,q.user.id,'migrate',q.ip);delete db.sessions[_oldH477];if(db.sessionMeta)delete db.sessionMeta[_oldH477];
 const _nt477=crypto.randomBytes(32).toString('hex');db.sessions[tokHash(_nt477)]=q.user.id;
 if(_meta477){db.sessionMeta=db.sessionMeta||{};db.sessionMeta[tokHash(_nt477)]=_meta477;}else noteSession(q,_nt477,q.user.id);
 const _exp477=(_meta477&&_meta477.expiresAt)||(Date.now()+SESSION_TTL_MS);
 setSessionCookies477(q,r,_nt477,Math.max(60,(_exp477-Date.now())/1000));
 for(const _sk477 of io.sockets.sockets.values())if(_sk477.data.userId===q.user.id&&_sk477.data.tokenHash===_oldH477)_sk477.data.tokenHash=tokHash(_nt477);
 if(typeof secLog417==='function')secLog417('session-migrate',q.user.id,q.user.id,'ترحيل جلسة قديمة إلى كوكي آمن مع تدوير التوكن',q.ip,'info');
 save();r.json({ok:true,migrated:true});});
app.get('/api/me',auth,(q,r)=>r.json({user:pub(q.user,true),following:q.user.following||[],blocked:q.user.blocked||[],notifs:q.user.notifs||[]}));
app.post('/api/profile',auth,(q,r)=>{
 const _newEmail=q.body.email!==undefined?clean(q.body.email,80).toLowerCase():undefined;
 const _newPhoneRaw=q.body.phone!==undefined?clean(q.body.phone,25):undefined;
 const _newPhone=_newPhoneRaw===undefined?undefined:(_newPhoneRaw?normalizePhone(_newPhoneRaw):'');
 if((_newEmail!==undefined&&_newEmail!==(q.user.email||''))||(_newPhone!==undefined&&_newPhone!==(q.user.phone||''))){
  {const _pg=pwGate468(q,q.body.password,'contact-change');if(!_pg.ok)return r.status(_pg.locked?429:403).json({error:_pg.locked?'محاولات كثيرة غلط، انتظر 10 دقائق':'تغيير البريد/الجوال يحتاج تأكيد كلمة السر الحالية 🔐'});}
  if(totpSelf460(q,r,'profile-contact'))return;}
 if(q.body.gender!==undefined)q.user.gender=['ذكر','أنثى',''].includes(clean(q.body.gender,10))?clean(q.body.gender,10):q.user.gender||'';
 if(q.body.country!==undefined)q.user.country=clean(q.body.country,40);
 if(q.body.city!==undefined)q.user.city=clean(q.body.city,40);
 if((q.body.birthdate!==undefined&&clean(q.body.birthdate,10)!==(q.user.birthdate||''))||(q.body.age!==undefined&&Math.floor(+q.body.age||0)!==(q.user.age||0))){
  if(q.user.kyc439&&q.user.kyc439.status==='approved')return r.status(403).json({error:'عمرك موثق بالهوية ولا يُعدّل من الملف — تواصل مع الدعم'});
  const _curAge=q.user.age||null;let _newAge=null;
  if(q.body.birthdate!==undefined&&clean(q.body.birthdate,10)){const _bd2=new Date(clean(q.body.birthdate,10)+'T00:00:00Z');_newAge=Math.floor((Date.now()-_bd2.getTime())/31557600000);}
  else if(q.body.age!==undefined)_newAge=Math.floor(+q.body.age||0);
  if(_curAge!==null&&_curAge<18&&_newAge!==null&&_newAge>=18)return r.status(403).json({error:'عمرك المسجل أقل من 18 — ما يترفع من الملف، وثّق هويتك أو تواصل مع الدعم'});
  if(_curAge!==null&&_curAge>=18&&_newAge!==null&&_newAge<18)return r.status(403).json({error:'عمرك المسجل 18+ — ما ينخفض لقاصر من الملف، تواصل مع الدعم إن كان خطأ'});} /* 4.82 (8): عبور الفئة ممنوع بالاتجاهين */
 if(q.body.birthdate!==undefined){const bd=clean(q.body.birthdate,10);
  if(bd&&!/^\d{4}-\d{2}-\d{2}$/.test(bd))return r.status(400).json({error:'تاريخ الميلاد غير صحيح'});
  if(bd){const _bd=new Date(bd+'T00:00:00Z');const _age=Math.floor((Date.now()-_bd.getTime())/31557600000);
   if(!(_age>=13&&_age<=120))return r.status(400).json({error:'تاريخ الميلاد يعطي عمرًا غير مسموح (13 سنة فأكثر)'});q.user.age=_age;}
  q.user.birthdate=bd;}
 if(q.body.age!==undefined&&q.body.birthdate===undefined){const _ag=Math.floor(+q.body.age||0);
  if(!(_ag>=13&&_ag<=120))return r.status(400).json({error:'اكتب عمرًا صحيحًا (13 سنة فأكثر)'});q.user.age=_ag;}
 if(q.body.name){const _nn462=clean(q.body.name,30);if(!isOwnerUser(q.user)&&reservedName485(_nn462))return r.status(400).json({error:'هذا الاسم محجوز لإدارة التطبيق'});q.user.name=_nn462;}if(q.body.bio!==undefined)q.user.bio=clean(q.body.bio,120);if(COLORS.includes(q.body.color))q.user.color=q.body.color;
 if(q.body.title!==undefined){const _tt=clean(q.body.title,30);if(!isOwnerUser(q.user)&&/(صاحب الغرفة|مالك التطبيق|المشرف العام|إدارة التطبيق)/.test(_tt))return r.status(400).json({error:'هذا اللقب محجوز لإدارة التطبيق'});const _shopTitles=(typeof shopItems==='function'?shopItems().filter(x=>x.kind==='title').map(x=>x.value):['نجم المجلس','ملك الرومات','الأسطورة']);if(_shopTitles.includes(_tt)&&!(typeof shopItems==='function'&&shopItems().some(x=>x.kind==='title'&&x.value===_tt&&ownsItem(q.user,x.id))))return r.status(403).json({error:'هذا اللقب من المتجر، اشترِه أول'});q.user.title=_tt;}
  if(q.body.avatarEmoji!==undefined)q.user.avatarEmoji=clean(q.body.avatarEmoji,8);
 if(q.body.frame!==undefined){const _fr=clean(q.body.frame,30)||'none';const _freeFrames=['none','rose'].concat(((db.content&&db.content.frames)||[]).map(x=>x.id));if(!_freeFrames.includes(_fr)&&!(typeof ownsItem==='function'&&(ownsItem(q.user,'frame-'+_fr)||ownsItem(q.user,_fr))))return r.status(403).json({error:'هذا الإطار من المتجر، اشترِه أول'});q.user.frame=_fr;}
 let _contactChanged460=false;if(q.body.email!==undefined){const em=clean(q.body.email,80).toLowerCase();if(em&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em))return r.status(400).json({error:'البريد غير صحيح'});if(em&&db.users.some(u=>u.id!==q.user.id&&(u.email||'')===em))return r.status(400).json({error:'تعذر حفظ البريد بهذه البيانات — جرّب بيانات مختلفة'});if(em!==(q.user.email||''))_contactChanged460=true;q.user.email=em;}
 if(q.body.phone!==undefined){const _pr=clean(q.body.phone,25);const _pn=_pr?normalizePhone(_pr):'';
  if(_pr&&!_pn)return r.status(400).json({error:'رقم الجوال غير صحيح، اكتبه بصيغة 05xxxxxxxx أو +9665xxxxxxxx'});
  if(_pn&&db.users.some(u=>u.id!==q.user.id&&normalizePhone(u.phone)===_pn))return r.status(400).json({error:'تعذر حفظ رقم الجوال بهذه البيانات — جرّب بيانات مختلفة'});
  if(_pn!==(q.user.phone||''))_contactChanged460=true;q.user.phone=_pn;}
 if(q.body.interests!==undefined)q.user.interests=(Array.isArray(q.body.interests)?q.body.interests:String(q.body.interests||'').split(',')).map(x=>clean(x,30)).filter(Boolean).slice(0,10);
 if(q.body.avatar!==undefined){const av=String(q.body.avatar||'');if(av===''||(validImg(av)&&av.length<400000))q.user.avatar=av;else return r.status(400).json({error:'صورة غير صالحة أو كبيرة'});}
 let _privBefore470=null;if(q.body.privacy&&typeof q.body.privacy==='object'){const _pv=q.body.privacy,_old=q.user.privacy||{};_privBefore470=JSON.stringify(_old);const _dmFrom=['all','follow','friends','none'].includes(_pv.dmFrom)?_pv.dmFrom:(_pv.allowDm!==undefined?(_pv.allowDm===false?'friends':'all'):(_old.dmFrom||'all'));q.user.privacy=Object.assign({},_old,{showProfile:_pv.showProfile!==undefined?_pv.showProfile!==false:_old.showProfile!==false,allowDm:_dmFrom==='all',dmFrom:_dmFrom,showLastSeen:_pv.showLastSeen!==undefined?_pv.showLastSeen!==false:_old.showLastSeen!==false,showRoomPresence:_pv.showRoomPresence!==undefined?_pv.showRoomPresence!==false:_old.showRoomPresence!==false,showOnline:_pv.showOnline!==undefined?_pv.showOnline!==false:_old.showOnline!==false,showDetails:_pv.showDetails!==undefined?_pv.showDetails!==false:_old.showDetails!==false});for(const _k of ['accountPrivate','showAvatar','showFollowers','showFollowing','hideMsgPreview'])if(_pv[_k]!==undefined)q.user.privacy[_k]=!!_pv[_k];for(const _k of ['roomInviteFrom','mentionFrom','commentFrom'])if(['all','follow','friends','none'].includes(_pv[_k]))q.user.privacy[_k]=_pv[_k];if(['all','friends','none'].includes(_pv.followFrom))q.user.privacy.followFrom=_pv.followFrom;if(_old.dmFrom!==q.user.privacy.dmFrom)q.user.privacy.dmFromAt479=Date.now();} /* 4.79 */
 if(q.body.privacy&&typeof q.body.privacy==='object'&&JSON.stringify(q.user.privacy)!==_privBefore470&&typeof secLog417==='function')secLog417('privacy-change',q.user.id,q.user.id,'تحديث إعدادات الخصوصية (الملف)',q.ip,'info'); /* 4.70 (129) */
 if(q.body.notifPrefs&&typeof q.body.notifPrefs==='object'){q.user.notifPrefs=q.user.notifPrefs||{};for(const k of ['friend','invite','gift','dm','announce','payment','follow','roomJoin','roomLeave','friendRoom','vip','grant','event','security','support','badge','level','info'])if(q.body.notifPrefs[k]!==undefined)q.user.notifPrefs[k]=!!q.body.notifPrefs[k];}
 if(q.body.cover!==undefined){const c=String(q.body.cover||'');if(c===''||(validImg(c)))q.user.cover=c;else return r.status(400).json({error:'صورة الخلفية كبيرة'});}
 if(_contactChanged460){if(typeof secLog417==='function')secLog417('contact-change',q.user.id,q.user.id,'تغيير البريد/الجوال',q.ip,'warn');notify(q.user.id,'تم تغيير بريد/جوال حسابك 🔐 إذا مو أنت تواصل مع الإدارة فورًا','security');}
 save();r.json({user:pub(q.user,true)});});
app.post('/api/password',auth,(q,r)=>{if(totpSelf460(q,r,'password-change'))return;const _pg468=pwGate468(q,q.body.old,'password-change');if(!_pg468.ok){if(typeof secLog417==='function')secLog417('password-change-fail',q.user.id,q.user.id,'محاولة تغيير كلمة سر بكلمة حالية غلط',q.ip,'warn');return r.status(_pg468.locked?429:400).json({error:_pg468.locked?'محاولات كثيرة غلط، انتظر 10 دقائق':'كلمة السر الحالية غلط'});}
 const _np458=String(q.body.next||'');
 if(_np458.length<8||_np458.length>128||_np458.toLowerCase()===q.user.username)return r.status(400).json({error:'الجديدة 8 أحرف على الأقل ومو اسم المستخدم'});
 if(_np458===String(q.body.old||''))return r.status(400).json({error:'الجديدة نفس الحالية، اختر غيرها'});
 q.user.pass=hash(_np458);notify(q.user.id,'تم تغيير كلمة سر حسابك 🔐','security');
 for(const t in db.sessions)if(db.sessions[t]===q.user.id){tombstone477(t,q.user.id,'password',q.ip);delete db.sessions[t];if(db.sessionMeta)delete db.sessionMeta[t];}
 const _iss477=issueSession477(q,r,q.user.id);const _nt458=_iss477.token;
 for(const _sk468 of io.sockets.sockets.values())if(_sk468.data.userId===q.user.id&&_sk468.data.tokenHash===tokHash(q.token))_sk468.data.tokenHash=tokHash(_nt458); /* 4.68: الجلسة الحالية تبقى متصلة بالرمز الجديد */
 if(typeof secLog417==='function')secLog417('password-change',q.user.id,q.user.id,'تغيير كلمة السر + تدوير رمز الجلسة وإنهاء الباقي',q.ip,'warn');
 save();if(typeof disconnectSessions417==='function')disconnectSessions417(q.user.id,tokHash(_nt458));r.json({ok:true,...(browserReq477(q)?{}:{token:_nt458})});});
app.post('/api/delete-account',auth,(q,r)=>{if(totpSelf460(q,r,'delete-account'))return;const _pgd469=pwGate468(q,q.body.password,'delete-account');if(!_pgd469.ok)return r.status(_pgd469.locked?429:400).json({error:_pgd469.locked?'محاولات كثيرة غلط، انتظر 10 دقائق':'كلمة السر غلط'}); /* 4.69 (115/116): قفل تخمين */
 if(q.user.id===db.firstAdminId)return r.status(403).json({error:'حساب المدير الأول محمي ولا يُحذف'});
 const did=q.user.id;
 for(const u of db.users){u.friends=(u.friends||[]).filter(x=>x!==did);u.following=(u.following||[]).filter(x=>x!==did);u.blocked=(u.blocked||[]).filter(x=>x!==did);u.friendReqIn=(u.friendReqIn||[]).filter(x=>x!==did);u.friendReqOut=(u.friendReqOut||[]).filter(x=>x!==did);}
 if(db.staffRoles)delete db.staffRoles[did];
 db.groupInvites482=(db.groupInvites482||[]).filter(iv=>iv.userId!==did&&iv.from!==did); /* 4.82 */
 db.groupChats=(db.groupChats||[]).map(g=>Object.assign({},g,{members:(g.members||[]).filter(x=>x!==did)})).filter(g=>g.members.length>1||(g.members.length===1&&(db.groupInvites482||[]).some(iv=>iv.groupId===g.id&&iv.status==='pending'))); /* 4.82: مجموعة منشئ وحده بدعوات معلقة لا تُحذف بحذف حساب غيره */
 for(const rm of rooms.filter(x=>x.ownerId===did&&!x.fixed)){io.to(rm.id).emit('kicked','حذف صاحب الروم حسابه');for(const sid of Object.keys(rm.users)){const sk=io.sockets.sockets.get(sid);if(sk)leaveRoom(sk);}}
 rooms=rooms.filter(x=>x.ownerId!==did||x.fixed);db.rooms=db.rooms.filter(x=>x.ownerId!==did);
 // anonymize/remove personal data, keep financial aggregates without identity where needed
 db.dms=(db.dms||[]).filter(m=>m.from!==did&&m.to!==did);
 db.moments=(db.moments||[]).filter(m=>m.userId!==did);
 for(const m of (db.moments||[])){m.likes=(m.likes||[]).filter(x=>x!==did);m.comments=(m.comments||[]).filter(c=>c.userId!==did);m.reports=(m.reports||[]).filter(x=>x.userId!==did);}
 for(const g of (db.gifts||[])){if(g.fromId===did){g.fromId=0;g.fromName='حساب محذوف';}if(g.toId===did){g.toId=0;g.toName='حساب محذوف';}}
 for(const o of (db.orders||[]))if(o.userId===did){o.userId=0;o.deletedUser=true;}
 db.tickets=(db.tickets||[]).filter(t=>t.userId!==did);
 db.balanceLog=(db.balanceLog||[]).map(x=>x.userId===did?Object.assign({},x,{userId:0,by:'حساب محذوف',otherName:x.otherName?'حساب محذوف':x.otherName,reason:''}):(x.otherId===did?Object.assign({},x,{otherId:0,otherName:'حساب محذوف'}):x)); /* 4.64 */ if(typeof ledgerArchiveAnonymize481==='function')ledgerArchiveAnonymize481(did);if(typeof rehashBalanceLog470==='function')rehashBalanceLog470(null); /* 4.70 (130) */
 /* 4.47: حذف الحساب يجهّل بيانات السحب والأرباح (لا اسم مستفيد ولا رقم حساب) */
 for(const w of (db.withdrawals438||[]))if(w.userId===did){w.userId=0;w.deletedUser=true;w.beneficiaryName='حساب محذوف';w.beneficiary='حساب محذوف';w.account='';w.accountEnc='';w.accountRef='';w.transferRef='';w.method=''; /* 4.64 */if(w.status==='review'||w.status==='approved'||w.status==='transferring'){w.status='rejected';w.decisionReason='حذف صاحب الحساب حسابه';}}
 for(const e of (db.earnLog438||[])){if(e.userId===did){e.userId=0;e.toName='حساب محذوف';}if(e.fromId===did){e.fromId=0;e.fromName='حساب محذوف';}}
 for(const t of (db.manualTopupRequests||[]))if(t.userId===did){t.userId=0;t.deletedUser=true;t.reference='';}
 db.reports=(db.reports||[]).filter(x=>x.from!==did);
 for(const f of (db.families||[])){f.members=(f.members||[]).filter(m=>m.userId!==did);f.invites=(f.invites||[]).filter(i=>i.userId!==did);f.requests=(f.requests||[]).filter(i=>i.userId!==did);f.banned=(f.banned||[]).filter(x=>x!==did);f.chat=(f.chat||[]).filter(c=>c.userId!==did);
  if(f.leaderId===did){const nx=f.members[0];if(nx){f.leaderId=nx.userId;nx.role='leader';}}}
 db.families=(db.families||[]).filter(f=>f.members&&f.members.length);
 db.followReqs=(db.followReqs||[]).filter(x=>x.from!==did&&x.to!==did);
 db.dmReqs=(db.dmReqs||[]).filter(x=>x.from!==did&&x.to!==did);
 db.verifyReqs=(db.verifyReqs||[]).filter(x=>x.userId!==did);
 db.errorLog=(db.errorLog||[]).filter(x=>x.userId!==did);
 db.giftEffectLog=(db.giftEffectLog||[]).filter(x=>x.userId!==did);
 for(const g of (db.grantLog||[])){if(g.toId===did){g.toId=0;g.toName='حساب محذوف';g.toUsername='';}if(g.byId===did){g.byId=0;g.byName='حساب محذوف';}}
 for(const x of (db.manualTopupRequests||[]))if(x.userId===did){x.userId=0;x.username='';x.name='حساب محذوف';x.reference='';x.note='';}
 for(const x of (db.reports||[])){if(x.about===did){x.about=0;x.dmText='';x.reason='حساب محذوف';}if(x.from===did){x.from=0;x.fromName='حساب محذوف';}}
 for(const rid of Object.keys(db.roomChat||{}))db.roomChat[rid]=(db.roomChat[rid]||[]).filter(m=>m.userId!==did);
 for(const rm of rooms){rm.chatLog=(rm.chatLog||[]).filter(m=>m.userId!==did);if(rm.micLocksByUser)delete rm.micLocksByUser[did];if(rm.adminMutedByUser480)delete rm.adminMutedByUser480[did];if(rm.micManage)delete rm.micManage[did];if(rm.mods)delete rm.mods[did];rm.bannedUsers=(rm.bannedUsers||[]).filter(x=>x!==did);}
 for(const rid of Object.keys(db.micLogs||{}))db.micLogs[rid]=(db.micLogs[rid]||[]).map(x=>{const y=Object.assign({},x);if(y.byId===did){y.byId=0;y.byName='حساب محذوف';}if(y.targetId===did){y.targetId=0;y.targetName='حساب محذوف';}return y;});
 for(const g of (db.groupChats||[]))g.messages=(g.messages||[]).filter(m=>m.from!==did&&m.userId!==did);
 if(db.totpFails)delete db.totpFails[did];
 for(const _k469 of Object.keys(db.pushTokens467||{}))if(db.pushTokens467[_k469].userId===did)delete db.pushTokens467[_k469];if(db.pwFails468)delete db.pwFails468[did];if(db.staffPerms439)delete db.staffPerms439[did];
 for(const e of (db.adminLog||[]))if(e.adminId===did){e.adminId=0;e.adminName='حساب محذوف';}
 /* 4.69 (116): بقايا عند الآخرين والسجلات */
 for(const u of db.users){u.favPeople=(u.favPeople||[]).filter(x=>x!==did);u.dmApproved=(u.dmApproved||[]).filter(x=>x!==did);
  u.mutedChats=(u.mutedChats||[]).filter(x=>x!=='u'+did);if(u.profileViewLog)delete u.profileViewLog[did];
  if(u._friendRej468)u._friendRej468=(u._friendRej468||[]).filter(x=>x!==did&&x.id!==did);}
 for(const m of (db.matchResults||[])){if(m.winnerId===did)m.winnerId=0;m.playerIds=(m.playerIds||[]).map(x=>x===did?0:x);
  m.players=(m.players||[]).map(x=>x===q.user.name?'حساب محذوف':x);}
 for(const ev of (db.adminEvents||[])){if(ev.participants)ev.participants=ev.participants.filter(x=>x!==did&&x.userId!==did);
  if(ev.scores)delete ev.scores[did];if(ev.claims)delete ev.claims[did];if(ev.joined)ev.joined=(ev.joined||[]).filter(x=>x!==did);}
 for(const _k of Object.keys(db.loginFails||{}))if(_k.includes(q.user.username))delete db.loginFails[_k];
 try{secAnonymize471(did,q.user.username,q.user.name);}catch(e){} /* 4.71 (132) */
 db.users=db.users.filter(u=>u.id!==did);for(const t in db.sessions)if(db.sessions[t]===did){delete db.sessions[t];if(db.sessionMeta)delete db.sessionMeta[t];} /* 4.69 (116) */
 if(typeof disconnectSessions417==='function')disconnectSessions417(did,null);
 broadcastRooms();save();r.json({ok:true,retained:'حُذفت بياناتك الشخصية ورسائلك ومنشوراتك. يبقى سجل مالي/أمني مجهّل الهوية (بدون اسمك) للتدقيق ومنع الاحتيال، وقيود هدايا/طلبات مجهّلة.'});});
app.get('/api/users',auth,(q,r)=>{const s=clean(q.query.q,30).toLowerCase();r.json(db.users.filter(u=>u.id!==q.user.id&&((!u.privacy||(u.privacy.showProfile!==false&&!u.privacy.accountPrivate))&&!(u.blocked||[]).includes(q.user.id)&&!(q.user.blocked||[]).includes(u.id))&&(!s||u.name.toLowerCase().includes(s)||u.username.includes(s)||String(u.id)===s)).sort((a,b)=>vipLevel(b)-vipLevel(a)||(b.xp||0)-(a.xp||0)).slice(Math.max(0,+q.query.offset||0),Math.max(0,+q.query.offset||0)+Math.min(100,Math.max(1,+q.query.limit||50))).map(u=>pub(u)));});
app.post('/api/follow',auth,(q,r)=>{if(typeof followRate454==='function'&&!followRate454(q.user.id))return r.status(429).json({error:'متابعات كثيرة بسرعة، انتظر شوي'});const t=byId(+q.body.id);if(!t||t.id===q.user.id)return r.status(400).json({error:'مستخدم غير موجود'});if((t.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(t.id))return r.status(403).json({error:'لا يمكن المتابعة مع الحظر'});
 q.user.following=q.user.following||[];const i=q.user.following.indexOf(t.id);
 if(i<0){const _ff=(t.privacy&&t.privacy.followFrom)||'all';
  if(_ff==='none') /* 4.69 (112/119): خصوصية المتابعة تسري على المدير العام أيضًا */return r.status(403).json({error:'هذا الشخص مقفل المتابعة 🔒'});
  if(_ff==='friends'&&!(t.friends||[]).includes(q.user.id))
   return r.status(403).json({error:'هذا الشخص يقبل المتابعة من الأصدقاء فقط 👥'});}
 if(i>=0)q.user.following.splice(i,1);
 else if(t.privacy&&t.privacy.accountPrivate&&!(t.friends||[]).includes(q.user.id)){
  db.followReqs=db.followReqs||[];
  if(db.followReqs.some(x=>x.from===q.user.id&&x.to===t.id&&x.status==='rejected'&&Date.now()-(x.decidedAt468||x.at)<86400000))
   return r.status(403).json({error:'انرفض طلب متابعتك، تقدر تحاول بعد يوم'});
  let fr=db.followReqs.find(x=>x.from===q.user.id&&x.to===t.id&&x.status==='pending');
  if(!fr){fr={id:'fr'+Date.now()+Math.random().toString(36).slice(2,7),from:q.user.id,fromName:q.user.name,to:t.id,status:'pending',at:Date.now()};db.followReqs.unshift(fr);notify(t.id,q.user.name+' طلب متابعتك 🔒','follow');}
  save();return r.json({following:q.user.following,requested:true});}
 else{q.user.following.push(t.id);if(acctRate468('folownotif:'+q.user.id+':'+t.id,1,3600000))notify(t.id,q.user.name+' تابعك','follow');
  q.user._followTask441=q.user._followTask441||{};const _fk441=new Date().toISOString().slice(0,10)+':'+t.id;
  if(typeof taskBump==='function'&&!q.user._followTask441[_fk441]){q.user._followTask441[_fk441]=1;taskBump(q.user,'follow');taskBump(q.user,'wFollow');}}
 save();r.json({following:q.user.following});});
app.post('/api/block',auth,(q,r)=>{const t=byId(+q.body.id);if(!t||t.id===q.user.id)return r.status(400).json({error:'غير موجود'});
 q.user.blocked=q.user.blocked||[];const i=q.user.blocked.indexOf(t.id);
 if(i>=0)q.user.blocked.splice(i,1);else{q.user.blocked.push(t.id);
  q.user.friends=(q.user.friends||[]).filter(x=>x!==t.id);t.friends=(t.friends||[]).filter(x=>x!==q.user.id);
  q.user.following=(q.user.following||[]).filter(x=>x!==t.id);t.following=(t.following||[]).filter(x=>x!==q.user.id);
  q.user.friendReqIn=(q.user.friendReqIn||[]).filter(x=>x!==t.id);q.user.friendReqOut=(q.user.friendReqOut||[]).filter(x=>x!==t.id);
  t.friendReqIn=(t.friendReqIn||[]).filter(x=>x!==q.user.id);t.friendReqOut=(t.friendReqOut||[]).filter(x=>x!==q.user.id);
  /* 4.69 (114): الحظر يطهر طلبات المتابعة المقبولة وموافقات الخاص والمفضلة والكتم بين الطرفين */
  db.followReqs=(db.followReqs||[]).filter(x=>!((x.from===q.user.id&&x.to===t.id)||(x.from===t.id&&x.to===q.user.id)));
  q.user.dmApproved=(q.user.dmApproved||[]).filter(x=>x!==t.id);t.dmApproved=(t.dmApproved||[]).filter(x=>x!==q.user.id);
  q.user.favPeople=(q.user.favPeople||[]).filter(x=>x!==t.id);t.favPeople=(t.favPeople||[]).filter(x=>x!==q.user.id);
  q.user.mutedChats=(q.user.mutedChats||[]).filter(x=>x!=='u'+t.id);t.mutedChats=(t.mutedChats||[]).filter(x=>x!=='u'+q.user.id);
  if(typeof secLog417==='function')secLog417('user-block',q.user.id,t.id,'حظر مستخدم',q.ip,'info');
  try{for(const rm of rooms)if(rm.ownerId===q.user.id)for(const sid of Object.keys(rm.users||{}))if(rm.users[sid].userId===t.id){const sk=io.sockets.sockets.get(sid);if(sk){sk.emit('kicked','انحظرت من الروم 🚫');leaveRoom(sk);}}}catch(e){} /* 4.80: طرد المحظور فعليًا بتمرير socket العضو */}
 save();r.json({blocked:q.user.blocked});});
app.post('/api/report',auth,(q,r)=>{
 const roomId=clean(q.body.roomId,40)||null;
 let dmMessageId=null,dmText='',roomMessageId=null,roomText='',_dmAbout=null,_roomAbout=null;
 if(q.body.dmMessageId){const _m=db.dms.find(x=>String(x.id)===String(q.body.dmMessageId));
  const _grp=_m&&_m.groupId?(db.groupChats||[]).find(g=>g.id===_m.groupId):null;
  const _party=_m&&(_m.groupId?!!(_grp&&_grp.members.includes(q.user.id)&&groupMsgVisible479(_m,q.user)):(_m.from===q.user.id||_m.to===q.user.id)); /* 4.79: لا إبلاغ عن رسالة لا يراها */
  if(!_m||!_party)return r.status(404).json({error:'الرسالة الخاصة غير موجودة'});
  if(_m.from===q.user.id)return r.status(400).json({error:'ما تقدر تبلّغ عن رسالتك'});
  dmMessageId=_m.id;_dmAbout=_m.from;dmText=clean(_m.text||(_m.sticker?'ملصق '+_m.sticker:_m.image?'صورة':_m.audio?'رسالة صوتية':''),200);}
 if(q.body.roomMessageId){const _rm=rooms.find(x=>x.id===roomId);if(_rm)try{pruneRoomChat456(_rm);}catch(e){}const _m=_rm&&(_rm.chatLog||[]).find(x=>String(x.id)===String(q.body.roomMessageId));
  if(!_m)return r.status(404).json({error:'رسالة الروم غير موجودة'});
  if(!Object.values(_rm.users).some(u=>u.userId===q.user.id)&&_rm.ownerId!==q.user.id&&!q.user.isAdmin)return r.status(403).json({error:'ادخل الروم أول'});
  if(_m.userId===q.user.id)return r.status(400).json({error:'ما تقدر تبلّغ عن رسالتك'});
  roomMessageId=_m.id;_roomAbout=_m.userId||null;roomText=clean(_m.text||(_m.sticker?'ملصق '+_m.sticker:''),200);}
 let about=_dmAbout||_roomAbout||(+q.body.id||null);
 if(roomId&&!rooms.find(x=>x.id===roomId)&&!(db.rooms||[]).find(x=>x.id===roomId))
  return r.status(404).json({error:'الروم غير موجود'});
 if(about&&!byId(about))return r.status(404).json({error:'المستخدم غير موجود'});
 if(about===q.user.id)return r.status(400).json({error:'ما تقدر تبلّغ عن نفسك'});
 if(!about&&!roomId)return r.status(400).json({error:'حدد من تبلّغ عنه أو الروم'});
 const _dup=(db.reports||[]).some(x=>!x.done&&x.from===q.user.id&&
  ((dmMessageId&&String(x.dmMessageId)===String(dmMessageId))||
   (roomMessageId&&String(x.roomMessageId)===String(roomMessageId))||
   (!dmMessageId&&!roomMessageId&&x.about===about&&(x.roomId||null)===roomId)));
 if(_dup)return r.status(400).json({error:'بلّغت عنه أصلًا، الإدارة بتراجعه'});
 if(!reportRate468(q.user))return r.status(429).json({error:'بلاغات كثيرة، انتظر شوي'});
 db.reports.unshift({id:Date.now()+Math.random(),from:q.user.id,fromName:q.user.name,about,roomId,dmMessageId,dmText,roomMessageId,roomText,category:['إساءة','تحرش','سبام','محتوى مخالف','غرفة','أخرى'].includes(q.body.category)?q.body.category:(roomId?'غرفة':'أخرى'),status:'جديد',assignee:null,action:'',reason:clean(q.body.reason,200),at:Date.now(),done:false});trimReports468();
 notifyModerators468('بلاغ جديد يحتاج مراجعة 🚩');save();r.json({ok:true});});
app.post('/api/notifs/read',auth,(q,r)=>{(q.user.notifs||[]).forEach(n=>n.read=true);save();r.json({ok:true});});
app.get('/api/myrooms',auth,(q,r)=>r.json(db.rooms.filter(x=>x.ownerId===q.user.id).map(x=>({id:x.id,name:x.name,private:!!x.passHash}))));

// --- Moyasar payments (store) ---
// Publishable key is sent to the browser form; secret key stays server-only.
const MOY_PK=(process.env.MOYASAR_PUBLISHABLE_KEY||'').trim();
const MOY_SK=(process.env.MOYASAR_SECRET_KEY||'').trim();
const MOY_BASE_RAW=(process.env.MOYASAR_API_BASE||'https://api.moyasar.com').trim().replace(/\/+$/,'');
const MOY_BASE=(()=>{try{const u=new URL(MOY_BASE_RAW);
 if(u.protocol==='https:'&&(u.hostname==='api.moyasar.com'||u.hostname.endsWith('.moyasar.com')))return MOY_BASE_RAW;
 if(u.protocol==='http:'&&['localhost','127.0.0.1','::1'].includes(u.hostname))return MOY_BASE_RAW; // local mock only
}catch(e){}console.error('MOYASAR_API_BASE rejected (must be https Moyasar or localhost): payment disabled');return '';})();
const MOY_TEST=/^pk_test_/.test(MOY_PK)||/^sk_test_/.test(MOY_SK);
/* 4.65 (71): مفاتيح الاختبار لا تعمل إلا بعلم صريح — حتى لا تُشترى عملات ببطاقات تجريبية */
const MOY_ON=!!(MOY_PK&&MOY_SK&&MOY_BASE&&(!MOY_TEST||process.env.MOYASAR_ALLOW_TEST==='1'));
if(MOY_TEST&&MOY_PK&&process.env.MOYASAR_ALLOW_TEST!=='1')console.error('Moyasar test keys present but MOYASAR_ALLOW_TEST!=1: payment disabled');
const PAY_TERMINAL=['failed','expired','refunded','voided','cancelled','canceled'];
const payMethodAr=m=>({'creditcard':'بطاقة ائتمانية','credit-card':'بطاقة ائتمانية','mada':'مدى','applepay':'Apple Pay','apple-pay':'Apple Pay','stcpay':'STC Pay','stc-pay':'STC Pay'}[String(m||'').toLowerCase()]||m||null);
function recordWrongPayment(o,pid,pay,byUser){o.wrongPayments=o.wrongPayments||[];
 if(!o.wrongPayments.some(x=>x.paymentId===pid)){o.wrongPayments.push({paymentId:pid,amount:pay.amount,currency:pay.currency,status:pay.status,at:Date.now()});
  const owner=byId(db.firstAdminId);if(owner&&(!byUser||owner.id!==byUser.id))notify(owner.id,'⚠️ دفعة بمبلغ لا يطابق الطلب '+o.id+' ('+(pay.amount/100)+' '+(pay.currency||'')+') — ما انربطت، راجعها للاسترداد من قائمة الدفعات','payment');
  if(typeof logAdmin==='function')logAdmin(byUser||owner||{name:'moyasar'},'wrong-amount-payment',o.id+' '+pid+' '+(pay.amount/100));save();return true;}return false;}
function recordDuplicatePayment(o,pid,pay,byUser){o.duplicatePayments=o.duplicatePayments||[];
 if(!o.duplicatePayments.some(x=>x.paymentId===pid)){o.duplicatePayments.push({paymentId:pid,amount:pay.amount,currency:pay.currency,status:pay.status,at:Date.now()});
  const owner=byId(db.firstAdminId);if(owner&&(!byUser||owner.id!==byUser.id))notify(owner.id,'⚠️ دفعة مكررة على الطلب '+o.id+' — راجعها للاسترداد من قائمة الدفعات','payment');
  if(typeof logAdmin==='function')logAdmin(byUser||owner||{name:'moyasar'},'duplicate-payment',o.id+' '+pid);save();return true;}return false;}
async function oldBindingReplaceable(o,newPid){ // true if existing binding is terminal non-paid (de-poison)
 if(!o.paymentId||o.paymentId===newPid)return true;
 try{const old=await moyFetchPayment(o.paymentId);
  if(old.status==='paid'||old.status==='captured')return false;
  if(PAY_TERMINAL.includes(old.status)){o.replacedPayments=o.replacedPayments||[];o.replacedPayments.push({paymentId:o.paymentId,status:old.status,at:Date.now()});o.paymentId=null;return true;}
  return false;}catch(e){return false;}}
/* 4.30.0: owner-set coin rate — $10 = 100,000 coins ($1 = 10,000).
   Bigger coin packs carry a small bonus; VIP/diamond packs are scaled to
   the same rate (1 diamond = 10 coins on conversion). Amounts stay stored
   as SAR-halala equivalents (1 USD = 3.75 SAR) for Moyasar. */
const PACKAGES=[
 {id:'coins100',title:'10,000 كوينز',desc:'كوينز للهدايا داخل الرومات',amount:375,currency:'SAR',coins:10000,vip:0,icon:'🪙'},
 {id:'coins550',title:'50,000 كوينز',desc:'كوينز للهدايا داخل الرومات',amount:1875,currency:'SAR',coins:50000,vip:0,icon:'💰'},
 {id:'coins100k',title:'100,000 كوينز',desc:'10 دولار = 100 ألف كوينز',amount:3750,currency:'SAR',coins:100000,vip:0,icon:'💰'},
 {id:'coins250k',title:'262,500 كوينز',desc:'250,000 كوينز + 12,500 كوينز هدية',amount:9375,currency:'SAR',coins:250000,bonusCoins:12500,vip:0,icon:'💎'},
 {id:'coins3000',title:'550,000 كوينز',desc:'500,000 كوينز + 50,000 كوينز هدية',amount:18750,currency:'SAR',coins:500000,bonusCoins:50000,vip:0,icon:'🏆'},
 {id:'vip1',title:'VIP 1 + 10,000 كوينز',desc:'شارة VIP1 لمدة 30 يوم',amount:1125,currency:'SAR',coins:10000,vip:1,durationDays:30,icon:'👑'},
 {id:'vip3',title:'VIP 3 + 20,000 كوينز',desc:'شارة VIP3 لمدة 30 يوم',amount:1875,currency:'SAR',coins:20000,vip:3,durationDays:30,icon:'👑'},
 {id:'vip5',title:'VIP 5 + 40,000 كوينز',desc:'شارة VIP5 ودخولية مميزة لمدة 30 يوم',amount:3000,currency:'SAR',coins:40000,vip:5,durationDays:30,icon:'👑'},
 {id:'vip8',title:'VIP 8 + 150,000 كوينز',desc:'شارة VIP8 ودخولية مميزة لمدة 30 يوم',amount:10125,currency:'SAR',coins:150000,vip:8,durationDays:30,icon:'👑'},
 {id:'vip10',title:'VIP 10 + 350,000 كوينز',desc:'أعلى مستوى VIP لمدة 30 يوم',amount:19875,currency:'SAR',coins:350000,vip:10,durationDays:30,icon:'🏆'},
 {id:'dia10',title:'3,000 ماسة 💎',desc:'ماسات افتراضية تتحول لكوينز (1 = 10 كوينز)',amount:1125,currency:'SAR',coins:0,diamonds:3000,vip:0,icon:'💎'},
 {id:'dia60',title:'12,000 ماسة 💎',desc:'12,000 ماسة + 10,000 كوينز هدية',amount:4875,currency:'SAR',coins:0,bonusCoins:10000,diamonds:12000,vip:0,icon:'💎'},
 {id:'dia150',title:'25,000 ماسة 💎',desc:'25,000 ماسة + 20,000 كوينز هدية',amount:10125,currency:'SAR',coins:0,bonusCoins:20000,diamonds:25000,vip:0,icon:'💠'}
];
/* Package prices are shown in USD ($). The stored amount stays in SAR
   halalas so Moyasar charging/verification is untouched; display and
   owner editing convert at 1 USD = 3.75 SAR. */
const SAR_PER_USD=3.75;
const usdCentsFromSarHalalas=a=>Math.round((+a||0)/SAR_PER_USD);
const sarHalalasFromUsdCents=c=>Math.round((+c||0)*SAR_PER_USD);
function pkgNorm(p){const q=Object.assign({coins:0,diamonds:0,bonusCoins:0,bonusDiamonds:0,vip:0,durationDays:30,currency:'SAR',icon:'🪙',desc:'',hidden:false},p);
 q.totalCoins=(q.coins||0)+(q.bonusCoins||0);q.totalDiamonds=(q.diamonds||0)+(q.bonusDiamonds||0);
 q.priceCurrency='USD';q.sarPerUsd=SAR_PER_USD;q.priceUsdCents=usdCentsFromSarHalalas(q.amount);return q;}
function migratePkgRate430(){try{if(typeof db==='undefined'||db.pkgRate430)return;
  db.packageOverrides=(db.packageOverrides&&typeof db.packageOverrides==='object')?db.packageOverrides:{};
  db.packagePrices=(db.packagePrices&&typeof db.packagePrices==='object')?db.packagePrices:{};
  for(const p of PACKAGES){const ov=db.packageOverrides[p.id];
   if(ov){const keep={};if(ov.deleted)keep.deleted=true;if(ov.hidden)keep.hidden=true;
    if(Object.keys(keep).length)db.packageOverrides[p.id]=keep;else delete db.packageOverrides[p.id];}
   delete db.packagePrices[p.id];}
  db.pkgRate430=true;if(typeof save==='function')save();}catch(e){}}
function packagesList(includeHidden){migratePkgRate430();const prices=(typeof db!=='undefined'&&db.packagePrices)||{};
 const ov=(typeof db!=='undefined'&&db.packageOverrides&&typeof db.packageOverrides==='object')?db.packageOverrides:{};
 const custom=(typeof db!=='undefined'&&Array.isArray(db.customPackages))?db.customPackages:[];
 const base=PACKAGES.filter(p=>includeHidden||!(ov[p.id]&&ov[p.id].deleted)).map(p=>pkgNorm(Object.assign({},p,ov[p.id]||{},prices[p.id]?{amount:prices[p.id]}:{})));
 const extra=custom.filter(p=>p&&p.id&&!PACKAGES.some(b=>b.id===p.id)).map(p=>pkgNorm(Object.assign({},p,prices[p.id]?{amount:prices[p.id]}:{})));
 const all=base.concat(extra);const _now=Date.now();return includeHidden?all:all.filter(p=>!p.hidden&&(!p.offerStartsAt||p.offerStartsAt<=_now)&&(!p.offerEndsAt||p.offerEndsAt>=_now));}
const pkgById=id=>packagesList().find(p=>p.id===id);
const orderPub=o=>({id:o.id,packageId:o.packageId,title:o.title,amount:o.amount,currency:o.currency,priceCurrency:'USD',priceUsdCents:usdCentsFromSarHalalas(o.amount),coins:o.coins,diamonds:o.diamonds||0,bonusCoins:o.bonusCoins||0,bonusDiamonds:o.bonusDiamonds||0,vip:o.vip,durationDays:o.durationDays||30,status:o.status,paymentId:o.paymentId||null,created:o.created,paidAt:o.paidAt||null,refundedAt:o.refundedAt||null,refundId:o.refundId||null,refundReason:o.refundReason||'',payMethod:o.payMethod||null,payMethodAr:payMethodAr(o.payMethod),refundedAmount:o.refundedAmount||0,partialRefund:!!(o.refundedAmount&&o.refundedAmount<o.amount),balanceAfter:(o.balanceAfterCoins!==undefined||o.balanceAfterDiamonds!==undefined)?{coins:o.balanceAfterCoins||0,diamonds:o.balanceAfterDiamonds||0}:null,testMode:MOY_TEST});
app.get('/api/store',auth,(q,r)=>r.json({enabled:MOY_ON,testMode:MOY_TEST,publishableKey:MOY_ON?MOY_PK:null,packages:packagesList(),coins:q.user.coins||0,diamonds:q.user.diamonds||0,vip:vipLevel(q.user),orders:db.orders.filter(o=>o.userId===q.user.id).slice(0,50).map(o=>orderPub(o))}));
app.post('/api/store/order',auth,(q,r)=>{if(idem(q,r))return;
 if(!MOY_ON)return r.status(503).json({error:'الدفع غير مفعّل بعد'});
 const p=pkgById(clean(q.body.packageId,40));
 if(!p)return r.status(400).json({error:'باقة غير موجودة'});
 const _recent=db.orders.find(o=>o.userId===q.user.id&&o.packageId===p.id&&o.status==='pending'&&!o.paymentId&&Date.now()-(o.created||0)<120000);
 if(_recent){const origin2=(q.headers['x-forwarded-proto']?String(q.headers['x-forwarded-proto']).split(',')[0]:q.protocol)+'://'+q.get('host');
  return r.json({order:orderPub(_recent),reused:true,form:{amount:_recent.amount,currency:_recent.currency,description:'ملتقى الأحبة - '+_recent.title+' - '+_recent.id,publishableKey:MOY_PK,callbackUrl:origin2+'/payment-return',metadata:{order_id:_recent.id,package_id:_recent.packageId}}});}
 if(db.orders.filter(o=>o.userId===q.user.id&&o.status==='pending').length>=10)
  return r.status(429).json({error:'عندك طلبات دفع معلّقة كثيرة، أكملها أو انتظر انتهاءها'});
 const o={id:'ord_'+crypto.randomBytes(10).toString('hex'),userId:q.user.id,packageId:p.id,title:p.title,amount:p.amount,currency:p.currency,coins:p.totalCoins!==undefined?p.totalCoins:(p.coins||0)+(p.bonusCoins||0),diamonds:p.totalDiamonds!==undefined?p.totalDiamonds:(p.diamonds||0)+(p.bonusDiamonds||0),bonusCoins:p.bonusCoins||0,bonusDiamonds:p.bonusDiamonds||0,vip:p.vip,durationDays:p.durationDays||30,status:'pending',paymentId:null,created:Date.now(),paidAt:null};
 db.orders.unshift(o);/* orders kept (financial) */save();
 const origin=(q.headers['x-forwarded-proto']?String(q.headers['x-forwarded-proto']).split(',')[0]:q.protocol)+'://'+q.get('host');
 r.json({order:orderPub(o),form:{amount:p.amount,currency:p.currency,description:'ملتقى الأحبة - '+p.title+' - '+o.id,publishableKey:MOY_PK,callbackUrl:origin+'/payment-return',metadata:{order_id:o.id,package_id:p.id}}});
});
app.post('/api/store/attach',auth,async(q,r)=>{
 if(!MOY_ON)return r.status(503).json({error:'الدفع غير مفعّل بعد'});
 const o=db.orders.find(x=>x.id===clean(q.body.orderId,60)&&x.userId===q.user.id);
 const pid=clean(q.body.paymentId,80);
 if(!o||!/^[A-Za-z0-9_-]{6,80}$/.test(pid))return r.status(400).json({error:'طلب غير موجود'});
 if(o.status==='paid'||o.status==='refunded')return r.status(409).json({error:'الطلب مكتمل أصلًا'});
 if(db.orders.some(x=>x.id!==o.id&&x.paymentId===pid))return r.status(409).json({error:'رقم العملية مرتبط بطلب آخر'});
 let pay;try{pay=await moyFetchPayment(pid);}catch(e){return r.status(502).json({error:'تعذر التحقق من رقم العملية'});}
 const md=pay.metadata||{};
 if(String(md.order_id||'')!==o.id||(md.user_id&&String(md.user_id)!==String(q.user.id))||(md.package_id&&String(md.package_id)!==String(o.packageId)))
  return r.status(400).json({error:'رقم العملية لا يخص هذا الطلب'});
 if(pay.amount!==o.amount||pay.currency!==o.currency){recordWrongPayment(o,pid,pay,q.user);
  return r.status(400).json({error:'مبلغ الدفع لا يطابق الباقة — ما انربطت العملية بالطلب، وسُجّلت للمالك'});}
 if(o.paymentId&&o.paymentId!==pid&&!(await oldBindingReplaceable(o,pid))){
  if(pay.status==='paid'||pay.status==='captured')recordDuplicatePayment(o,pid,pay,q.user);
  return r.status(409).json({error:'الطلب مرتبط بعملية جارية/مدفوعة أصلًا — دفعتك مسجلة إن كانت مدفوعة',order:orderPub(o)});}
 if(PAY_TERMINAL.includes(pay.status)){o.lastFailedPaymentId=pid;o.lastFailedStatus=pay.status;save();
  return r.json({ok:true,terminal:true,status:pay.status,order:orderPub(o),note:'عملية منتهية/فاشلة — ما انربطت نهائيًا، تقدر تعيد المحاولة'});}
 o.paymentId=pid;save();
 r.json({ok:true,order:orderPub(o)});
});
async function moyFetchPayment(pid){
 const ctl=new AbortController();const t=setTimeout(()=>ctl.abort(),12000);
 try{
  const res=await fetch(MOY_BASE+'/v1/payments/'+encodeURIComponent(pid),{headers:{Authorization:'Basic '+Buffer.from(MOY_SK+':').toString('base64')},signal:ctl.signal});
  const j=await res.json().catch(()=>null);
  if(!res.ok||!j)throw new Error('moyasar http '+res.status);
  return j;
 }finally{clearTimeout(t);}
}
const verifyingPids=new Set();
app.post('/api/store/verify',auth,async(q,r)=>{
 if(!MOY_ON)return r.status(503).json({error:'الدفع غير مفعّل بعد'});
 const pid=clean(q.body.paymentId||q.body.id,80);
 if(!/^[A-Za-z0-9_-]{6,80}$/.test(pid))return r.status(400).json({error:'رقم عملية غير صحيح'});
 if(verifyingPids.has(pid))return r.status(409).json({error:'التحقق جارٍ، انتظر لحظة',inProgress:true});
 verifyingPids.add(pid);
 try{
 let pay;
 try{pay=await moyFetchPayment(pid);}catch(e){console.error('moyasar verify failed:',e.message);return r.status(502).json({error:'تعذر التحقق من الدفع، حاول مرة ثانية'});}
 const md=pay.metadata||{};
 const o=db.orders.find(x=>x.id===String(md.order_id||''))||db.orders.find(x=>x.paymentId===pid);
 if(!o)return r.status(400).json({error:'طلب الشراء غير موجود'});
 if(o.userId!==q.user.id||(md.user_id&&String(md.user_id)!==String(q.user.id)))return r.status(403).json({error:'هذه العملية ليست لحسابك'});
 if(md.package_id&&String(md.package_id)!==String(o.packageId))return r.status(400).json({error:'بيانات العملية لا تطابق الباقة'});
 const paidLike=pay.status==='paid'||pay.status==='captured';
 if((paidLike||pay.status==='refunded')&&(pay.amount!==o.amount||pay.currency!==o.currency)){
   recordWrongPayment(o,pid,pay,q.user);
   return r.status(400).json({error:'مبلغ الدفع لا يطابق الباقة — ما انربطت، ودفعتك مسجلة للمالك لاستردادها',order:orderPub(o)});}
 // refund / void / partial on an already-paid order
 if(o.status==='paid'&&o.paymentId===pid){
   if(pay.status==='refunded'||pay.status==='voided'||(pay.refunded&&pay.refunded>=o.amount)){
     o.status='refunded';o.refundedAt=Date.now();o.refundedAmount=o.amount;
     o.refundId=pay.refund_reference||o.refundId||null;
     if(!o.refundReason)o.refundReason=clean(pay.description,200)||'استرداد عبر Moyasar';
     applyRefundClawback(o,'moyasar-verify');save();
     return r.json({ok:true,refunded:true,order:orderPub(o),user:pub(q.user,true)});}
   if(pay.refunded&&pay.refunded>0){applyPartialRefund(o,pay.refunded,pay);save();
     return r.json({ok:true,partialRefund:true,refundedAmount:o.refundedAmount,order:orderPub(o),user:pub(q.user,true)});}
   return r.json({ok:true,already:true,order:orderPub(o),user:pub(q.user,true)});}
 if(o.status==='paid'||o.status==='refunded'){
   if(o.paymentId===pid)return r.json({ok:true,already:true,refunded:o.status==='refunded',order:orderPub(o),user:pub(q.user,true)});
   if(paidLike){recordDuplicatePayment(o,pid,pay,q.user);
     return r.status(409).json({error:'هذا الطلب مدفوع أصلًا، ودفعتك الثانية مسجلة — تواصل مع الدعم لاستردادها',order:orderPub(o)});}
   return r.json({ok:true,already:true,refunded:o.status==='refunded',order:orderPub(o),user:pub(q.user,true)});}
 if(o.paymentId&&o.paymentId!==pid&&!(await oldBindingReplaceable(o,pid))){
   if(paidLike){recordDuplicatePayment(o,pid,pay,q.user);
     return r.status(409).json({error:'هذا الطلب مرتبط بعملية مدفوعة/جارية — دفعتك مسجلة للمالك لاستردادها',order:orderPub(o)});}
   return r.status(402).json({error:'الدفع لم يكتمل ('+pay.status+') — ما انضافت عملات',order:orderPub(o)});}
 if(pay.status==='refunded'||pay.status==='voided'){
   o.lastFailedPaymentId=pid;o.lastFailedStatus=pay.status;
   if(o.paymentId===pid)o.paymentId=null;
   o.refundId=pay.refund_reference||o.refundId||null;save();
   return r.json({ok:true,refunded:true,order:orderPub(o),user:pub(q.user,true)});}
 if(!paidLike){
   if(PAY_TERMINAL.includes(pay.status)){o.lastFailedPaymentId=pid;o.lastFailedStatus=pay.status;if(o.paymentId===pid)o.paymentId=null;save();
     return r.json({ok:true,terminal:true,status:pay.status,order:orderPub(o),user:pub(q.user,true)});}
   o.paymentId=pid;save();
   return r.status(402).json({error:'الدفع لم يكتمل ('+pay.status+') — ما انضافت عملات، تقدر تعيد المحاولة',order:orderPub(o)});}
 o.paymentId=pid;
 o.payMethod=pay.source&&pay.source.type?String(pay.source.type):(o.payMethod||null);
 grantPaidOrder(o,pid,pay);
 if(pay.refunded&&pay.refunded>0&&pay.refunded<o.amount)applyPartialRefund(o,pay.refunded,pay);
 save();
 r.json({ok:true,order:orderPub(o),user:pub(q.user,true)});
 }finally{verifyingPids.delete(pid);}
});
app.post('/api/store/order/cancel',auth,async(q,r)=>{if(idem(q,r))return;
 const o=db.orders.find(x=>x.id===clean(q.body.orderId,60)&&x.userId===q.user.id);
 if(!o)return r.status(404).json({error:'الطلب غير موجود'});
 if(o.status==='paid'||o.status==='refunded'||o.grantedAt)return r.status(409).json({error:'طلب مكتمل ما ينلغي'});
 if(o.status==='cancelled')return r.json({ok:true,already:true,order:orderPub(o)});
 if(MOY_ON&&o.paymentId){try{const pay=await moyFetchPayment(o.paymentId);
   if(pay.status==='paid'||pay.status==='captured'){await settleOrderFromMoyasar(o);
     return r.status(409).json({error:'الدفع اكتمل أصلًا — انضافت الباقة',order:orderPub(o)});}
  }catch(e){return r.status(502).json({error:'تعذر التحقق من حالة الدفع قبل الإلغاء، حاول مرة ثانية'});}}
 if(o.status==='paid'||o.status==='refunded'||o.grantedAt)return r.status(409).json({error:'الدفع اكتمل أثناء الإلغاء — ما انلغى الطلب',order:orderPub(o)}); /* 4.63: إعادة فحص بعد الانتظار */
 o.status='cancelled';o.cancelledAt=Date.now();save();
 r.json({ok:true,order:orderPub(o),note:'انلغي الطلب المعلّق. لو اكتمل دفع مرتبط به لاحقًا تُضاف الباقة أو يُراجع للاسترداد.'});});
app.get('/api/store/orders',auth,(q,r)=>r.json(db.orders.filter(o=>o.userId===q.user.id).slice(0,50).map(o=>orderPub(o))));

// --- Gifts & member support (coins, server-side balances) ---
const GIFTS=[
 {id:'rose',icon:'🌹',title:'وردة',cost:0},
 {id:'heart',icon:'❤️',title:'قلب',cost:0},
 {id:'clap',icon:'👏',title:'تصفيق',cost:0},
 {id:'cake',icon:'🎂',title:'كيكة',cost:20},
 {id:'fire',icon:'🔥',title:'نار',cost:10},
 {id:'diamond',icon:'💎',title:'ألماسة',cost:50},
 {id:'crown',icon:'👑',title:'تاج',cost:100},
 {id:'rocket',icon:'🚀',title:'صاروخ',cost:200},
 {id:'trophy',icon:'🏆',title:'كأس ذهبي',cost:500}
];
const giftById=id=>allGifts().find(g=>g.id===id);
const _giftHits=new Map();
function giftRateOk(userId,kind){const now=Date.now();const lim=kind==='free'?20:kind==='group'?10:30;
 const key=userId+':'+kind;const a=(_giftHits.get(key)||[]).filter(x=>now-x<60000);
 if(a.length>=lim)return false;a.push(now);_giftHits.set(key,a);return true;}
function transferCoins(from,to,amount,rec){
 if(rec&&rec.roomId&&!rec.roomName){const _rm481=rooms.find(x=>x.id===rec.roomId);if(_rm481)rec.roomName=_rm481.name;} /* 4.81 (7): اسم الغرفة لقطة وقت الهدية */
 // 4.38.0: synchronous check+debit once; recipient gets earnings % (pending),
 // platform keeps commission; purchased/free buckets debited free-first.
 if(amount>0){
  if((from.coins||0)<amount)return false;
  finReconcile438(from);finReconcile438(to);
  finReconcile438(from);from.coins-=amount;const _split441=finDebit438(from,amount);
  const _earn=finEarn438(from,to,amount,rec,_split441.eligible);
  rec.earnCoins=_earn.earn;rec.platformCoins=_earn.commission;rec.earnRatePct=_earn.rate;
  rec.earnBase441=_earn.base;rec.earnId441=_earn.id;rec.freeCoins441=_split441.free-_split441.granted;
 }
 db.gifts.unshift(rec);db.gifts=db.gifts.slice(0,100000);
 db.balanceLog=db.balanceLog||[];
 const _kind=rec.type==='support'?'support':'gift';
 const _opId='op_'+crypto.randomBytes(8).toString('hex');rec.opId=_opId;
 balLog439({id:_opId+'-in',userId:to.id,kind:_kind+'-received',title:rec.title,giftId:rec.giftId,coinsDelta:0,earnDelta:rec.earnCoins||0,platformDelta:rec.platformCoins||0,diamondsDelta:0,amount,currency:'coins',coins:to.coins||0,diamonds:to.diamonds||0,at:rec.at||Date.now(),by:from.name,otherId:from.id,otherName:from.name});
 balLog439({id:_opId+'-out',userId:from.id,kind:_kind+'-sent',title:rec.title,giftId:rec.giftId,coinsDelta:-amount,diamondsDelta:0,amount,currency:'coins',coins:from.coins||0,diamonds:from.diamonds||0,at:rec.at||Date.now(),by:'self',otherId:to.id,otherName:to.name});
 if(rec.type==='gift'&&typeof taskBump==='function'&&rec.cost>0)taskBump(from,'gift');if(typeof eventActivity==='function')eventActivity(from.id,rec.type==='gift'?5:10);save();
 return true;
}
function emitGiftEvent(rec,roomId){
 const _g=(typeof giftById==='function')?giftById(rec.giftId):null;const payload={fromName:rec.fromName,toName:rec.toName,icon:rec.icon,title:rec.title,cost:rec.cost,qty:rec.qty||1,total:rec.cost,type:rec.type,at:rec.at,animated:!!(_g&&_g.animated),effect:(_g&&_g.effect)||rec.effect||'',rarity:(_g&&_g.rarity)||rec.rarity||'',image:(_g&&_g.image)||rec.image||'',giftId:rec.giftId}; /* 4.81 (13/14) */
 if(roomId&&rooms.some(r=>r.id===roomId))io.to(roomId).emit(rec.type==='support'?'support':'gift',payload);
 for(const sk of io.sockets.sockets.values())if(sk.data.userId===rec.toId){sk.emit('giftReceived',payload);sk.emit('giftEffect',payload);}
}
app.get('/api/gifts',auth,(q,r)=>r.json({
 gifts:allGifts(),coins:q.user.coins||0,
 sent:db.gifts.filter(g=>g.fromId===q.user.id&&g.type==='gift').slice(0,200),
 received:db.gifts.filter(g=>g.toId===q.user.id&&g.type==='gift').slice(0,200),
 supportSent:db.gifts.filter(g=>g.fromId===q.user.id&&g.type==='support').slice(0,50),
 supportReceived:db.gifts.filter(g=>g.toId===q.user.id&&g.type==='support').slice(0,50)
}));
app.post('/api/gifts/send',auth,(q,r)=>{
 if(idem(q,r))return;
 const to=byId(+q.body.toId),g=giftById(clean(q.body.giftId,30));if(q.body.qty!==undefined&&(!Number.isInteger(+q.body.qty)||+q.body.qty<1||+q.body.qty>99))return r.status(400).json({error:'كمية الهدية عدد صحيح من 1 إلى 99'});const qty436=Math.max(1,Math.min(99,Math.floor(+q.body.qty||1)));
 if(to&&((to.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(to.id)))return r.status(403).json({error:'لا يمكن الإرسال مع الحظر'});
 if(g&&g.cost>0&&!checkWalletPin(q))return r.status(403).json({error:'رمز PIN للمحفظة مطلوب أو غلط'});
 if(!to||to.id===q.user.id)return r.status(400).json({error:'اختر عضو ثاني'});
 if(!g)return r.status(400).json({error:'هدية غير موجودة'});
 if(g.minLevel&&levelOf(q.user)<g.minLevel)return r.status(403).json({error:'هذه الهدية تحتاج مستوى '+g.minLevel+' — مستواك '+levelOf(q.user)});if(g.minVip&&vipLevel(q.user)<g.minVip)return r.status(403).json({error:'هذه الهدية لأعضاء VIP'+g.minVip+' فأعلى 👑'});
 if(g.cat==='group')return r.status(400).json({error:'هدية جماعية — أرسلها من زر الهدية الجماعية داخل الروم'});
 if(g.roomOnly&&!rooms.some(x=>x.id===clean(q.body.roomId,40)))return r.status(400).json({error:'هدية خاصة بالغرف — أرسلها من داخل غرفة حقيقية'});
 if(!giftRateOk(q.user.id,g.cost>0?'paid':'free'))return r.status(429).json({error:'هدايا كثيرة بسرعة، انتظر شوي'});
 if((q.user.coins||0)<g.cost*qty436)return r.status(402).json({error:'رصيدك ما يكفي، اشحن كوينز من المتجر'});
 const _gr=clean(q.body.roomId,40)?rooms.find(x=>x.id===clean(q.body.roomId,40)):null;if(_gr&&(!Object.values(_gr.users).some(u=>u.userId===q.user.id)||!Object.values(_gr.users).some(u=>u.userId===to.id)))return r.status(403).json({error:'لازم تكون أنت والمستلم داخل الروم لإرسال هدية الروم'});if(_gr&&_gr.giftsEnabled===false&&!canOwner(_gr,q.user.id)) /* 4.86 */return r.status(403).json({error:'صاحب الروم موقّف الهدايا حاليًا 🎁'});const rec={id:'gift_'+crypto.randomBytes(8).toString('hex'),type:'gift',fromId:q.user.id,fromName:q.user.name,toId:to.id,toName:to.name,giftId:g.id,icon:g.icon,title:g.title+(qty436>1?' ×'+qty436:''),qty:qty436,cost:g.cost*qty436,animated:!!g.animated,image:g.image||'',at:Date.now(),roomId:clean(q.body.roomId,40)};
 if(!transferCoins(q.user,to,g.cost*qty436,rec))return r.status(402).json({error:'رصيدك ما يكفي'});
 addXp(q.user,g.cost>0?10:2);notify(to.id,q.user.name+' أرسل لك هدية '+g.icon+' '+g.title+(g.cost?' ('+g.cost+' كوينز)':''),'gift');
 emitGiftEvent(rec,(rooms.find(x=>x.id===clean(q.body.roomId,40)&&Object.values(x.users).some(u=>u.userId===q.user.id))?clean(q.body.roomId,40):''));if(_gr)sync(_gr);
 r.json({ok:true,coins:q.user.coins||0,gift:rec});
});
app.post('/api/support/send',auth,(q,r)=>{
 if(idem(q,r))return;
 const to=byId(+q.body.toId),amount=Number(q.body.amount);if(!Number.isInteger(amount))return r.status(400).json({error:'مبلغ الدعم عدد صحيح — الكسور مرفوضة، ما انقصّ شي'});
 if(to&&((to.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(to.id)))return r.status(403).json({error:'لا يمكن الإرسال مع الحظر'});
 if(amount>=1&&!checkWalletPin(q))return r.status(403).json({error:'رمز PIN للمحفظة مطلوب أو غلط'});
 if(!to||to.id===q.user.id)return r.status(400).json({error:'اختر عضو ثاني'});
 if(!giftRateOk(q.user.id,'paid'))return r.status(429).json({error:'عمليات كثيرة بسرعة، انتظر شوي'});
 if(!(amount>=1&&amount<=100000))return r.status(400).json({error:'اكتب مبلغ دعم صحيح'});
 if((q.user.coins||0)<amount)return r.status(402).json({error:'رصيدك ما يكفي، اشحن كوينز من المتجر'});
 const _sr=clean(q.body.roomId,40)?rooms.find(x=>x.id===clean(q.body.roomId,40)):null;
 if(clean(q.body.roomId,40)&&(!_sr||!Object.values(_sr.users).some(u=>u.userId===q.user.id)||!Object.values(_sr.users).some(u=>u.userId===to.id)))
  return r.status(403).json({error:'لازم تكون أنت والمستلم داخل الروم لدعم داخل الروم'});
 const rec={id:'gift_'+crypto.randomBytes(8).toString('hex'),type:'support',fromId:q.user.id,fromName:q.user.name,toId:to.id,toName:to.name,giftId:'support',icon:'💎',title:'دعم',cost:amount,at:Date.now(),roomId:clean(q.body.roomId,40)};
 if(!transferCoins(q.user,to,amount,rec))return r.status(402).json({error:'رصيدك ما يكفي'});
 addXp(q.user,Math.min(50,Math.floor(amount/10)));notify(to.id,q.user.name+' دعمك بـ '+amount+' كوينز 💎','support');
 emitGiftEvent(rec,(rooms.find(x=>x.id===clean(q.body.roomId,40)&&Object.values(x.users).some(u=>u.userId===q.user.id))?clean(q.body.roomId,40):''));
 r.json({ok:true,coins:q.user.coins||0,support:rec});
});


const admin=(q,r,n)=>{if(!q.user.isAdmin)return r.status(403).json({error:'للمشرف فقط'});n();};
// Owner = first admin only (db.firstAdminId). Ordinary admins/staff cannot grant/revoke items, VIP, currency, host badge, or manage shop/entrances.
const isOwnerUser=u=>!!(u&&db.firstAdminId&&u.id===db.firstAdminId);
const ownerOnly=(q,r,n)=>{if(!isOwnerUser(q.user))return r.status(403).json({error:'هذه صلاحية المالك فقط (المدير الأول)'});n();};
/* 4.69 (118-120): نظام صلاحيات مركزي خادمي — مالك/مدير عام/مشرف إدارة.
   المالك وحده: المال والمنح والصلاحيات والنسخ والإعدادات الحساسة (ownerOnly).
   المدير العام: إشراف وإدارة عامة بلا مال/صلاحيات/بيانات خاصة (نص البلاغات للمالك).
   مشرف الإدارة: فقط ما مُنح صراحة (moderation/reports/support/finance-view قراءة). */
const ROLE_PERMS_469={owner:['*'],generalAdmin:['moderation','reports','support','suspend','announce','events','families','games','app-settings-lite'],
 staffModerator:['moderation','reports'],staffSupport:['support'],staffViewer:['view']};
function roleOf469(u){if(!u)return 'guest';if(isOwnerUser(u))return 'owner';if(u.isAdmin)return 'generalAdmin';
 const r=(db.staffRoles||{})[u.id];if(r==='moderator')return 'staffModerator';if(r==='support')return 'staffSupport';if(r==='viewer')return 'staffViewer';
 return ((db.staffPerms439||{})[u.id]||[]).length?'staff':'user';}
function rolePerms469(u){const role=roleOf469(u);const base=(ROLE_PERMS_469[role]||[]).slice();
 for(const x of ((db.staffPerms439||{})[u&&u.id]||[]))if(!base.includes(x))base.push(x);return base;}
const staffHas441=(u,perm)=>{ensureExt();if(!u)return false;if(isOwnerUser(u))return true;if((db.staffRoles||{})[u.id]==='viewer'&&!u.isAdmin)return false; /* 4.69: viewer عرض فقط مهما مُنح */
 if(u.isAdmin)return ['moderation','reports','support'].includes(perm); /* 4.69: المدير العام لا يرث finance-view ولا كل صلاحية */
 const _p=(db.staffPerms439&&db.staffPerms439[u.id])||[];
 return !!((perm==='moderation'&&db.staffRoles&&db.staffRoles[u.id]==='moderator')||(perm==='support'&&db.staffRoles&&db.staffRoles[u.id]==='support')||_p.includes(perm));};
const moderatorOrAdmin=(q,r,n)=>{if(staffHas441(q.user,'moderation')||staffHas441(q.user,'reports'))return n();return r.status(403).json({error:'للمشرفين فقط'});};
const moderationOnly441=(q,r,n)=>{if(staffHas441(q.user,'moderation'))return n();return r.status(403).json({error:'صلاحية الإشراف فقط'});};
function legacyGrantLog(q,t,type,detail,action){try{const reason=clean(q.body&&q.body.reason,200)||'إجراء إداري (مسار قديم)';
 if(typeof grantLogAdd==='function')grantLogAdd(q,t,action||(/سحب|انشال|تخفيض|refund|revoke|VIP0(?!\d)/.test(detail+' '+type)?'revoke':'grant'),type,detail,reason);
 else if(typeof logAdmin==='function')logAdmin(q.user,'legacy-'+type,t.username+' '+detail+' | '+reason);}catch(e){}}
app.get('/api/admin',auth,admin,(q,r)=>r.json({stats:{users:db.users.length,rooms:rooms.length,reports:db.reports.filter(x=>!x.done).length,online:[...io.sockets.sockets.values()].filter(s=>s.data.userId).length},users:db.users.map(u=>pub(u)),reports:db.reports.slice(0,50).map(x=>isOwnerUser(q.user)?x:Object.assign({},x,{dmText:x.dmText?'[مخفي — للمالك]':x.dmText,dmMessageId:undefined,roomText:x.roomText?'[مخفي — للمالك]':x.roomText,roomMessageId:undefined})),rooms:roomList(q.user),orders:isOwnerUser(q.user)?db.orders.slice(0,100).map(o=>Object.assign(orderPub(o),{userId:o.userId,userName:(byId(o.userId)||{}).name||'محذوف',username:(byId(o.userId)||{}).username||''})):[]}));
app.post('/api/admin/delete-user',auth,ownerOnly,(q,r)=>{const t=byId(+q.body.id);if(!t)return r.status(400).json({error:'غير موجود'});if(t.id===db.firstAdminId||t.isAdmin)return r.status(403).json({error:'حساب المدير محمي ولا يُحذف'});db.users=db.users.filter(u=>u.id!==t.id);for(const k in db.sessions)if(db.sessions[k]===t.id){delete db.sessions[k];if(db.sessionMeta)delete db.sessionMeta[k];}if(typeof disconnectSessions417==='function')disconnectSessions417(t.id,null);for(const g of db.gifts||[]){if(g.fromId===t.id){g.fromId=0;g.fromName='حساب محذوف';}if(g.toId===t.id){g.toId=0;g.toName='حساب محذوف';}}for(const o of db.orders||[])if(o.userId===t.id){o.userId=0;o.userName='حساب محذوف';}for(const w of (db.withdrawals438||[]))if(w.userId===t.id){w.userId=0;w.deletedUser=true;w.beneficiary='حساب محذوف';w.beneficiaryName='حساب محذوف';w.account='';w.accountEnc='';w.accountRef='';w.transferRef='';w.method='';}for(const x of (db.manualTopupRequests||[]))if(x.userId===t.id){x.userId=0;x.deletedUser=true;x.reference='';}db.balanceLog=(db.balanceLog||[]).map(x=>x.userId===t.id?Object.assign({},x,{userId:0,by:'حساب محذوف',otherName:x.otherName?'حساب محذوف':x.otherName,reason:''}):x); /* 4.64 */ if(typeof ledgerArchiveAnonymize481==='function')ledgerArchiveAnonymize481(t.id);if(typeof rehashBalanceLog470==='function')rehashBalanceLog470(q.user.id); /* 4.70 (130) */for(const x of db.reports||[]){if(x.about===t.id){x.about=0;x.dmText='';}if(x.from===t.id){x.from=0;x.fromName='حساب محذوف';}}try{const _rmIds=new Set(db.rooms.filter(x=>x.ownerId===t.id&&!x.fixed).map(x=>x.id));for(const rm of rooms.filter(x=>_rmIds.has(x.id)&&!x.fixed)){io.to(rm.id).emit('kicked','حُذف حساب صاحب الروم');for(const sid of Object.keys(rm.users||{})){const sk=io.sockets.sockets.get(sid);if(sk)leaveRoom(sk);}}rooms=rooms.filter(x=>!_rmIds.has(x.id)||x.fixed);db.rooms=db.rooms.filter(x=>!_rmIds.has(x.id));if(db.roomChat)for(const id of _rmIds)delete db.roomChat[id];for(const u of db.users){if(Array.isArray(u.favRooms))u.favRooms=u.favRooms.filter(id=>!_rmIds.has(id));if(Array.isArray(u.visitedRooms))u.visitedRooms=u.visitedRooms.filter(id=>!_rmIds.has(id));}}catch(e){}try{secAnonymize471(t.id,t.username,t.name);}catch(e){} /* 4.71 (132): حذف المالك يجهّل السجل كالحذف الذاتي */logAdmin(q.user,'delete-user','حساب محذوف');save();broadcastRooms();r.json({ok:true});});
app.post('/api/admin/set-vip',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;const t=byId(+q.body.id);if(!t)return r.status(400).json({error:'مستخدم غير موجود'});
 const v=t.isAdmin?10:Math.max(0,Math.min(10,Math.floor(+q.body.vip||0)));t.vip=v;t.vipExpiresAt=null;if(typeof syncVipItems==='function')syncVipItems(t);else if(v>0&&typeof grantAccessItems==='function')grantAccessItems(t);legacyGrantLog(q,t,'vip','VIP'+v+' (set-vip)');save();
 for(const sk of io.sockets.sockets.values())if(sk.data.userId===t.id){sk.data.vip=v;sk.emit('vipUpdated',{vip:v});
  const rm=rooms.find(x=>x.id===sk.data.roomId);if(rm&&rm.users[sk.id]){rm.users[sk.id].vip=v;sync(rm);}}
 notify(t.id,v>0?('صار عندك 👑 VIP'+v):'انشالت عنك شارة VIP','vip');
 r.json({ok:true,user:pub(t)});});
app.post('/api/admin/report-done',auth,moderatorOrAdmin,(q,r)=>{const x=db.reports.find(v=>v.id===+q.body.id);if(!x)return r.status(404).json({error:'البلاغ غير موجود'});if(x&&(x.about===q.user.id||x.from===q.user.id)&&!isOwnerUser(q.user))return r.status(403).json({error:'ما تقدر تراجع بلاغًا يخصك'});if(x){x.done=true;logAdmin(q.user,'report-done',String(x.id));}save();r.json({ok:true});});
app.post('/api/admin/prune-ownerless-rooms',auth,ownerOnly,(q,r)=>{const removed=pruneOrphanRooms431();if(removed.length){logAdmin(q.user,'prune-ownerless-rooms',removed.map(x=>x.name).join(', '));save();broadcastRooms();}r.json({ok:true,removed:removed.length,rooms:removed});});
app.post('/api/admin/delete-room',auth,ownerOnly,(q,r)=>{const i=rooms.findIndex(x=>x.id===q.body.id&&!x.fixed);if(i>=0){const rm=rooms[i];io.to(rm.id).emit('kicked','أغلق المشرف الروم');for(const sid of Object.keys(rm.users)){const sk=io.sockets.sockets.get(sid);if(sk)leaveRoom(sk);}rooms.splice(i,1);db.rooms=db.rooms.filter(x=>x.id!==q.body.id);logAdmin(q.user,'delete-room',rm.name);save();broadcastRooms();}r.json({ok:true});});

// ===== Full-spec extension (added 22 Dec 2026) =====
// Catalogs, friends, wallet, rankings, games, admin, safety. No feature removed.
const CATEGORIES=['عام','سوالف','ألعاب','مسابقات','ثقافة','شعر وأدب','تقنية','رياضة','عائلي','18+'];
const BG_CATALOG=[
 {id:'purple',name:'بنفسجي ليلي',type:'night',css:'linear-gradient(180deg,#2a1454,#170b33)'},
 {id:'blue',name:'أزرق',type:'color',css:'linear-gradient(180deg,#0c2d57,#041a33)'},
 {id:'green',name:'أخضر',type:'color',css:'linear-gradient(180deg,#064e3b,#022c22)'},
 {id:'sunset',name:'غروب',type:'color',css:'linear-gradient(180deg,#7c2d12,#db2777)'},
 {id:'black',name:'أسود فاخر',type:'luxury',css:'linear-gradient(180deg,#111,#000)'},
 {id:'gold',name:'ذهبي فاخر',type:'luxury',css:'linear-gradient(180deg,#713f12,#271a02)'},
 {id:'aurora',name:'شفق متحرك',type:'animated',css:'linear-gradient(135deg,#0f2027,#2c5364,#7c3aed,#db2777)'},
 {id:'stars',name:'نجوم الليل',type:'night',css:'radial-gradient(circle at 20% 20%,#334155,#020617 70%)'},
 {id:'ramadan',name:'رمضاني موسمي',type:'seasonal',css:'linear-gradient(180deg,#052e2b,#0f766e,#b45309)'},
 {id:'eid',name:'عيد موسمي',type:'seasonal',css:'linear-gradient(180deg,#581c87,#db2777,#f59e0b)'},
 {id:'royal',name:'ملكي فاخر',type:'luxury',css:'linear-gradient(180deg,#1e1b4b,#6d28d9,#b8860b)'},
 {id:'ocean',name:'محيط متحرك',type:'animated',css:'linear-gradient(135deg,#082f49,#0369a1,#06b6d4,#164e63)'}];
const FRAMES=[{id:'none',name:'بدون إطار',css:'none'},{id:'gold',name:'ذهبي',css:'0 0 0 3px #f5c518'},{id:'diamond',name:'ألماسي',css:'0 0 0 3px #67e8f9,0 0 14px #22d3ee'},{id:'fire',name:'ناري',css:'0 0 0 3px #f97316,0 0 14px #ef4444'},{id:'royal',name:'ملكي',css:'0 0 0 3px #a855f7,0 0 14px #7c3aed'},{id:'rose',name:'وردي',css:'0 0 0 3px #f472b6'}];
const BADGE_DEFS=[{id:'first',name:'أول خطوة',icon:'🌱',xp:10},{id:'social',name:'اجتماعي',icon:'🤝',xp:100},{id:'star',name:'نجم الرومات',icon:'⭐',xp:500},{id:'legend',name:'أسطورة',icon:'🏆',xp:2000},{id:'giver',name:'كريم',icon:'🎁',gifts:10},{id:'supporter',name:'داعم',icon:'💎',support:500}];
const GIFT_CATS={rose:'simple',heart:'simple',clap:'simple',cake:'medium',fire:'medium',diamond:'premium',crown:'premium',rocket:'animated',trophy:'premium'};
const GIFT_RARITY450=['daily','normal','premium','rare','legendary','vip','occasion'];
function giftRarity450(g){if(g.rarity&&GIFT_RARITY450.includes(g.rarity))return g.rarity;
 return {daily:'daily',simple:'normal',medium:'normal',premium:'premium',animated:'premium',rare:'rare',legendary:'legendary',vip:'vip',seasonal:'occasion',group:'normal',room:'premium'}[g.cat]||'normal';}
function allGifts(inclDisabled450){const base=GIFTS.map(g=>Object.assign({cat:GIFT_CATS[g.id]||'simple',animated:g.id==='rocket'},g));
 const custom=(db.customGifts||[]).filter(g=>!g.deleted).map(g=>({id:g.id,icon:g.icon,title:g.title,cost:g.cost,cat:g.cat||'premium',animated:!!g.animated,image:g.image||'',custom:true,minLevel:g.minLevel||0,minVip:g.minVip||0,effect:g.effect||'',enabled:g.enabled!==false,roomOnly:g.cat==='room',rarity:g.rarity||'',featured:!!g.featured,sortOrder:g.sortOrder}));
 // 4.50.0: فئات الأمر — اليومية/الأسطورية/VIP/المناسبات بهدايا حقيقية
 base.push({id:'daily-sun',icon:'☀️',title:'شمس اليوم',cost:0,cat:'daily',animated:true,effect:'glow'});
 base.push({id:'daily-coffee',icon:'☕',title:'قهوة صباحية',cost:5,cat:'daily'});
 base.push({id:'daily-flower',icon:'🌸',title:'زهرة اليوم',cost:10,cat:'daily',animated:true});
 base.push({id:'moon',icon:'🌙',title:'هلال موسمي',cost:30,cat:'seasonal',animated:true,occasion:'رمضان والعيد',effect:'glow'});
 base.push({id:'occ-balloon',icon:'🎈',title:'بالون مناسبات',cost:25,cat:'seasonal',animated:true});
 base.push({id:'occ-bouquet',icon:'💐',title:'باقة مناسبات',cost:40,cat:'seasonal'});
 base.push({id:'party',icon:'🎉',title:'احتفال جماعي',cost:15,cat:'group',animated:true});
 base.push({id:'rare-star',icon:'🌟',title:'نجمة نادرة',cost:1000,cat:'rare',animated:true,minLevel:5,effect:'burst'});
 base.push({id:'rare-gem',icon:'🔮',title:'جوهرة نادرة',cost:2500,cat:'rare',animated:true,minLevel:10,effect:'burst'});
 base.push({id:'legend-dragon',icon:'🐉',title:'تنين أسطوري',cost:5000,cat:'legendary',animated:true,minLevel:15,effect:'burst',featured:true});
 base.push({id:'legend-castle',icon:'🏯',title:'قلعة أسطورية',cost:10000,cat:'legendary',animated:true,minLevel:20,effect:'burst'});
 base.push({id:'vip-scepter',icon:'🪄',title:'صولجان VIP',cost:1000,cat:'vip',animated:true,minVip:1,effect:'glow',featured:true});
 base.push({id:'vip-throne',icon:'💺',title:'عرش VIP',cost:3000,cat:'vip',animated:true,minVip:3,effect:'burst'});
 base.push({id:'room-crown',icon:'🏰',title:'تاج الغرفة',cost:300,cat:'room',animated:true,minLevel:3,effect:'room',roomOnly:true});
 base.push({id:'room-banner',icon:'🎌',title:'راية الغرفة',cost:150,cat:'room',animated:true,minLevel:3,effect:'room',roomOnly:true});
 const _ov=db.giftOverrides||{};
 let list=base.concat(custom).map((g,i)=>{
  const o=_ov[g.id]||{};
  const m=Object.assign({minLevel:0,minVip:0,effect:'',image:'',featured:false},g);
  if(o.cost!==undefined)m.cost=o.cost;
  if(o.title)m.title=o.title;
  if(o.icon)m.icon=o.icon;
  if(o.image!==undefined)m.image=o.image;
  if(o.cat)m.cat=o.cat;
  if(o.rarity)m.rarity=o.rarity;
  if(o.minLevel!==undefined)m.minLevel=o.minLevel;
  if(o.minVip!==undefined)m.minVip=o.minVip;
  if(o.effect)m.effect=o.effect;
  if(o.featured!==undefined)m.featured=!!o.featured;
  if(o.animated!==undefined)m.animated=!!o.animated;
  m.hidden=!!o.hidden;m.enabled=!(g.enabled===false||o.hidden||o.enabled===false);
  m.roomOnly=m.cat==='room';
  m.rarity=giftRarity450(m);
  m.sortOrder=(o.sortOrder!==undefined?o.sortOrder:(g.sortOrder!==undefined&&g.sortOrder!==null?g.sortOrder:(i+1)*10));
  return m;});
 if(!inclDisabled450)list=list.filter(g=>g.enabled!==false);
 return list.sort((a,b)=>(a.sortOrder-b.sortOrder)||((b.featured?1:0)-(a.featured?1:0)));}
function levelOf(u){const d=(db.levelCfg439&&db.levelCfg439.xpDivisor)||100;return Math.floor(Math.sqrt(Math.max(0,u.xp||0)/d))+1;}
function refreshBadges(u){u.badges=u.badges||[];const sent=db.gifts.filter(g=>g.fromId===u.id&&g.type==='gift'&&g.status!=='reversed').length;
 const sup=db.gifts.filter(g=>g.fromId===u.id&&g.type==='support'&&g.status!=='reversed').reduce((a,g)=>a+(g.cost||0),0);
 for(const b of BADGE_DEFS){const ok=(b.xp&&(u.xp||0)>=b.xp)||(b.gifts&&sent>=b.gifts)||(b.support&&sup>=b.support);
  if(ok&&!u.badges.includes(b.id)){u.badges.push(b.id);u.badgeLog=u.badgeLog||[];u.badgeLog.unshift({id:b.id,name:b.name,icon:b.icon,at:Date.now()});notify(u.id,'حصلت على شارة '+b.icon+' '+b.name,'badge');}}}
function addXp(u,amt){if(!u||!Number.isFinite(amt)||amt<=0)return;amt=Math.min(100,Math.floor(amt));const _day463=new Date().toISOString().slice(0,10);if(!u.xpDay463||u.xpDay463.day!==_day463)u.xpDay463={day:_day463,amt:0};if(u.xpDay463.amt>=300)return;amt=Math.min(amt,300-u.xpDay463.amt);u.xpDay463.amt+=amt;const before=levelOf(u);u.xp=(u.xp||0)+amt;refreshBadges(u);
 const after=levelOf(u);
 if(after>before){u.levelRewards439=u.levelRewards439||[];
  for(let lv=before+1;lv<=after;lv++){if(u.levelRewards439.includes(lv))continue;u.levelRewards439.push(lv);
   const reward=lv*10;u.coins=(u.coins||0)+reward;
   balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:u.id,kind:'level-reward',title:'مكافأة مستوى '+lv,coinsDelta:reward,amount:reward,currency:'coins',coins:u.coins,diamonds:u.diamonds||0,at:Date.now(),by:'system',ref:'level-'+lv});}
  notify(u.id,'مبروك! صار مستواك '+after+' ⭐ وأخذت مكافأة مستوى','level');}
 save();}
function adminHash471(e){const d=[e.prev,e.id,e.at,e.adminId,e.action,e.detail].join('|');
 const k=(typeof secKey471==='function')?secKey471():null;
 return k?crypto.createHmac('sha256',k).update('adminlog:'+d).digest('hex'):crypto.createHash('sha256').update(d).digest('hex');}
function adminChainOk471(){const l=db.adminLog||[];
 for(let i=0;i<l.length;i++){const e=l[i];
  if(i<l.length-1&&e.prev!==(l[i+1].hash||'LEGACY'))return false;
  if(e.v>=2){const d=[e.prev,e.id,e.at,e.adminId,e.action,e.detail].join('|');
   const ks=(typeof secKeys471==='function')?secKeys471():[];
   const okH=ks.length?ks.some(k=>crypto.createHmac('sha256',k).update('adminlog:'+d).digest('hex')===e.hash)
    :crypto.createHash('sha256').update(d).digest('hex')===e.hash;
   if(!okH)return false;}}
 return true;}
function logAdmin(user,action,detail){db.adminLog=db.adminLog||[];
 const e={id:'adm_'+crypto.randomBytes(8).toString('hex'),adminId:user.id,adminName:user.name,action,
  detail:clean(redact471(detail),200),at:Date.now(),prev:db.adminLog[0]?(db.adminLog[0].hash||'LEGACY'):'GENESIS'};
 e.v=2;e.hash=adminHash471(e); /* 4.71 (135): سلسلة HMAC للسجل الإداري */
 db.adminLog.unshift(e);db.adminLog=db.adminLog.slice(0,5000);
 if(db.firstAdminId&&user.id!==db.firstAdminId&&typeof notify==='function'&&!['set-admin','revoke-admin','staff-role','staff-perms'].includes(action))
  notify(db.firstAdminId,'🛡️ عملية إدارية: '+user.name+' — '+action,'security');} /* 4.61/4.71: تنبيه واحد لا مكرر */
function loginBlocked(key){db.loginFails=db.loginFails||{};const x=db.loginFails[key];return x&&x.until>Date.now();}
function loginFail(key){db.loginFails=db.loginFails||{};const x=db.loginFails[key]||{n:0,until:0,level:0,lastAt:0};
 if(x.lastAt&&Date.now()-x.lastAt>86400000){x.level=0;x.n=0;}x.lastAt=Date.now();x.n++;
 if(x.n>=5){const _durs=[10,30,60,180,360];x.until=Date.now()+_durs[Math.min(x.level||0,_durs.length-1)]*60*1000;x.level=(x.level||0)+1;x.n=0;}
 db.loginFails[key]=x;
 const ks=Object.keys(db.loginFails);if(ks.length>2000){let _ex=ks.length-2000;for(const k of ks){if(_ex<=0)break;if(db.loginFails[k]&&db.loginFails[k].until>Date.now())continue;delete db.loginFails[k];_ex--;}}save();} /* 4.86: لا طرد قفل قائم بالإغراق */
function roomRole(r,userId){if(!userId)return 'guest';if(r.ownerId===userId)return 'owner'; /* 4.69: صاحب الغرفة قبل المدير العام — المدير العادي إشراف فقط، لا يملك كل غرفة */
 const u=byId(userId);if(u&&u.isAdmin)return 'admin';if(r.mods&&r.mods[userId])return r.mods[userId];return 'member';}
function canManage(r,userId){return canOwner(r,userId)||ROOM_PERMS432.some(k=>canPerm432(r,userId,k));} /* 4.78: الإدارة بمنح صاحب الروم فقط */
function canMicManage417(r,userId){return canPerm432(r,userId,'mic');} /* 4.78 */
function canOwner(r,userId){return !!(r&&userId&&((r.ownerId&&r.ownerId===userId)||(db.firstAdminId&&userId===db.firstAdminId)));} /* 4.61: الضيف (null) ليس صاحب الغرف الرسمية (ownerId=null) */
/* ===== 4.32.0: strict room permissions. The room owner (and app admin)
   holds every power. A supervisor/manager holds ONLY the permissions the
   owner granted: stored per-user in r.modPerms; until the owner sets them,
   a legacy mod keeps basic mic/seats/kick/chat (never camera, never room
   settings, never managing mods) and a manager also room lock/entry.
   Members/guests hold none. Every gate below is server-side; the client
   only hides buttons. ===== */
/* 4.78: صاحب الروم هو المسؤول الأساسي — لا صلاحية إدارية للمضيف/المشرف/
   المدير/المدير العام إلا بمنح صريح مخزّن من صاحب الروم (modPerms).
   التعيين وحده = صفر صلاحيات. الاستثناء الوحيد: صاحب الروم ومالك
   التطبيق. الصلاحيات الـ12 مفصلة + chat القائمة. توافق خلفي: المنح
   القديم mic يشمل الثلاث، seats يشمل المقاعد+النقل، kick يشمل الطرد+الحظر. */
const ROOM_PERMS432=['mic','micReq','micLock','seats','seatMove','kick','ban','chat','room','roomPass','settings','camera','mods'];
function roomPerms432(r,userId){
 const out={};for(const k of ROOM_PERMS432)out[k]=false;
 if(!r||!userId)return out;
 const role=roomRole(r,userId);
 if(role==='owner'||userId===db.firstAdminId){for(const k of ROOM_PERMS432)out[k]=true;return out;}
 if(!['manager','mod','host','admin'].includes(role))return out;
 const stored=(r.modPerms&&typeof r.modPerms==='object')?r.modPerms[userId]:null;
 if(!stored||typeof stored!=='object')return out; /* 4.78: بلا منح صريح = لا شيء */
 for(const k of ROOM_PERMS432)out[k]=!!stored[k];
 if(!('micReq' in stored))out.micReq=!!stored.mic;
 if(!('micLock' in stored))out.micLock=!!stored.mic;
 if(!('seatMove' in stored))out.seatMove=!!stored.seats;
 if(!('ban' in stored))out.ban=!!stored.kick;
 return out;}
function canPerm432(r,userId,perm){return !!roomPerms432(r,userId)[perm];}
/* 4.58.0: قفل التكست للمشرف أو صاحب الغرفة فقط (ومالك التطبيق) */
function canChatLock457(r,userId){if(!r||!userId)return false;if(canOwner(r,userId))return true;const role=roomRole(r,userId);return (role==='manager'||role==='mod')&&canPerm432(r,userId,'chat');}
/* 4.70 (121): قرار صاحب الغرفة نهائي — من فرض قفلًا/كتمًا لا يفكه إلا هو أو الأعلى رتبة أو صاحب الغرفة/مالك التطبيق */
function canUndoDecision470(r,actorId,byId470){
 if(!byId470)return true;
 if(canOwner(r,actorId))return true;
 if(actorId===byId470)return true;
 return typeof micRank418==='function'&&micRank418(r,actorId)>micRank418(r,byId470);}
function sanitizeModPerms432(v){const out={};for(const k of ROOM_PERMS432)out[k]=!!(v&&typeof v==='object'&&v[k]);return out;} /* 4.78: كتابة صريحة كل المفاتيح، لا اشتقاق من منح جزئي جديد */
function supportersOf(filter){const m={};for(const g of db.gifts){if(g.type!=='support'||g.status==='reversed')continue;if(filter&&!filter(g))continue;
 const k=g.fromId;if(!m[k])m[k]={userId:k,name:g.fromName,total:0,count:0};m[k].total+=g.cost||0;m[k].count++;}
 return Object.values(m).sort((a,b)=>b.total-a.total).map((x,i)=>Object.assign(x,{rank:i+1,badge:x.total>=5000?'👑 داعم ذهبي':x.total>=1000?'💎 داعم ألماسي':x.total>=200?'⭐ داعم مميز':'🤝 داعم'}));}
/* 4.36.0: room points / level / badges (gifts + support inside the room) */
function roomPoints436(r){let t=0;for(const g of db.gifts)if(g.status!=='reversed'&&g.roomId===r.id&&(g.type==='gift'||g.type==='support'))t+=g.cost||0;return t;}
function roomLevel436(pts){const th=[0,500,2000,5000,12000,30000,70000,150000,350000,800000,2000000];let lv=1;for(let i=0;i<th.length;i++)if(pts>=th[i])lv=i+1;return{level:lv,next:th[lv]||null,prev:th[lv-1]||0};}
function roomBadges436(r,pts,lv){const b=[];if(lv>=3)b.push('🏅 غرفة نشطة');if(lv>=5)b.push('💎 غرفة ألماسية');if(lv>=8)b.push('👑 غرفة ملكية');if(pts>=1000)b.push('🎁 غرفة الهدايا');if((r.visits||0)>=100)b.push('🔥 غرفة رائجة');if(r.fixed)b.push('⭐ غرفة رسمية');return b;}
function roomSupporters436(r){const m={};for(const g of db.gifts){if(g.status==='reversed'||g.roomId!==r.id||(g.type!=='gift'&&g.type!=='support'))continue;const k=g.fromId;if(!m[k])m[k]={userId:k,name:g.fromName,total:0,count:0};m[k].total+=g.cost||0;m[k].count++;}
 return Object.values(m).sort((a,b)=>b.total-a.total).slice(0,10).map((x,i)=>{const u=byId(x.userId);return Object.assign(x,{rank:i+1,avatar:avatarOf465(u),avatarEmoji:u?(u.avatarEmoji||''):'',color:u?(u.color||'#7c3aed'):'#7c3aed',vip:u?vipLevel(u):0});});}
const LEGAL={terms:'باستخدامك «ملتقى الأحبة» توافق على: الاحترام المتبادل، منع التحرش والتنمر والإساءة، منع انتحال الشخصية، عدم نشر محتوى مخالف للقانون، وأن النقاط والهدايا افتراضية داخل التطبيق وليست قابلة للسحب؛ أرباح الهدايا المعتمدة تُسحب وفق شروط الأهلية والتوثيق وحدود السحب المعلنة. قد يُوقف الحساب المخالف وفق سياسة الإشراف.',
 privacy:'نحفظ بيانات حسابك (الاسم، اسم المستخدم، البريد/الجوال اختياري، النقاط والعمليات) لتشغيل التطبيق فقط، ولا نبيع بياناتك ولا نستخدمها للإعلانات ولا توجد أدوات تحليلات/تتبع. كلمات السر مشفرة ولا تُعرض، ولا نخزن بيانات البطاقات البنكية؛ الدفع عبر Moyasar عند الشراء فقط وتصله بيانات الطلب اللازمة لإتمام الدفع. جهات التشغيل: Render لاستضافة الخادم، Supabase لقاعدة البيانات، وMetered TURN وخوادم STUN (Google/Cloudflare) لتمرير/اكتشاف اتصال الصوت — عند فتح المايك قد يظهر عنوان IP لخوادم الاتصال، والاتصال الصوتي المباشر قد يكشفه لأعضاء الروم إن تعذر التمرير عبر TURN. لا نجمع موقعك الجغرافي GPS. الرسائل الخاصة والجماعية لا يراها إلا أطرافها، ونحتفظ بآخر 2000 رسالة لكل محادثة؛ حذف رسالتك يمسح محتواها عند الطرفين، وحذف المحادثة يخفيها من واجهتك فقط حتى يحذفها الطرف الآخر فيُمسح المحتوى، وحذف الحساب يحذف رسائلك. نص رسالة مُبلَّغ عنها لا يراه إلا مالك التطبيق. يمكنك حذف حسابك من الإعدادات. التطبيق لا يسجل الغرف ولا يشارك الشاشة، لكن أي مشارك قد يسجل الصوت/الفيديو من جهازه أو ببرنامج خارجي دون أن نستطيع كشفه — لا تفتح مايكك أو كاميرتك إلا وأنت موافق على أن الحاضرين يسمعونك/يرونك.',
 rules:'قواعد السلوك: لا تحرش ولا تنمر ولا تهديد. لا محتوى جنسي مع القاصرين إطلاقًا. لا إزعاج متكرر. استخدم زر الإبلاغ والحظر. المخالفة قد تؤدي للكتم أو الإخراج أو إيقاف الحساب.'};
LEGAL.refund='سياسة الاسترداد: المشتريات الرقمية (كوينز/ماسات/VIP) تُضاف بعد تأكيد الدفع من الخادم. إذا دفعت ولم تُضف الباقة، أو حدث خصم مكرر موثّق، افتح تذكرة دعم برقم الطلب ويتم التحقق من بوابة الدفع؛ عند ثبوت الخطأ يُسترد المبلغ لنفس وسيلة الدفع عبر Moyasar أو تُضاف الباقة. الهدايا المرسلة لمستلم لا تُسترد بعد وصولها. الاسترداد قد يستغرق أيام عمل حسب البنك.';
app.get('/api/legal',(q,r)=>r.json(LEGAL));
app.get('/api/content',auth,(q,r)=>r.json({categories:(db.content&&db.content.categories&&db.content.categories.length)?db.content.categories:CATEGORIES,
 backgrounds:BG_CATALOG.concat((db.content&&db.content.backgrounds)||[]),frames:FRAMES.concat((db.content&&db.content.frames)||[]),
 badges:BADGE_DEFS.concat((db.content&&db.content.badges)||[]),announcements:(db.announcements||[]).slice(0,20)}));
app.post('/api/recover',(q,r)=>r.status(503).json({error:'استعادة الحساب بالبريد تحتاج خدمة بريد غير مفعّلة بعد. تواصل مع إدارة التطبيق.'}));
const _clientErr471=new Map();
app.post('/api/client-error',auth,(q,r)=>{const now=Date.now();const arr=(_clientErr471.get(q.user.id)||[]).filter(x=>now-x<60000);
 if(arr.length>=10)return r.status(429).json({error:'تقارير أخطاء كثيرة، انتظر لحظة'});arr.push(now);_clientErr471.set(q.user.id,arr);
 if(_clientErr471.size>2000)for(const k of [..._clientErr471.keys()].slice(0,1000))_clientErr471.delete(k);
 db.errorLog=db.errorLog||[];const msg=clean(redact471(String(q.body.msg||'').replace(/data:[^\s]{20,}/g,'[بيانات محذوفة]')),200); /* 4.79 (10): لا نصوص/مرفقات طويلة في سجل الأخطاء */
 if(db.errorLog.some(e=>e.userId===q.user.id&&e.msg===msg&&now-e.at<60000))return r.json({ok:true,dedup:true});
 db.errorLog.unshift({userId:q.user.id,msg,at:now,kind:'client'});
 let _ce=0;db.errorLog=db.errorLog.filter(e=>e.kind!=='client'||++_ce<=100).slice(0,200); /* 4.71-review: أخطاء العميل لا تطرد أخطاء المسارات */save();r.json({ok:true});}); /* 4.71 (134/135) */
// profile of another user (privacy-aware)
app.get('/api/profile/:id',auth,(q,r)=>{const t=byId(+q.params.id);if(!t)return r.status(404).json({error:'غير موجود'});
 if(t.id!==q.user.id){t.profileViewLog=t.profileViewLog||{};const _last=t.profileViewLog[q.user.id]||0;
  if(Date.now()-_last>86400000){t.profileViews=(t.profileViews||0)+1;t.profileViewLog[q.user.id]=Date.now();
   const _ks=Object.keys(t.profileViewLog);if(_ks.length>500)for(const k of _ks.slice(0,_ks.length-500))delete t.profileViewLog[k];save();}}
 const _priv418=t.privacy||{};
 const _blk469=(t.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(t.id);
 const _canSee418=!_blk469&&(t.id===q.user.id||isOwnerUser(q.user)||!_priv418.accountPrivate||(t.friends||[]).includes(q.user.id)||((db.followReqs||[]).some(x=>x.from===q.user.id&&x.to===t.id&&x.status==='accepted'))); /* 4.69 (112/114): طلب مقبول قديم لا يتجاوز الحظر */
 if((t.privacy&&t.privacy.showProfile===false||!_canSee418)&&t.id!==q.user.id&&!isOwnerUser(q.user))return r.json({user:{id:t.id,name:t.name,username:t.username,private:true,accountPrivate:!!_priv418.accountPrivate},dmState:{allowed:!dmDenyReason(q.user,t),reason:dmDenyReason(q.user,t)},followersList:[],followingList:[],friendsList:[],rooms:[]});
 const roomsOwned=db.rooms.filter(x=>x.ownerId===t.id&&(t.id===q.user.id||!x.passHash)).map(x=>({id:x.id,name:x.name,private:!!x.passHash}));
 const giftsReceived=t.id===q.user.id?db.gifts.filter(g=>g.toId===t.id&&g.type==='gift').slice(0,20):[];
 const medals=t.id===q.user.id?(t.badgeLog||[]).slice(0,20):[];
 const _online=new Set();for(const sk of io.sockets.sockets.values())if(sk.data.userId)_online.add(sk.data.userId);
 const _mapU=ids=>(ids||[]).map(id=>byId(id)).filter(Boolean).map(u=>Object.assign(pub(u),{online:onlineVisible465(u)&&_online.has(u.id)}));
 r.json({user:Object.assign(pub(t),{online:onlineVisible465(t)&&_online.has(t.id),entrance:(typeof entranceOf==='function')?entranceOf(t):null,coverBg:(t.id===q.user.id||!(t.privacy&&(t.privacy.showProfile===false||t.privacy.accountPrivate)))?(t.coverBg||''):''}),
  rooms:roomsOwned,isFriend:(q.user.friends||[]).includes(t.id),
  followersList:(t.id===q.user.id||!t.privacy||t.privacy.showFollowers!==false)?_mapU(db.users.filter(x=>(x.following||[]).includes(t.id)).map(x=>x.id)):[],
  followingList:(t.id===q.user.id||!t.privacy||t.privacy.showFollowing!==false)?_mapU(t.following):[],friendsList:(t.id===q.user.id||!t.privacy||t.privacy.showFollowers!==false)?_mapU(t.friends):[],
  giftsReceivedTotal:t.id===q.user.id?db.gifts.filter(g=>g.toId===t.id&&g.type==='gift').length:undefined,
  myGrants:t.id===q.user.id?(db.grantLog||[]).filter(g=>g.toId===t.id).slice(0,50):undefined,
  friendReqSent:(q.user.friendReqOut||[]).includes(t.id),isFavorite:(q.user.favPeople||[]).includes(t.id),profileViews:t.id===q.user.id?(t.profileViews||0):undefined,dmState:{allowed:!dmDenyReason(q.user,t),reason:dmDenyReason(q.user,t)},supporters:t.id===q.user.id?supportersOf(g=>g.toId===t.id).slice(0,10):[],giftsReceived,giftsSent:t.id===q.user.id?db.gifts.filter(g=>g.fromId===t.id&&g.type==='gift'&&g.status!=='reversed').slice(0,30):[],visitorsList:(t.id===q.user.id)?Object.entries(t.profileViewLog||{}).map(([id,at])=>{const u=byId(+id);return u?{userId:u.id,name:u.name,avatar:avatarOf465(u),at}:null;}).filter(Boolean).sort((a,b)=>b.at-a.at).slice(0,50):undefined,medals});});
// friends
app.get('/api/friends',auth,(q,r)=>{const online=new Set();for(const s of io.sockets.sockets.values())if(s.data.userId)online.add(s.data.userId);
 const map=ids=>(ids||[]).map(id=>byId(id)).filter(Boolean).map(u=>Object.assign(pub(u),{online:onlineVisible465(u)&&online.has(u.id)}));
 r.json({friends:map(q.user.friends),requestsIn:map(q.user.friendReqIn),requestsOut:map(q.user.friendReqOut)});});
app.post('/api/friends/request',auth,(q,r)=>{const t=byId(+q.body.id);if(!t||t.id===q.user.id)return r.status(400).json({error:'مستخدم غير موجود'});
 if((t.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(t.id))return r.status(403).json({error:'لا يمكن إرسال الطلب'});
 q.user.friendReqOut=q.user.friendReqOut||[];t.friendReqIn=t.friendReqIn||[];
 if((q.user.friends||[]).includes(t.id))return r.json({ok:true,already:true});
 if(((t._friendRej468||{})[q.user.id]||0)>Date.now()-86400000)
  return r.status(403).json({error:'انرفض طلب صداقتك، تقدر تحاول بعد يوم'});
 if(!q.user.friendReqOut.includes(t.id)){q.user.friendReqOut.push(t.id);t.friendReqIn.push(q.user.id);
  notify(t.id,q.user.name+' أرسل لك طلب صداقة 👥','friend');}
 save();r.json({ok:true});});
app.post('/api/friends/respond',auth,(q,r)=>{const t=byId(+q.body.id);if(!t)return r.status(400).json({error:'غير موجود'});
 if(!(q.user.friendReqIn||[]).includes(t.id))return r.status(400).json({error:'لا يوجد طلب صداقة من هذا المستخدم'});
 q.user.friendReqIn=(q.user.friendReqIn||[]).filter(x=>x!==t.id);t.friendReqOut=(t.friendReqOut||[]).filter(x=>x!==q.user.id);
 if(!q.body.accept){q.user._friendRej468=q.user._friendRej468||{};q.user._friendRej468[t.id]=Date.now();}
 if(q.body.accept){q.user.friends=q.user.friends||[];t.friends=t.friends||[];
  if(!q.user.friends.includes(t.id))q.user.friends.push(t.id);
  if(!t.friends.includes(q.user.id))t.friends.push(q.user.id);
  notify(t.id,q.user.name+' قبل طلب صداقتك 👥','friend');addXp(q.user,5);addXp(t,5);}
 save();r.json({ok:true,friends:q.user.friends||[]});});
app.post('/api/friends/remove',auth,(q,r)=>{const t=byId(+q.body.id);q.user.friends=(q.user.friends||[]).filter(x=>x!==+q.body.id);
 if(t)t.friends=(t.friends||[]).filter(x=>x!==q.user.id);save();r.json({ok:true});});
// wallet / receipt / supporters / rankings / home sections
app.get('/api/wallet',auth,(q,r)=>{const charges=db.orders.filter(o=>o.userId===q.user.id).slice(0,50).map(o=>orderPub(o));
 const giftsSent=db.gifts.filter(g=>g.fromId===q.user.id&&g.type==='gift').slice(0,50);
 const giftsRecv=db.gifts.filter(g=>g.toId===q.user.id&&g.type==='gift').slice(0,50);
 const supSent=db.gifts.filter(g=>g.fromId===q.user.id&&g.type==='support').slice(0,50);
 const supRecv=db.gifts.filter(g=>g.toId===q.user.id&&g.type==='support').slice(0,50);
 const tx=[].concat(charges.map(o=>({kind:o.status==='paid'?'شحن':o.status==='refunded'?'استرداد':'طلب دفع',label:o.title+(o.diamonds?' +'+o.diamonds+' ماسة':''),amount:o.status==='paid'?o.coins:0,diamonds:o.status==='paid'?(o.diamonds||0):0,at:o.paidAt||o.created,status:o.status})),
  giftsSent.map(g=>({kind:'هدية مرسلة',label:g.icon+' '+g.title+' إلى '+g.toName,amount:-g.cost,at:g.at})),
  giftsRecv.map(g=>({kind:'هدية مستلمة',label:g.icon+' '+g.title+' من '+g.fromName+' — أرباحها تُحسب في قسم الأرباح',amount:0,at:g.at})), /* 4.47: لا إيحاء بإضافة كوينز كاملة */
  supSent.map(g=>({kind:'دعم مرسل',label:'💎 إلى '+g.toName,amount:-g.cost,at:g.at})),
  supRecv.map(g=>({kind:'دعم مستلم',label:'💎 من '+g.fromName+' — أرباحه في قسم الأرباح',amount:0,at:g.at})),
  (db.balanceLog||[]).filter(x=>x.userId===q.user.id&&!/^(gift|support)-(sent|received)$/.test(x.kind||'')&&x.kind!=='purchase'&&x.kind!=='refund').map(x=>({kind:({shop:'شراء من المتجر',convert:'تحويل عملات',daily:'مكافأة يومية','daily-event':'فعالية اليوم',task:'مهمة',event:'فعالية','vip-renew':'تجديد VIP','owner-grant':'منح المالك','owner-revoke':'خصم المالك','owner-adjust':'تعديل المالك',admin:'تعديل إدارة','admin-edit':'تعديل إدارة'}[x.kind]||'عملية رصيد'),label:x.title||x.itemName||x.kind||'عملية رصيد',amount:x.coinsDelta!==undefined?x.coinsDelta:(x.price!==undefined&&x.currency!=='diamonds'?-x.price:0),diamonds:x.diamondsDelta!==undefined?x.diamondsDelta:(x.price!==undefined&&x.currency==='diamonds'?-x.price:0),at:x.at}))).sort((a,b)=>b.at-a.at).slice(0,100);
 r.json({coins:q.user.coins||0,diamonds:q.user.diamonds||0,balanceLog:(db.balanceLog||[]).filter(x=>x.userId===q.user.id).slice(0,50),charges,giftsSent,giftsRecv,supSent,supRecv,tx,
  note:'النقاط والهدايا افتراضية داخل التطبيق، وليست قابلة للسحب؛ أرباح الهدايا المعتمدة تُسحب وفق شروط الأهلية والتوثيق وحدود السحب المعلنة.'});});
app.get('/api/store/receipt/:id',auth,(q,r)=>{const o=db.orders.find(x=>x.id===q.params.id&&(x.userId===q.user.id||isOwnerUser(q.user)));
 if(!o)return r.status(404).json({error:'الإيصال غير موجود'});
 const _bl=(db.balanceLog||[]).find(x=>x.orderId===o.id&&(x.kind==='purchase'||x.kind==='refund'));
 r.json({receipt:Object.assign(orderPub(o),{app:'ملتقى الأحبة',buyer:(byId(o.userId)||{}).name||q.user.name,buyerId:o.userId,refundId:o.refundId||null,refundReason:o.refundReason||'',payMethod:o.payMethod||null,payMethodAr:payMethodAr(o.payMethod),currency:o.currency||'SAR',refundedAmount:o.refundedAmount||0,testMode:MOY_TEST,balanceAfter:(o.balanceAfterCoins!==undefined)?{coins:o.balanceAfterCoins||0,diamonds:o.balanceAfterDiamonds||0}:(_bl?{coins:_bl.coins||0,diamonds:_bl.diamonds||0}:null),note:o.status==='paid'?'إيصال عملية شراء داخل التطبيق':o.status==='refunded'?'عملية مستردة — استُرجعت العملات من الرصيد بقدر المتاح':'لم تُضف العملات — العملية غير مكتملة'})});});
app.post('/api/support/room',auth,(q,r)=>{const room=rooms.find(x=>x.id===clean(q.body.roomId,40));
 if(idem(q,r))return;
 if(!room||!room.ownerId)return r.status(400).json({error:'الروم أو صاحبه غير موجود'});if(!Object.values(room.users).some(u=>u.userId===q.user.id))return r.status(403).json({error:'ادخل الروم أول عشان تدعم صاحبه'});
 const to=byId(room.ownerId),amount=Number(q.body.amount);if(!Number.isInteger(amount))return r.status(400).json({error:'مبلغ الدعم عدد صحيح — الكسور مرفوضة، ما انقصّ شي'});
 if(to&&((to.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(to.id)))return r.status(403).json({error:'لا يمكن الدعم مع الحظر'});
 if(!giftRateOk(q.user.id,'paid'))return r.status(429).json({error:'عمليات كثيرة بسرعة، انتظر شوي'});
 if(amount>=1&&!checkWalletPin(q))return r.status(403).json({error:'رمز PIN للمحفظة مطلوب أو غلط'});
 if(!to||to.id===q.user.id)return r.status(400).json({error:'لا يمكنك دعم رومك'});
 if(!(amount>=1&&amount<=100000))return r.status(400).json({error:'اكتب مبلغ دعم صحيح'});
 if((q.user.coins||0)<amount)return r.status(402).json({error:'رصيدك ما يكفي'});
 const rec={id:'gift_'+crypto.randomBytes(8).toString('hex'),type:'support',fromId:q.user.id,fromName:q.user.name,toId:to.id,toName:to.name,giftId:'support',icon:'💎',title:'دعم صاحب الروم',cost:amount,at:Date.now(),roomId:room.id};
 if(!transferCoins(q.user,to,amount,rec))return r.status(402).json({error:'رصيدك ما يكفي'});
 addXp(q.user,Math.min(50,Math.floor(amount/10)));
 notify(to.id,q.user.name+' دعم رومك '+room.name+' بـ '+amount+' كوينز 💎','support');
 emitGiftEvent(rec,room.id);r.json({ok:true,coins:q.user.coins||0,supporters:supportersOf(g=>g.roomId===room.id).slice(0,10)});});
app.get('/api/supporters',auth,(q,r)=>{const roomId=clean(q.query.roomId,40),userId=+q.query.userId||0;
 if(userId&&userId!==q.user.id&&!isOwnerUser(q.user))return r.status(403).json({error:'داعمو غيرك لصاحبهم فقط'});
 if(roomId){const _rm=rooms.find(x=>x.id===roomId);
  if(!_rm||(_rm.ownerId!==q.user.id&&!isOwnerUser(q.user)&&!Object.values(_rm.users||{}).some(u=>u.userId===q.user.id)))
   return r.status(403).json({error:'داعمو الروم لمن فيه أو صاحبه فقط'});}
 const list=supportersOf(g=>(roomId?g.roomId===roomId:true)&&(userId?g.toId===userId:(roomId?true:g.toId===q.user.id)));
 r.json({supporters:list.slice(0,30),total:list.reduce((a,x)=>a+x.total,0)});});
app.post('/api/gifts/group',auth,(q,r)=>{const room=rooms.find(x=>x.id===clean(q.body.roomId,40));
 if(idem(q,r))return;
 const g=giftById(clean(q.body.giftId,30));if(!room)return r.status(400).json({error:'ادخل روم أول'});
 if(!g)return r.status(400).json({error:'هدية غير موجودة'});
 if(g.minLevel&&levelOf(q.user)<g.minLevel)return r.status(403).json({error:'هذه الهدية تحتاج مستوى '+g.minLevel+' — مستواك '+levelOf(q.user)});if(g.minVip&&vipLevel(q.user)<g.minVip)return r.status(403).json({error:'هذه الهدية لأعضاء VIP'+g.minVip+' فأعلى 👑'});
 if(room.giftsEnabled===false&&!canOwner(room,q.user.id)) /* 4.86 */return r.status(403).json({error:'صاحب الروم موقّف الهدايا حاليًا 🎁'});
 if(!giftRateOk(q.user.id,'group'))return r.status(429).json({error:'هدايا جماعية كثيرة بسرعة، انتظر شوي'});
 if(!Object.values(room.users).some(u=>u.userId===q.user.id))return r.status(403).json({error:'ادخل الروم أول عشان ترسل هدية جماعية'});const targets=[...new Set(Object.values(room.users).map(u=>u.userId).filter(id=>{if(!id||id===q.user.id)return false;const _t=byId(id);return _t&&!((_t.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(id));}))];
 if(!targets.length)return r.status(400).json({error:'لا أعضاء آخرين في الروم'});
 if(q.body.qty!==undefined&&(!Number.isInteger(+q.body.qty)||+q.body.qty<1||+q.body.qty>99))return r.status(400).json({error:'كمية الهدية عدد صحيح من 1 إلى 99'});
 const qty451=Math.max(1,Math.min(99,Math.floor(+q.body.qty||1)));
 const total=g.cost*qty451*targets.length;
 if(total>0&&!checkWalletPin(q))return r.status(403).json({error:'رمز PIN للمحفظة مطلوب أو غلط'});
 if((q.user.coins||0)<total)return r.status(402).json({error:'رصيدك ما يكفي للهدية الجماعية ('+total+' كوينز)'});
 let sent=0;for(const tid of targets){const to=byId(tid);if(!to)continue;
  const rec={id:'gift_'+crypto.randomBytes(8).toString('hex'),type:'gift',fromId:q.user.id,fromName:q.user.name,toId:to.id,toName:to.name,giftId:g.id,icon:g.icon,title:g.title+' (جماعية)'+(qty451>1?' ×'+qty451:''),qty:qty451,cost:g.cost*qty451,animated:!!g.animated,image:g.image||'',at:Date.now(),roomId:room.id};
  if(transferCoins(q.user,to,g.cost*qty451,rec)){sent++;notify(to.id,q.user.name+' أرسل هدية جماعية '+g.icon+' '+g.title,'gift');}}
 addXp(q.user,10);io.to(room.id).emit('gift',{fromName:q.user.name,toName:'كل الروم',icon:g.icon,title:g.title+' جماعية',cost:total,type:'gift',animated:!!g.animated,image:g.image||'',giftId:g.id,at:Date.now()});
 r.json({ok:true,coins:q.user.coins||0,sent,total});});
app.get('/api/rankings',auth,(q,r)=>{const week=Date.now()-7*24*3600*1000;
 const _vis462=new Set(roomList(q.user).map(x=>x.id));const roomRank=rooms.filter(x=>_vis462.has(x.id)&&!x.passHash&&!x.familyId).map(x=>({id:x.id,name:x.name,count:Object.keys(x.users).length,visits:x.visits||0,activity:x.activity||0,category:x.category||'عام'}));
 r.json({activeRooms:roomRank.slice().sort((a,b)=>b.count-a.count||b.activity-a.activity).slice(0,10),
  visitedRooms:roomRank.slice().sort((a,b)=>b.visits-a.visits).slice(0,10),
  newRooms:roomRank.filter(x=>rooms.find(y=>y.id===x.id&&!y.fixed)).slice(-10).reverse(),
  topUsers:db.users.filter(u=>!u.privacy||(u.privacy.showProfile!==false&&!u.privacy.accountPrivate)).slice().sort((a,b)=>vipLevel(b)-vipLevel(a)||(b.xp||0)-(a.xp||0)).slice(0,10).map(u=>pub(u)),
  weeklySupporters:supportersOf(g=>g.at>=week).slice(0,10),
  weeklyGifters:(()=>{const m={};for(const g of db.gifts)if(g.type==='gift'&&g.at>=week){m[g.fromId]=m[g.fromId]||{userId:g.fromId,name:g.fromName,total:0};m[g.fromId].total+=g.cost||0;}
   return Object.values(m).sort((a,b)=>b.total-a.total).slice(0,10);})()});});
app.get('/api/home',auth,(q,r)=>{const list=roomList(q.user).filter(x=>!x.suspended&&(!x.ownerClosed||x.ownerId===q.user.id||q.user.isAdmin));const friendIds=q.user.friends||[];
 const byCount=list.slice().sort((a,b)=>b.count-a.count);
 const _ints=q.user.interests||[];const _visitedCats=(q.user.visitedRooms||[]).map(id=>{const rm=rooms.find(x=>x.id===id);return rm?rm.category:null;}).filter(Boolean);
 const recommended=list.slice().sort((a,b)=>{
   const _fp=x=>{const rm=rooms.find(y=>y.id===x.id);if(!rm||rm.passHash||rm.familyId)return 0;return Object.values(rm.users).filter(u=>friendIds.includes(u.userId)).length;};list.forEach(x=>x.friendsPresent=_fp(x));const score=x=>((x.interests||[]).some(i=>_ints.includes(i))?5:0)+(_ints.includes(x.category)?4:0)+(_visitedCats.includes(x.category)?2:0)+((x.friendsPresent||0)>0?6:0)+(friendIds.includes(x.ownerId)?3:0)+Math.min(3,x.count||0)+((x.ownerVip||0)>=5?Math.min(6,(x.ownerVip||0)-2):0);
   return score(b)-score(a)||b.count-a.count;}).slice(0,6);
 r.json({recommended,active:list.filter(x=>x.count>0),popular:list.slice(0,6), /* 4.81 (12): الشعبية بالمثبتة ثم الدرجة */
  newest:list.filter(x=>!x.fixed).slice(-6).reverse(),
  friendsRooms:list.filter(x=>friendIds.includes(x.ownerId)||(x.friendsPresent||0)>0),favorites:list.filter(x=>(q.user.favRooms||[]).includes(x.id)),favIds:q.user.favRooms||[],
  gameRooms:list.filter(x=>x.category==='ألعاب'||x.category==='مسابقات'),
  categories:(db.content&&db.content.categories&&db.content.categories.length)?db.content.categories:CATEGORIES,
  announcements:(db.announcements||[]).slice(0,5)});});
// DM history / delete (own view)
app.get('/api/dms/:id',auth,(q,r)=>{const other=+q.params.id;const _ot=byId(other);if(!_ot||other===q.user.id)return r.status(404).json({error:'المحادثة غير موجودة'});
 if(_ot){const _deny=dmDenyReason(q.user,_ot);
  const _has=db.dms.some(m=>!m.groupId&&((m.from===q.user.id&&m.to===other)||(m.from===other&&m.to===q.user.id)));
  if(_deny==='blocked'||_deny==='none'||(_deny&&!_has))
   return r.status(403).json({error:DM_DENY_TEXT[_deny]||'ما تقدر تفتح هذه المحادثة',reason:_deny});}const _all=db.dms.filter(m=>((m.from===q.user.id&&m.to===other)||(m.from===other&&m.to===q.user.id))&&!(m.deletedFor||[]).includes(q.user.id));const _bi=q.query.before?_all.findIndex(m=>String(m.id||'')===String(q.query.before)):-1;const list=(_bi>0?_all.slice(0,_bi):_all)
  .filter(m=>!q.query.before||String(m.id||'')!==String(q.query.before)).slice(-100).map(m=>({id:m.id||null,from:m.from,to:m.to,text:m.text,sticker:m.sticker||null,replyTo:sanitizeReply479(m,q.user),image:m.image,audio:m.audio||null,editedAt:m.editedAt||null,gift:m.gift||null,at:m.at,mine:m.from===q.user.id,read:(m.readBy||[]).includes(m.to),delivered:!!m.deliveredAt||(m.readBy||[]).includes(m.to),status:(m.readBy||[]).includes(m.to)?'read':(m.deliveredAt?'delivered':'sent')}));
 r.json({messages:list,hasMore:(_bi>100)||(!q.query.before&&_all.length>100)});});
app.post('/api/dms/delete',auth,(q,r)=>{const other=+q.body.id;
 db.dms.forEach(m=>{if(!m.groupId&&((m.from===q.user.id&&m.to===other)||(m.from===other&&m.to===q.user.id))){m.deletedFor=m.deletedFor||[];if(!m.deletedFor.includes(q.user.id))m.deletedFor.push(q.user.id);
  if(m.deletedFor.includes(m.from)&&m.deletedFor.includes(m.to)){m.text='';m.image=null;m.audio=null;m.sticker=null;m.replyTo=null;m.gift=null;}}});
 save();r.json({ok:true});});
// ---- expanded admin ----
app.get('/api/admin/full',auth,admin,(q,r)=>{const search=clean(q.query.q,40).toLowerCase();
 const users=db.users.filter(u=>!search||String(u.id)===search||u.name.toLowerCase().includes(search)||u.username.includes(search))
  .map(u=>isOwnerUser(q.user)?Object.assign(pub(u),{coins:u.coins||0,diamonds:u.diamonds||0}):pub(u));
 const paid=db.orders.filter(o=>o.status==='paid');
 r.json({stats:{users:db.users.length,rooms:rooms.length,activeRooms:rooms.filter(x=>Object.keys(x.users).length).length,
   reports:db.reports.filter(x=>!x.done).length,online:[...io.sockets.sockets.values()].filter(s=>s.data.userId).length,
   orders:isOwnerUser(q.user)?db.orders.length:0,paidOrders:isOwnerUser(q.user)?paid.length:0,revenueSAR:isOwnerUser(q.user)?paid.reduce((a,o)=>a+o.amount,0)/100:0,
   roomMinutes:Math.round(rooms.reduce((a,x)=>a+(x.totalDuration||0),0)/60000),errors:(db.errorLog||[]).length},
  users,reports:db.reports.slice(0,100).map(x=>isOwnerUser(q.user)?x:Object.assign({},x,{dmText:x.dmText?'[مخفي — للمالك]':x.dmText,roomText:x.roomText?'[مخفي — للمالك]':x.roomText,dmMessageId:undefined,roomMessageId:undefined})),rooms:roomList(q.user),
  orders:isOwnerUser(q.user)?db.orders.slice(0,100).map(o=>Object.assign(orderPub(o),{userId:o.userId,userName:(byId(o.userId)||{}).name||'محذوف'})):[],
  gifts:allGifts(),announcements:db.announcements||[],content:db.content||{},adminLog:isOwnerUser(q.user)?(db.adminLog||[]).slice(0,100):[],
  errorLog:isOwnerUser(q.user)?(db.errorLog||[]).slice(0,50):[]});});
app.post('/api/admin/suspend-user',auth,admin,(q,r)=>{const t=byId(+q.body.id);if(!t||t.isAdmin)return r.status(400).json({error:'لا يمكن إيقاف هذا الحساب'});
 if(!q.body.suspended&&t.suspendedBy469===db.firstAdminId&&!isOwnerUser(q.user))return r.status(403).json({error:'هذا الإيقاف فرضه مالك التطبيق — فكّه للمالك فقط'}); /* 4.69 */
 t.suspended=!!q.body.suspended;t.suspendedBy469=t.suspended?q.user.id:null;
 const _days=Math.max(0,Math.min(isOwnerUser(q.user)?365:30,Math.floor(+q.body.days||(isOwnerUser(q.user)?0:7))));
 t.suspendReason=t.suspended?(clean(q.body.reason,200)||'مخالفة قواعد التطبيق'):'';
 t.suspendUntil=(t.suspended&&_days>0)?Date.now()+_days*86400000:null;
 if(t.suspended){db.suspendIps473=db.suspendIps473||{};const _ips473=new Set();for(const k in db.sessions)if(db.sessions[k]===t.id){const _m=(db.sessionMeta||{})[k];if(_m&&_m.ip)_ips473.add(String(_m.ip));delete db.sessions[k];if(db.sessionMeta)delete db.sessionMeta[k];}for(const _sk473 of io.sockets.sockets.values())if(_sk473.data.userId===t.id){const _ip473=sockIp455(_sk473);if(_ip473)_ips473.add(_ip473);}for(const _ip473 of _ips473)db.suspendIps473[_ip473]={userId:t.id,until:t.suspendUntil||(Date.now()+30*86400000)}; /* 4.73: الموقوف لا يرجع ضيفًا من نفس الاتصال */
  notify(t.id,'تم إيقاف حسابك: '+t.suspendReason+(_days?' لمدة '+_days+' يوم':'')+' ⛔','security');
  for(const s of io.sockets.sockets.values())if(s.data.userId===t.id){s.emit('kicked','أوقف المشرف حسابك: '+t.suspendReason);s.disconnect(true);}}
 else{if(db.suspendIps473)for(const _k473 of Object.keys(db.suspendIps473))if(db.suspendIps473[_k473]&&db.suspendIps473[_k473].userId===t.id)delete db.suspendIps473[_k473];notify(t.id,'تم فك إيقاف حسابك ✅','security');}
 logAdmin(q.user,t.suspended?'suspend-user':'unsuspend-user',t.username+' '+t.suspendReason+' '+_days+'d');save();r.json({ok:true,user:pub(t)});});
app.post('/api/admin/edit-user',auth,admin,(q,r)=>{const t=byId(+q.body.id);if(!t)return r.status(400).json({error:'غير موجود'});if(t.id===db.firstAdminId&&!isOwnerUser(q.user))return r.status(403).json({error:'حساب المالك لا يعدّله مدير آخر'});if(t.id===q.user.id&&!isOwnerUser(q.user))return r.status(403).json({error:'لا يمكن تعديل حسابك من لوحة الإدارة'});
 const _money=q.body.coins!==undefined||q.body.diamonds!==undefined;
 if((_money||q.body.title!==undefined)&&!isOwnerUser(q.user))return r.status(403).json({error:'منح العملات والألقاب صلاحية المالك فقط'});
 if(q.body.xp!==undefined&&!isOwnerUser(q.user))return r.status(403).json({error:'تعديل XP صلاحية المالك فقط'});
 if(q.body.verified!==undefined&&!isOwnerUser(q.user))return r.status(403).json({error:'منح/سحب شارة التوثيق صلاحية المالك فقط'}); /* 4.48: سد التفاف edit-user على التوثيق */
 if(q.body.xp!==undefined){const _xpPre463=Number(q.body.xp);if(!Number.isFinite(_xpPre463)||_xpPre463<0||_xpPre463>10000000)return r.status(400).json({error:'XP ضمن الحد (حتى 10 ملايين)'});} /* 4.63: تحقق قبل أي تعديل */
 let _nc,_nd;
 if(_money){
  if(idem(q,r))return;
  const reason=clean(q.body.reason,200);
  if(reason.length<2)return r.status(400).json({error:'اكتب سبب تعديل الرصيد'});
  if(q.body.confirm!==true)return r.status(400).json({error:'لازم تأكيد تعديل الرصيد'});
  const cap=(v,max)=>{const n=Number(v);if(!Number.isInteger(n)||n<0||n>max)return null;return n;};
  _nc=q.body.coins!==undefined?cap(q.body.coins,10000000):(t.coins||0);
  _nd=q.body.diamonds!==undefined?cap(q.body.diamonds,1000000):(t.diamonds||0);
  if(_nc===null||_nd===null)return r.status(400).json({error:'رصيد صحيح ضمن الحد (كوينز حتى 10 ملايين، ماسات حتى مليون)'});
  if(Math.abs(_nc-(t.coins||0))>1000000||Math.abs(_nd-(t.diamonds||0))>100000)return r.status(400).json({error:'فرق التعديل بعملية وحدة: كوينز ±1,000,000 وماسات ±100,000 (نفس حد تعديل المحفظة)'});}
 if(q.body.name!==undefined){const _nn469=clean(q.body.name,30);if(!_nn469)return r.status(400).json({error:'الاسم فاضي'});
  if(t.isAdmin&&!isOwnerUser(q.user))return r.status(403).json({error:'اسم مدير آخر لا يغيّره مدير — للمالك فقط'});
  if(t.id!==db.firstAdminId&&reservedName485(_nn469))return r.status(400).json({error:'هذا الاسم محجوز لإدارة التطبيق'});
  t.name=_nn469;} /* 4.69 (119): لا انتحال باسم محجوز عبر edit-user */if(q.body.title!==undefined)t.title=clean(q.body.title,30);
 let _dcRef=0,_ddRef=0;
 if(_money){const _oc=t.coins||0,_od=t.diamonds||0;_dcRef=_nc-_oc;_ddRef=_nd-_od;finReconcile438(t);finDiaWallet440(t);if(_dcRef<0||_ddRef<0)finOwnerDebit447(t,Math.max(0,-_dcRef),Math.max(0,-_ddRef));t.coins=_nc;t.diamonds=_nd;if(_dcRef>0)finCredit438(t,_dcRef,'granted');if(_ddRef>0)finDiaCredit440(t,_ddRef,'granted');
  const _dc=_nc-_oc,_dd=_nd-_od;
  if(_dc||_dd){balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:t.id,kind:'admin-edit',coinsDelta:_dc,diamondsDelta:_dd,coins:t.coins,diamonds:t.diamonds,beforeCoins:_oc,beforeDiamonds:_od,at:Date.now(),by:q.user.name,byId:q.user.id,reason:clean(q.body.reason,200)});
   notify(t.id,'عدّل المالك رصيدك: كوينز '+(_dc>=0?'+':'')+_dc+' • ماسات '+(_dd>=0?'+':'')+_dd+' — السبب: '+clean(q.body.reason,200)+' • رصيدك الآن 🪙 '+t.coins+' 💎 '+t.diamonds,'payment');}}
 if(q.body.verified!==undefined&&t.id!==db.firstAdminId)t.verified=!!q.body.verified;
 if(q.body.xp!==undefined){const _xp463=Number(q.body.xp);if(!Number.isFinite(_xp463)||_xp463<0||_xp463>10000000)return r.status(400).json({error:'XP ضمن الحد (حتى 10 ملايين)'});t.xp=Math.floor(_xp463);}
 legacyGrantLog(q,t,'edit-user','تعديل إداري'+(_money?' كوينز='+t.coins+' ماسات='+t.diamonds:''),_money?(((_dcRef<0||_ddRef<0)&&_dcRef<=0&&_ddRef<=0)?'revoke':'grant'):undefined);save();r.json({ok:true,user:(isOwnerUser(q.user)||t.id===q.user.id)?Object.assign(pub(t),{coins:t.coins,diamonds:t.diamonds}):pub(t)});});
app.post('/api/admin/stop-room',auth,ownerOnly,(q,r)=>{const room=rooms.find(x=>x.id===q.body.id);if(!room)return r.status(400).json({error:'غير موجود'});
 room.suspended=!!q.body.suspended;const meta=db.rooms.find(x=>x.id===room.id);if(meta)meta.suspended=room.suspended;
 if(room.suspended){io.to(room.id).emit('kicked','أوقف المشرف الروم');for(const sid of Object.keys(room.users)){const s=io.sockets.sockets.get(sid);if(s)leaveRoom(s);}}
 logAdmin(q.user,room.suspended?'stop-room':'unstop-room',room.name);save();broadcastRooms();r.json({ok:true});});
app.post('/api/admin/gift-save',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;db.customGifts=db.customGifts||[];
 const title=clean(q.body.title,30),icon=clean(q.body.icon,8)||'🎁',cost=Number(q.body.cost||0);
 if(!Number.isInteger(cost)||cost<0||cost>100000)return r.status(400).json({error:'سعر الهدية المخصصة عدد صحيح حتى 100,000 كوينز — الكسور مرفوضة'});
 if(!title)return r.status(400).json({error:'اكتب اسم الهدية'});
 let g=q.body.id?db.customGifts.find(x=>x.id===q.body.id):null;
 if(q.body.id&&!g)return r.status(404).json({error:'هدية غير موجودة'});
 if(q.body.image!==undefined&&!(typeof q.body.image==='string'&&(q.body.image===''||validGiftMedia451(q.body.image))))
  return r.status(400).json({error:'صورة/ملف حركة غير صالح أو كبير'});
 const img=(typeof q.body.image==='string'&&(q.body.image===''||(validGiftMedia451(q.body.image))))?q.body.image:undefined;
  const _cat=['daily','simple','medium','premium','animated','seasonal','rare','legendary','vip','group','room'].includes(clean(q.body.cat,20))?clean(q.body.cat,20):(g?g.cat||'premium':'premium');const _ml=q.body.minLevel!==undefined?Math.max(0,Math.min(100,Math.floor(+q.body.minLevel||0))):(g?g.minLevel||0:0);const _ef=q.body.effect!==undefined?clean(q.body.effect,30):(g?g.effect||'':'');const _en=q.body.enabled!==undefined?q.body.enabled!==false:(g?g.enabled!==false:true);
  const _rar=GIFT_RARITY450.includes(clean(q.body.rarity,20))?clean(q.body.rarity,20):(g?g.rarity||'':'');
  const _feat=q.body.featured!==undefined?!!q.body.featured:(g?!!g.featured:false);
  const _ord=q.body.sortOrder!==undefined&&Number.isFinite(+q.body.sortOrder)?Math.max(-100000,Math.min(100000,Math.floor(+q.body.sortOrder))):(g?g.sortOrder:undefined);
  const _mv=q.body.minVip!==undefined?Math.max(0,Math.min(10,Math.floor(+q.body.minVip||0))):(g?g.minVip||0:0);
  if(g){Object.assign(g,{title,icon,cost,cat:_cat,animated:!!q.body.animated,deleted:false,minLevel:_ml,minVip:_mv,effect:_ef,enabled:_en,rarity:_rar,featured:_feat,sortOrder:_ord});if(img!==undefined)g.image=img;}
 else{g={id:'cg'+crypto.randomBytes(6).toString('hex'),title,icon,cost,cat:_cat,animated:!!q.body.animated,image:img||'',minLevel:_ml,minVip:_mv,effect:_ef,enabled:_en,rarity:_rar,featured:_feat,sortOrder:_ord};db.customGifts.push(g);}
 logAdmin(q.user,'gift-save',title);save();r.json({ok:true,gift:g,gifts:allGifts()});});
app.post('/api/admin/gift-delete',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;const g=(db.customGifts||[]).find(x=>x.id===q.body.id);
 if(!g)return r.status(404).json({error:'هدية غير موجودة'});
 g.deleted=true;logAdmin(q.user,'gift-delete',String(q.body.id));save();r.json({ok:true,gifts:allGifts()});});
app.post('/api/admin/content-save',auth,ownerOnly,(q,r)=>{db.content=db.content||{backgrounds:[],frames:[],badges:[],categories:[]};
 const kind=clean(q.body.kind,20);if(!['backgrounds','frames','badges','categories'].includes(kind))return r.status(400).json({error:'نوع غير صحيح'});
 if(kind==='categories'){db.content.categories=Array.isArray(q.body.items)?q.body.items.map(x=>clean(x,30)).filter(Boolean).slice(0,30):[];}
 else{const name=clean(q.body.name,40);if(!name)return r.status(400).json({error:'اكتب الاسم'});
  const item={id:kind.slice(0,2)+Date.now().toString(36),name,css:(typeof safeCss==='function'?safeCss(q.body.css||''):clean(q.body.css,200)),icon:clean(q.body.icon,8),type:clean(q.body.type,20)||'custom'};
  db.content[kind]=db.content[kind]||[];db.content[kind].push(item);}
 logAdmin(q.user,'content-save',kind);save();r.json({ok:true,content:db.content});});
app.post('/api/admin/announce',auth,admin,(q,r)=>{const text=clean(q.body.text,300);if(!text)return r.status(400).json({error:'اكتب الإعلان'});
 db.announcements=db.announcements||[];const a={id:Date.now(),text,at:Date.now(),by:q.user.name};
 db.announcements.unshift(a);db.announcements=db.announcements.slice(0,50);
 for(const u of db.users){if(u.notifPrefs&&u.notifPrefs.announce===false)continue;u.notifs=u.notifs||[];u.notifs.unshift({id:Date.now()+Math.random(),text:clean('📢 '+text,200),type:'announce',at:Date.now(),read:false});u.notifs=u.notifs.slice(0,50);}
 for(const sk of io.sockets.sockets.values()){const _au=sk.data.userId?byId(sk.data.userId):null;if(_au&&!_au.suspended&&sk.data.tokenHash&&db.sessions[sk.data.tokenHash]===_au.id&&(!_au.notifPrefs||_au.notifPrefs.announce!==false))sk.emit('notif' /* 4.67: لا إشعار لضيف/موقوف/جلسة ملغاة */,{text:'📢 '+text,type:'announce',at:Date.now()});}
 logAdmin(q.user,'announce',text);save();r.json({ok:true,announcement:a});});
app.get('/api/admin/backup',auth,ownerOnly,(q,r)=>{
 if(typeof secLog417==='function')secLog417('backup-plain-blocked',q.user.id,q.user.id,'محاولة نسخة نصية غير مشفرة — مرفوضة',q.ip,'high');
 r.status(403).json({error:'النسخة النصية غير المشفرة معطّلة حمايةً للبيانات — استخدم النسخة المشفرة من مركز الأمان 🔐',useEncrypted:true});});

/* 4.63 wallet 1-4: strict restore validation for every financial field */
function restoreFinCheck463(data){
 const intOk=(v,max)=>v===undefined||v===null||(Number.isInteger(v)&&v>=0&&v<=max);
 for(const u of data.users||[]){
  if(!intOk(u.xp,10000000)||!intOk(u.points,10000000)||!intOk(u.vip,10))return 'xp/points/vip';
  if(u.wallet438!==undefined){if(!u.wallet438||typeof u.wallet438!=='object'||Array.isArray(u.wallet438))return 'wallet438';
   for(const k of['purchased','free','granted441','giftReceivedValue','earnPending','earnApproved','earnHeld','earnPaidOut','earnDebt440','diaPurchased','diaFree','diaGranted441'])
    if(!intOk(u.wallet438[k],100000000))return 'wallet438.'+k;}
  for(const k of['owned','ownedItems','taskClaims439','levelRewards439'])if(u[k]!==undefined&&!Array.isArray(u[k]))return k;}
 if(data.earnLog438!==undefined){if(!Array.isArray(data.earnLog438))return 'earnLog438';
  const _eids=new Set();for(const e of data.earnLog438){if(!e||typeof e!=='object'||!Number.isInteger(e.userId)||e.value===null||e.earn===null||!intOk(e.value,100000000)||!intOk(e.earn,100000000)||!intOk(e.commission,100000000)||!['pending','approved','held','paid','rejected','reversed'].includes(e.status))return 'earnLog438';if(e.id!==undefined){if(_eids.has(String(e.id)))return 'earnLog438.dup';_eids.add(String(e.id));}}}
 if(data.withdrawals438!==undefined){if(!Array.isArray(data.withdrawals438))return 'withdrawals438';
  for(const w of data.withdrawals438){if(!w||typeof w!=='object'||!Number.isInteger(w.userId)||!intOk(w.amountCoins!==undefined?w.amountCoins:w.amount,100000000)||(w.amountCoins===undefined&&w.amount===undefined)||!['review','pending','approved','transferring','completed','rejected','cancelled'].includes(w.status))return 'withdrawals438';}}
 if(data.gifts!==undefined&&Array.isArray(data.gifts)){const _gids=new Set();for(const g of data.gifts){
  if(!g||typeof g!=='object'||!intOk(g.cost,100000000)||!intOk(g.earnCoins,100000000)||!intOk(g.earnBase441,100000000)||(g.earnBase441!==undefined&&g.cost!==undefined&&g.earnBase441>g.cost))return 'gifts';
  if(g.id!==undefined){if(_gids.has(String(g.id)))return 'gifts.dup';_gids.add(String(g.id));}}}
 if(data.giftOverrides!==undefined){if(!data.giftOverrides||typeof data.giftOverrides!=='object'||Array.isArray(data.giftOverrides))return 'giftOverrides';
  for(const v of Object.values(data.giftOverrides)){if(v&&typeof v==='object'&&v.cost!==undefined&&(!Number.isInteger(v.cost)||v.cost<0||v.cost>100000))return 'giftOverrides.cost';}}
 if(data.packageOverrides!==undefined){if(!data.packageOverrides||typeof data.packageOverrides!=='object'||Array.isArray(data.packageOverrides))return 'packageOverrides';
  for(const v of Object.values(data.packageOverrides)){if(v&&typeof v==='object'){if(v.amount!==undefined&&(!Number.isInteger(v.amount)||v.amount<100||v.amount>10000000))return 'packageOverrides.amount';
   if(!intOk(v.coins,10000000)||!intOk(v.diamonds,1000000))return 'packageOverrides';}}}
 if(data.fin438!==undefined){const f=data.fin438;if(!f||typeof f!=='object'||Array.isArray(f))return 'fin438';
  if(f.earnRatePct!==undefined&&(!Number.isFinite(f.earnRatePct)||f.earnRatePct<0||f.earnRatePct>100))return 'fin438.earnRatePct';
  const d2c=f.diaToCoins===undefined?10:f.diaToCoins,c2d=f.coinsToDia===undefined?12:f.coinsToDia;
  if(!Number.isInteger(d2c)||!Number.isInteger(c2d)||d2c<1||c2d<1||d2c>=c2d)return 'fin438.conversion-rates';}
 delete data.processedReqs;delete data.securityLog;delete data.killSwitches; /* never roll back idempotency/security state */
 return null;}
function restoreLedger463(before,byName,reason){
 try{db.balanceLog=db.balanceLog||[];
  for(const u of db.users){const b=before[u.id]||{coins:0,diamonds:0};
   const dc=(u.coins||0)-b.coins,dd=(u.diamonds||0)-b.diamonds;
   if(dc||dd)balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:u.id,kind:'restore-adjust',
    coinsDelta:dc,diamondsDelta:dd,coins:u.coins||0,diamonds:u.diamonds||0,at:Date.now(),by:byName,reason:clean(reason,200)});}}
 catch(e){console.error('restore ledger',e&&e.message);}}

/* ===== 4.88 (8/9): لقطة قبل الاستعادة مشفرة ودائمة خارج الذاكرة + استعادة ذرية =====
   تُكتب قبل أي استعادة وتُقرأ راجعًا ويُتحقق من بصمتها وفكها قبل البدء:
   صف Supabase إضافي 999001 عند وجوده، وإلا ملف مشفر ذري بجانب القاعدة.
   المفتاح من البيئة فقط (FIN/DB/مفتاح خدمة Supabase) — لا نص صريح على قرص.
   بلا مفتاح بيئة: ذاكرة فقط مع تحذير صريح، حتى لا تنكسر الاستعادة نفسها. */
function bkKey488(){const k=(process.env.FIN_ENC_KEY||process.env.DB_ENC_KEY||process.env.SUPABASE_SERVICE_ROLE_KEY||'').trim();
 return k.length>=16?crypto.createHash('sha256').update(k).digest():null;}
function preRestoreFile488(){return DBF+'.pre-restore488.json';}
async function preRestoreWrite488(ownerId){
 const snap=JSON.parse(JSON.stringify(db));
 delete snap.sessions;delete snap.sessionMeta;delete snap.pushTokens467;delete snap.secBackups455;delete snap.finEncKey440;
 const plain=JSON.stringify(snap);
 const sha=crypto.createHash('sha256').update(plain).digest('hex');
 global._preRestoreSnapshot={at:Date.now(),by:ownerId,data:snap,durable:false,sha256:sha};
 const key=bkKey488();
 if(!key)return {durable:false,note:'لا مفتاح بيئة — اللقطة في الذاكرة فقط ⚠️ اضبط FIN_ENC_KEY'};
 const iv=crypto.randomBytes(12),cip=crypto.createCipheriv('aes-256-gcm',key,iv);
 cip.setAAD(Buffer.from('pre-restore488:'+sha));
 const enc=Buffer.concat([cip.update(plain,'utf8'),cip.final()]);
 const payload={v:1,kind:'pre-restore488',at:Date.now(),by:ownerId,users:(snap.users||[]).length,sha256:sha,
  iv:iv.toString('base64'),tag:cip.getAuthTag().toString('base64'),data:enc.toString('base64')};
 if(SUPA_ON){
  const res=await supaFetch(SUPA_URL+'/rest/v1/app_state',{method:'POST',
   headers:supaHeaders({Prefer:'resolution=merge-duplicates,return=minimal'}),
   body:JSON.stringify([{id:999001,data:payload}])});
  if(!res.ok)throw new Error('pre-restore row HTTP '+res.status);
 }else{
  const f=preRestoreFile488(),tmp=f+'.tmp';
  const fd=fs.openSync(tmp,'w',0o600);fs.writeFileSync(fd,JSON.stringify(payload));fs.fsyncSync(fd);fs.closeSync(fd);
  fs.renameSync(tmp,f);try{fs.chmodSync(f,0o600);}catch(e){}}
 const back=await preRestoreRead488(); /* تحقق قراءة وفك وبصمة قبل بدء الاستعادة */
 if(!back||back.sha256!==sha||!Array.isArray(back.data.users))throw new Error('pre-restore readback mismatch');
 global._preRestoreSnapshot.durable=true;
 return {durable:true,sha256:sha,users:payload.users};}
async function preRestoreRead488(){
 const key=bkKey488();if(!key)return null;
 let payload=null;
 if(SUPA_ON){
  const res=await supaFetch(SUPA_URL+'/rest/v1/app_state?id=eq.999001&select=data',{headers:supaHeaders()});
  if(!res.ok)return null;
  const rows=await res.json().catch(()=>[]);payload=rows&&rows[0]&&rows[0].data;
 }else{
  try{payload=JSON.parse(fs.readFileSync(preRestoreFile488(),'utf8'));}catch(e){return null;}}
 if(!payload||payload.kind!=='pre-restore488')return null;
 const d=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(payload.iv,'base64'));
 d.setAAD(Buffer.from('pre-restore488:'+payload.sha256));d.setAuthTag(Buffer.from(payload.tag,'base64'));
 const plain=Buffer.concat([d.update(Buffer.from(payload.data,'base64')),d.final()]).toString('utf8');
 if(crypto.createHash('sha256').update(plain).digest('hex')!==payload.sha256)return null;
 return {at:payload.at,by:payload.by,sha256:payload.sha256,data:JSON.parse(plain),durable:true};}
async function preRestoreLoad488(){
 if(global._preRestoreSnapshot&&global._preRestoreSnapshot.data)return global._preRestoreSnapshot;
 try{const back=await preRestoreRead488();
  if(back){global._preRestoreSnapshot=back;return back;}}catch(e){}
 return null;}


async function doRestore485(q,r,data,extra488){
 if(q.body.confirm!==true||clean(q.body.reason,200).length<2)return r.status(400).json({error:'الاستعادة تحتاج سببًا وتأكيدًا'});
 if(!data||typeof data!=='object'||!Array.isArray(data.users)||!data.users.length)return r.status(400).json({error:'ملف نسخة غير صالح'});
 if(!data.users.some(u=>u&&u.id===q.user.id))return r.status(400).json({error:'النسخة لا تحتوي حساب المالك الحالي — مرفوضة'});
 for(const u of data.users){if(u&&(u.coins!==undefined&&(!Number.isInteger(u.coins)||u.coins<0||u.coins>100000000))||u&&(u.diamonds!==undefined&&(!Number.isInteger(u.diamonds)||u.diamonds<0||u.diamonds>10000000)))
  return r.status(400).json({error:'ملف نسخة غير صالح: أرصدة سالبة/كسرية/فوق الحد (كوينز 100 مليون، ماسات 10 ملايين)'});}
 const _finBad=m=>r.status(400).json({error:'ملف نسخة غير صالح: سجل مالي فاسد — '+m});
 const _intOk=(v,max)=>v===undefined||v===null||(Number.isInteger(v)&&Math.abs(v)<=max);
 if(data.balanceLog!==undefined){if(!Array.isArray(data.balanceLog))return _finBad('balanceLog');
  for(const x of data.balanceLog){if(!x||typeof x!=='object'||!Number.isInteger(x.userId)||typeof x.kind!=='string'||!_intOk(x.coinsDelta,100000000)||!_intOk(x.diamondsDelta,10000000)||!_intOk(x.amount,100000000)||!_intOk(x.price,1000000)||(x.at!==undefined&&!(+x.at>=0)))return _finBad('balanceLog');}}
 if(data.grantLog!==undefined){if(!Array.isArray(data.grantLog))return _finBad('grantLog');
  for(const x of data.grantLog){if(!x||typeof x!=='object'||!Number.isInteger(x.toId)||!['grant','revoke'].includes(x.action))return _finBad('grantLog');}}
 if(data.orders!==undefined){if(!Array.isArray(data.orders))return _finBad('orders');
  const _oids=new Set();
  for(const o of data.orders){if(!o||typeof o.id!=='string'||!o.id||_oids.has(o.id)||!Number.isInteger(o.userId)||!Number.isInteger(o.amount)||o.amount<0||o.amount>10000000||!_intOk(o.coins,10000000)||!_intOk(o.diamonds,1000000)||!['pending','paid','refunded','failed','expired','cancelled'].includes(o.status))return _finBad('orders');_oids.add(o.id);}}
 if(data.customGifts!==undefined){if(!Array.isArray(data.customGifts))return _finBad('customGifts');
  for(const g of data.customGifts){if(!g||typeof g.id!=='string'||typeof g.title!=='string'||!Number.isInteger(g.cost)||g.cost<0||g.cost>100000)return _finBad('customGifts');}}
 if(data.customPackages!==undefined){if(!Array.isArray(data.customPackages))return _finBad('customPackages');
  for(const p of data.customPackages){if(!p||typeof p.id!=='string'||!/^[a-z0-9][a-z0-9_-]{1,39}$/.test(p.id)||!Number.isInteger(p.amount)||p.amount<100||p.amount>10000000||!_intOk(p.coins,10000000)||!_intOk(p.diamonds,1000000)||!_intOk(p.bonusCoins,10000000)||!_intOk(p.bonusDiamonds,1000000))return _finBad('customPackages');}}
 if(data.staffRoles!==undefined){if(!data.staffRoles||typeof data.staffRoles!=='object'||Array.isArray(data.staffRoles))return _finBad('staffRoles');
  for(const[k,v]of Object.entries(data.staffRoles)){if(!/^\d+$/.test(k)||!['moderator','support','viewer'].includes(v))return _finBad('staffRoles');}}
 const _ids=new Set(),_names=new Set();
 for(const u of data.users){
  if(!u||!Number.isInteger(u.id)||u.id<=0||typeof u.username!=='string'||!/^[a-z0-9_.-]{3,30}$/.test(u.username)||typeof u.pass!=='string'||!(u.pass.includes(':')||u.pass.startsWith('sc2$')))
   return r.status(400).json({error:'ملف نسخة غير صالح: بيانات مستخدم ناقصة'});
  if(_ids.has(u.id)||_names.has(u.username))return r.status(400).json({error:'ملف نسخة غير صالح: معرّفات/أسماء مكررة'});
  _ids.add(u.id);_names.add(u.username);}
 for(const k of ['rooms','reports','dms','orders','gifts'])if(data[k]!==undefined&&!Array.isArray(data[k]))return r.status(400).json({error:'ملف نسخة غير صالح: '+k});
 const _rf463=restoreFinCheck463(data);if(_rf463)return r.status(400).json({error:'ملف نسخة غير صالح: سجل مالي فاسد — '+_rf463});
 const _before463={};for(const u of db.users)_before463[u.id]={coins:u.coins||0,diamonds:u.diamonds||0};
 /* 4.88 (8): لقطة مشفرة دائمة خارج الذاكرة + تحقق قراءة قبل أي تغيير */
 if(SUPA_ON&&supaCasConflict484)return r.status(409).json({error:'الحفظ السحابي متوقف بتعارض CAS — أُلغيت الاستعادة حتى لا تختلف البيانات المحلية عن السحابة؛ عالج التعارض أولًا',casConflict:true}); /* 4.88 (7/9) */
 let _pre488;try{_pre488=await preRestoreWrite488(q.user.id);}
 catch(e){return r.status(500).json({error:'تعذر حفظ لقطة مشفرة قبل الاستعادة — أُلغيت الاستعادة حمايةً لبياناتك'});}
 if(!_pre488||!_pre488.durable)return r.status(500).json({error:'لا لقطة دائمة مشفرة قبل الاستعادة (مفتاح بيئة غائب) — أُلغيت الاستعادة؛ اضبط FIN_ENC_KEY في Render ثم أعد المحاولة'}); /* 4.88 (8): لا استعادة بلقطة ذاكرة فقط */
 // a crafted backup must not plant new admins: only the restoring owner keeps admin
 for(const u of data.users)if(u.id!==q.user.id)u.isAdmin=false;
 /* 4.61: الاستعادة لا تزرع صلاحيات موظفين ولا تستبدل كلمة سر/TOTP المالك */
 delete data.staffPerms439;delete data.staffRoles;
 const _ownCur=byId(q.user.id),_ownNew=data.users.find(u=>u.id===q.user.id);
 if(_ownCur&&_ownNew){_ownNew.pass=_ownCur.pass;_ownNew.totpEnabled=_ownCur.totpEnabled;_ownNew.totpSecret=_ownCur.totpSecret;_ownNew.totpPending=null;_ownNew.backupCodesHash=_ownCur.backupCodesHash;}
 const keepSessions=db.sessions,keepMeta=db.sessionMeta,keepFirst=db.firstAdminId,keepStaffPerms=db.staffPerms439,keepStaffRoles=db.staffRoles,keepProc=db.processedReqs,keepSec=db.securityLog,keepAnchor471=db.secAnchor471,keepKill=db.killSwitches;const keepBal470=db.balanceLog,keepAdm470=db.adminLog,keepGrant470=db.grantLog,keepArc481=db.ledgerArchive481;const keepManual485=db.manualTopupSettings,keepAppSet485=db.appSettings,keepAutoBk485=db.secBackups455; /* 4.85 (17): الاستعادة لا تحوّل حساب الشحن اليدوي ولا إعدادات التطبيق ولا تمحو النسخ الدورية */
 delete data.sessions;delete data.sessionMeta;delete data.pushTokens467; /* 4.67 */
 const _prevDb488=db; /* 4.88 (9): استعادة ذرية — أي فشل في المنتصف يرجع للسابق كاملًا */
 try{
 db=Object.assign({users:[],sessions:{},rooms:[],reports:[],dms:[],orders:[],gifts:[],seq:1000,roomSeq:0},data);
 db.sessions=keepSessions;db.sessionMeta=keepMeta;db.staffPerms439=keepStaffPerms;db.staffRoles=keepStaffRoles;db.processedReqs=keepProc;db.securityLog=keepSec;db.secAnchor471=keepAnchor471;db.killSwitches=keepKill;db.balanceLog=keepBal470;db.adminLog=keepAdm470;db.grantLog=keepGrant470;db.ledgerArchive481=keepArc481;if(keepManual485)db.manualTopupSettings=keepManual485;if(keepAppSet485)db.appSettings=keepAppSet485;if(keepAutoBk485)db.secBackups455=keepAutoBk485; /* 4.81 (9) + 4.85 (17) */
 db.seq=Math.max(db.seq||0,...db.users.map(u=>u.id),1000);
 db.firstAdminId=keepFirst||q.user.id;
 normalizeDb();if(typeof rebuildRooms==='function')rebuildRooms();if(typeof ensureExt==='function')ensureExt(true);
 _writeDb465(); /* حفظ محلي فوري داخل العملية الذرية — فشله = رجوع */
 }catch(e){db=_prevDb488;
  try{normalizeDb();if(typeof rebuildRooms==='function')rebuildRooms();if(typeof ensureExt==='function')ensureExt(true);}catch(_){}
  try{if(typeof secLog417==='function')secLog417('backup-restore-rollback',q.user.id,q.user.id,'فشلت الاستعادة في المنتصف ورجعت البيانات السابقة كاملة: '+String(e&&e.message||e).slice(0,120),q.ip,'high');}catch(_){}
  return r.status(500).json({error:'فشلت الاستعادة ورجعت بياناتك السابقة كاملة دون فقدان',rolledBack:true});}
 for(const k in db.sessions)if(k!==tokHash(q.token)){delete db.sessions[k];if(db.sessionMeta)delete db.sessionMeta[k];}for(const sk of io.sockets.sockets.values())if(sk.data.tokenHash&&sk.data.tokenHash!==tokHash(q.token)){try{sk.emit('forceLogout',{reason:'استُعيدت نسخة احتياطية — سجل دخولك من جديد 🔐'});}catch(e){}sk.disconnect(true);}
  restoreLedger463(_before463,q.user.name,q.body.reason);try{if(typeof secLog417==='function')secLog417('backup-restore',q.user.id,q.user.id,'استعادة نسخة (نصية/دورية) '+db.users.length+' مستخدم — '+clean(q.body.reason,200),q.ip,'high');}catch(e){} /* 4.86 */logAdmin(q.user,'restore','users='+db.users.length+' | '+clean(q.body.reason,200));save();broadcastRooms();
 r.json(Object.assign({ok:true,users:db.users.length,preRestoreDurable:!!(_pre488&&_pre488.durable)},extra488||{}));}
app.post('/api/admin/restore',auth,ownerOnly,(q,r)=>doRestore485(q,r,q.body&&q.body.data));
app.post('/api/owner/auto-backup-restore',auth,ownerOnly,(q,r)=>{ /* 4.85 (17): استعادة النسخة الدورية فعليًا، مالك فقط وبنفس فحوص الاستعادة */
 const b=(db.secBackups455||[])[0];
 if(!b)return r.status(404).json({error:'لا نسخة دورية بعد'});
 const k=process.env.FIN_ENC_KEY||process.env.DB_ENC_KEY||'';
 if(k.length<16)return r.status(400).json({error:'مفتاح البيئة غير مضبوط — ما تنفك النسخة'});
 let j;try{const key=crypto.createHash('sha256').update(k).digest();
  const d=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(b.iv,'base64'));d.setAuthTag(Buffer.from(b.tag,'base64'));
  j=JSON.parse(Buffer.concat([d.update(Buffer.from(b.data,'base64')),d.final()]).toString('utf8'));
 }catch(e){return r.status(400).json({error:'تعذر فك النسخة الدورية — المفتاح تغيّر أو النسخة تالفة'});}
 return doRestore485(q,r,j);});
// error handler (reports, never leaks stack)
app.use((err,q,r,next)=>{db.errorLog=db.errorLog||[];db.errorLog.unshift({msg:clean(redact471((err&&err.message)||''),300),path:clean(redact471(String(q.path||'').split('?')[0]),120),at:Date.now()}); /* 4.67: تنقيح سجل الأخطاء */
 db.errorLog=db.errorLog.slice(0,200);save();r.status(500).json({error:'صار خطأ بالخادم'});});

const FIXED=['ملتقى الأحبة','عمار شهد نتالي','ملتقى الأحبة عمار شهد نتالي'];
let rooms=[];
// 4.31.0: delete ownerless rooms (owner missing/deleted). Fixed official
// rooms (ownerId:null, fixed:true) and rooms with a living owner are kept.
// Guard: with zero users loaded we prune nothing, so a partial/failed load
// can never wipe every room.
function pruneOrphanRooms431(){
 if(!Array.isArray(db.rooms)||!db.rooms.length||!Array.isArray(db.users)||!db.users.length)return [];
 const userIds=new Set(db.users.map(u=>u&&u.id));
 const orphans=db.rooms.filter(x=>x&&!x.fixed&&(!x.ownerId||!userIds.has(x.ownerId)));
 if(!orphans.length)return [];
 const ids=new Set(orphans.map(x=>x.id));
 db.rooms=db.rooms.filter(x=>!ids.has(x.id));
 if(db.roomChat&&typeof db.roomChat==='object')for(const id of ids)delete db.roomChat[id];
 for(const u of db.users){
  if(Array.isArray(u.favRooms))u.favRooms=u.favRooms.filter(id=>!ids.has(id));
  if(Array.isArray(u.visitedRooms))u.visitedRooms=u.visitedRooms.filter(id=>!ids.has(id));}
 for(const f of db.families||[])if(f&&ids.has(f.roomId))delete f.roomId;
 try{
  for(const rm of rooms.filter(x=>ids.has(x.id)&&!x.fixed)){
   io.to(rm.id).emit('kicked','حُذف هذا الروم لأنه بلا صاحب');
   for(const sid of Object.keys(rm.users||{})){const sk=io.sockets.sockets.get(sid);if(sk)leaveRoom(sk);}}
  rooms=rooms.filter(x=>!ids.has(x.id)||x.fixed);
 }catch(e){}
 console.log('Pruned '+orphans.length+' ownerless room(s): '+orphans.map(x=>x.name||x.id).join(', '));
 return orphans.map(x=>({id:x.id,name:x.name||x.id}));
}
function rebuildRooms(){
 try{if(pruneOrphanRooms431().length)save();}catch(e){console.error('orphan room prune',e&&e.message);}
 const prev={};for(const r of rooms)prev[r.id]=r;
 db.fixedRooms=(db.fixedRooms&&typeof db.fixedRooms==='object')?db.fixedRooms:{};
  rooms=FIXED.map((name,i)=>{const id='room'+(i+1);const fx=db.fixedRooms[id]||{};
   if(prev[id]){Object.assign(prev[id],{language:prev[id].language||fx.language||'ar',interests:prev[id].interests||fx.interests||[],slowSec:prev[id].slowSec||fx.slowSec||0});return prev[id];}
   const sc=[8,9,12,15,20].includes(fx.seatsCount)?fx.seatsCount:12;
   return {id,name:fx.name||name,ownerId:null,ownerName:'نجم',fixed:true,passHash:fx.passHash||null,bg:fx.bg||'',desc:fx.desc||'',category:fx.category||'عام',cover:fx.cover||'',seatsCount:sc,speakMode:fx.speakMode||'open',entryMode:fx.entryMode||'public',locked:!!fx.locked,suspended:!!fx.suspended,ownerClosed:!!fx.ownerClosed,mods:fx.mods||{},lockedSeats:fx.lockedSeats||[],bannedUsers:fx.bannedUsers||[],micLocksByUser:fx.micLocksByUser||{},micOpenAllowed:fx.micOpenAllowed!==false,micManage:fx.micManage||{},micSeq:fx.micSeq||0,micPolicyBulk:!!fx.micPolicyBulk,micPolicyById:fx.micPolicyById||null,micPolicyByRole:fx.micPolicyByRole||null,micPolicyByRank:fx.micPolicyByRank||0,micPolicyByName:fx.micPolicyByName||'',micPolicyExceptions:fx.micPolicyExceptions||{},modPerms:fx.modPerms||{},cameraAllowed:fx.cameraAllowed!==false,cameraBanned:fx.cameraBanned||{},giftsEnabled:fx.giftsEnabled!==false,bgAnim:!!fx.bgAnim,familyId:fx.familyId||null,visits:fx.visits||0,activity:fx.activity||0,createdAt:fx.createdAt||Date.now(),totalDuration:0,gameScores:{},language:fx.language||'ar',interests:fx.interests||[],slowSec:fx.slowSec||0,chatLocked:!!fx.chatLocked,lockedBy470:fx.lockedBy470||null,chatLockedBy470:fx.chatLockedBy470||null,chatMutedBy470:(fx.chatMutedUntil&&fx.chatMutedUntil>Date.now())?(fx.chatMutedBy470||null):null,slowBy470:fx.slowBy470||null,lockedSeatsBy470:fx.lockedSeatsBy470||{},chatMutedUntil:(fx.chatMutedUntil&&fx.chatMutedUntil>Date.now())?fx.chatMutedUntil:0,cameraPolicyBy478:fx.cameraPolicyBy478||null,adminMutedByUser480:fx.adminMutedByUser480||{},activityLog:Array.isArray(fx.activityLog)?fx.activityLog.slice(0,200):[],seats:Array(sc).fill(null),users:{},muted:{},requests:[],quiz:null,wordGame:null,ludo:null,chatLog:[]};});
 for(const x of db.rooms){if(prev[x.id]){rooms.push(prev[x.id]);continue;}
  const sc=[8,9,12,15,20].includes(x.seatsCount)?x.seatsCount:12;
  rooms.push({id:x.id,name:x.name,ownerId:x.ownerId,ownerName:x.ownerName,fixed:false,familyId:x.familyId||null,passHash:x.passHash,bg:x.bg||'',desc:x.desc||'',category:x.category||'عام',cover:x.cover||'',seatsCount:sc,speakMode:x.speakMode||'open',entryMode:x.entryMode||'public',locked:!!x.locked,suspended:!!x.suspended,ownerClosed:!!x.ownerClosed,mods:x.mods||{},lockedSeats:x.lockedSeats||[],bannedUsers:x.bannedUsers||[],micLocksByUser:x.micLocksByUser||{},micOpenAllowed:x.micOpenAllowed!==false,micManage:x.micManage||{},micSeq:x.micSeq||0,micPolicyBulk:!!x.micPolicyBulk,micPolicyById:x.micPolicyById||null,micPolicyByRole:x.micPolicyByRole||null,micPolicyByRank:x.micPolicyByRank||0,micPolicyByName:x.micPolicyByName||'',micPolicyExceptions:x.micPolicyExceptions||{},modPerms:x.modPerms||{},cameraAllowed:x.cameraAllowed!==false,cameraBanned:x.cameraBanned||{},giftsEnabled:x.giftsEnabled!==false,bgAnim:!!x.bgAnim,visits:x.visits||0,activity:x.activity||0,createdAt:x.createdAt||Date.now(),totalDuration:x.totalDuration||0,language:x.language||'ar',interests:x.interests||[],slowSec:x.slowSec||0,chatLocked:!!x.chatLocked,lockedBy470:x.lockedBy470||null,chatLockedBy470:x.chatLockedBy470||null,chatMutedBy470:(x.chatMutedUntil&&x.chatMutedUntil>Date.now())?(x.chatMutedBy470||null):null,slowBy470:x.slowBy470||null,lockedSeatsBy470:x.lockedSeatsBy470||{},chatMutedUntil:(x.chatMutedUntil&&x.chatMutedUntil>Date.now())?x.chatMutedUntil:0,cameraPolicyBy478:x.cameraPolicyBy478||null,adminMutedByUser480:x.adminMutedByUser480||{},activityLog:Array.isArray(x.activityLog)?x.activityLog.slice(0,200):[],gameScores:{},seats:Array(sc).fill(null),users:{},muted:{},requests:[],quiz:null,wordGame:null,ludo:null});}
 for(const r of rooms){if((!r.chatLog||!r.chatLog.length)&&db.roomChat&&Array.isArray(db.roomChat[r.id]))r.chatLog=db.roomChat[r.id].slice(-500);try{pruneRoomChat456(r);}catch(e){}}
}
rebuildRooms();
const roomList=(viewer)=>{const _pin481=new Set(db.pinnedRooms439||[]);return rooms.filter(r=>{
 const vid=viewer?viewer.id:null,_adm=!!(viewer&&viewer.isAdmin),_own=vid&&r.ownerId===vid;
 if((r.suspended||r.ownerClosed)&&!_own&&!_adm)return false;
 if(r.familyId&&!_own&&!_adm){const f=(db.families||[]).find(x=>x.id===r.familyId);
  if(!f||!(f.members||[]).some(m=>m.userId===vid))return false;}
 if(!vid&&(r.passHash||r.locked||r.familyId||(r.entryMode&&r.entryMode!=='public')))return false;
 return true;}).map(r=>{const _priv=!!r.passHash&&!(viewer&&(r.ownerId===viewer.id||viewer.id===db.firstAdminId)); /* 4.86 */
 const _cnt481=Object.keys(r.users).length,_spk481=r.seats.filter(Boolean).length;
 return {id:r.id,name:r.name,ownerId:r.ownerId,ownerName:r.ownerName,count:_cnt481,speakers:_spk481,pinned:_pin481.has(r.id),score481:(_pin481.has(r.id)?100000:0)+_spk481*1000+_cnt481*100+Math.min(500,r.activity||0)+Math.min(200,Math.floor(Math.log10(1+(r.visits||0))*50)),ownerClosed:!!r.ownerClosed,private:!!r.passHash,fixed:r.fixed,desc:_priv?'':(r.desc||''),category:r.category||'عام',cover:_priv?'':(r.cover||''),seatsCount:r.seatsCount||12,entryMode:r.entryMode||'public',familyId:_priv?null:(r.familyId||null),locked:!!r.locked,suspended:!!r.suspended,visits:_priv?0:(r.visits||0),activity:_priv?0:(r.activity||0),createdAt:r.createdAt||null,language:r.language||'ar',interests:_priv?[]:(r.interests||[]),slowSec:r.slowSec||0,micOpenAllowed:r.micOpenAllowed!==false,chatMutedUntil:r.chatMutedUntil||0,chatLocked:!!r.chatLocked,status:r.suspended?'موقوفة':r.ownerClosed?'مغلقة':r.locked?'مقفلة':r.passHash?'خاصة':'مفتوحة',ownerVip:r.ownerId?vipLevel(byId(r.ownerId)):0,friendsPresent:0};}).sort((a,b)=>b.score481-a.score481||b.count-a.count||String(a.name).localeCompare(String(b.name),'ar'));}; /* 4.81 (12): الدرجة تُحسب مرة واحدة لكل غرفة والتثبيت داخل الترتيب */
const broadcastRooms=()=>{for(const sk of io.sockets.sockets.values())sk.emit('rooms',roomList(sk.data.userId?byId(sk.data.userId):null));};
const findRoom=s=>rooms.find(x=>x.id===s.data.roomId);
const hostId=r=>r.ownerId||(r.seats[0]&&r.users[r.seats[0]]?r.users[r.seats[0]].userId:null);
function sync(r){const _ow433=byId(r.ownerId)||byId(db.firstAdminId);const _sync470={roomId:r.id,roomName:r.name,hostId:hostId(r),ownerId:r.ownerId,ownerName:r.ownerName||(_ow433?_ow433.name:''),ownerAvatar:avatarOf465(_ow433),ownerAvatarEmoji:_ow433?(_ow433.avatarEmoji||''):'',ownerColor:_ow433?(_ow433.color||'#7c3aed'):'#7c3aed',ownerVip:_ow433?vipLevel(_ow433):0,ownerLevel:_ow433?levelOf(_ow433):1,roomNumber:10000+([...String(r.id)].reduce((a,c)=>a+c.charCodeAt(0)*7,0)%89999),fixed:!!r.fixed,bg:r.bg||'',desc:r.desc||'',category:r.category||'عام',cover:r.cover||'',
 seatsCount:r.seatsCount||12,speakMode:r.speakMode||'open',entryMode:r.entryMode||'public',locked:!!r.locked,lockedSeats:r.lockedSeats||[],mods:r.mods||{},modPerms:r.modPerms||{},cameraAllowed:r.cameraAllowed!==false,cameraBanned:r.cameraBanned||{},micOpenAllowed:r.micOpenAllowed!==false,micSeq:r.micSeq||0,micManage:r.micManage||{},count:Object.keys(r.users).length,language:r.language||'ar',interests:r.interests||[],slowSec:r.slowSec||0,chatMutedUntil:r.chatMutedUntil||0,chatLocked:!!r.chatLocked,private:!!r.passHash,
 supporters:roomSupporters436(r),roomPoints:roomPoints436(r),roomLevel:roomLevel436(roomPoints436(r)).level,roomLevelNext:roomLevel436(roomPoints436(r)).next,roomLevelPrev:roomLevel436(roomPoints436(r)).prev,roomBadges:roomBadges436(r,roomPoints436(r),roomLevel436(roomPoints436(r)).level),giftsEnabled:r.giftsEnabled!==false,bgAnim:!!r.bgAnim,gameScores:r.gameScores||{},ludo:ludoPub(r),
 seats:r.seats.map((id,i)=>(id&&r.users[id])?{name:r.users[id].name,userId:r.users[id].userId,color:r.users[id].color,vip:r.users[id].vip||0,muted:!!r.muted[id],micLocked:!!(r.users[id].userId&&r.micLocksByUser&&r.micLocksByUser[r.users[id].userId]),lockedBy:(r.users[id].userId&&r.micLocksByUser&&r.micLocksByUser[r.users[id].userId])?r.micLocksByUser[r.users[id].userId].byName:null,lockedByRole:(r.users[id].userId&&r.micLocksByUser&&r.micLocksByUser[r.users[id].userId])?r.micLocksByUser[r.users[id].userId].byRole:null,micState:(typeof micState418==='function'?micState418(r,id,r.users[id]):'open'),selfMuted:!!(r.users[id]&&r.users[id].selfMuted),speaking:!!r.users[id].speaking,frame:r.users[id].frame||'none',frameCss:r.users[id].frameCss||'',hostBadge:!!r.users[id].hostBadge,title:r.users[id].title||'',level:r.users[id].level||1,avatar:r.users[id].userId?avatarOf465(byId(r.users[id].userId)):'',avatarEmoji:r.users[id].avatarEmoji||'',verified:!!r.users[id].verified,role:roomRole(r,r.users[id].userId),cameraOn:!!r.users[id].cameraOn,locked:(r.lockedSeats||[]).includes(i)}:{locked:(r.lockedSeats||[]).includes(i),empty:true}),seatIds:r.seats,
 users:Object.entries(r.users).map(([id,u])=>({id,name:u.name,userId:u.userId,color:u.color,vip:u.vip||0,seat:u.seat,muted:!!r.muted[id],micLocked:!!(u.userId&&r.micLocksByUser&&r.micLocksByUser[u.userId]),lockedBy:(u.userId&&r.micLocksByUser&&r.micLocksByUser[u.userId])?r.micLocksByUser[u.userId].byName:null,lockedByRole:(u.userId&&r.micLocksByUser&&r.micLocksByUser[u.userId])?r.micLocksByUser[u.userId].byRole:null,micState:(typeof micState418==='function'?micState418(r,id,u):'open'),selfMuted:!!(r.users[id]&&r.users[id].selfMuted),speaking:!!u.speaking,hand:!!u.hand,frame:u.frame||'none',frameCss:u.frameCss||'',hostBadge:!!u.hostBadge,title:u.title||'',level:u.level||1,avatar:u.userId?avatarOf465(byId(u.userId)):'',avatarEmoji:u.avatarEmoji||'',role:roomRole(r,u.userId),cameraOn:!!u.cameraOn})),requests:r.requests};for(const _sid470 of Object.keys(r.users)){const _sk470=io.sockets.sockets.get(_sid470);if(!_sk470)continue;const _uid470=_sk470.data.userId;const _full470=canOwner(r,_uid470)||canPerm432(r,_uid470,'mods');_sk470.emit('sync',Object.assign({},_sync470,{modPerms:_full470?(r.modPerms||{}):(_uid470&&r.modPerms&&r.modPerms[_uid470]?{[_uid470]:r.modPerms[_uid470]}:{}),cameraBanned:(canOwner(r,_uid470)||canPerm432(r,_uid470,'camera'))?(r.cameraBanned||{}):(_uid470&&r.cameraBanned&&r.cameraBanned[_uid470]?{[_uid470]:true}:{}),micManage:_full470?(r.micManage||{}):(_uid470&&r.micManage&&r.micManage[_uid470]?{[_uid470]:true}:{})}));}} /* 4.70 (122): خريطة الصلاحيات لا تُبث للجميع */
function persistRoomMeta(r){if(!r)return;
 const fields={name:r.name,desc:r.desc,category:r.category,speakMode:r.speakMode,entryMode:r.entryMode,cover:r.cover,passHash:r.passHash,seatsCount:r.seatsCount,bg:r.bg,locked:r.locked,language:r.language||'ar',interests:r.interests||[],slowSec:r.slowSec||0,chatLocked:!!r.chatLocked,lockedBy470:r.lockedBy470||null,chatLockedBy470:r.chatLockedBy470||null,chatMutedBy470:r.chatMutedBy470||null,slowBy470:r.slowBy470||null,lockedSeatsBy470:r.lockedSeatsBy470||{},chatMutedUntil:(r.chatMutedUntil&&r.chatMutedUntil>Date.now())?r.chatMutedUntil:0,cameraPolicyBy478:r.cameraPolicyBy478||null,adminMutedByUser480:r.adminMutedByUser480||{},bannedBy486:r.bannedBy486||{},cameraBannedBy486:r.cameraBannedBy486||{},cameraBanned:r.cameraBanned||{},bannedUsers:r.bannedUsers||[],activityLog:(r.activityLog||[]).slice(0,200),mods:r.mods||{},lockedSeats:r.lockedSeats||[],bannedUsers:r.bannedUsers||[],micLocksByUser:r.micLocksByUser||{},micOpenAllowed:r.micOpenAllowed!==false,micManage:r.micManage||{},micSeq:r.micSeq||0,micPolicyBulk:!!r.micPolicyBulk,micPolicyById:r.micPolicyById||null,micPolicyByRole:r.micPolicyByRole||null,micPolicyByRank:r.micPolicyByRank||0,micPolicyByName:r.micPolicyByName||'',micPolicyExceptions:r.micPolicyExceptions||{},modPerms:r.modPerms||{},cameraAllowed:r.cameraAllowed!==false,cameraBanned:r.cameraBanned||{},giftsEnabled:r.giftsEnabled!==false,bgAnim:!!r.bgAnim,familyId:r.familyId||null,suspended:!!r.suspended,ownerClosed:!!r.ownerClosed};
 if(r.fixed){db.fixedRooms=db.fixedRooms||{};db.fixedRooms[r.id]=Object.assign({},db.fixedRooms[r.id]||{},fields);}
 else{const meta=db.rooms.find(x=>x.id===r.id);if(meta)Object.assign(meta,fields);}
 save();}
function leaveRoom(s){const r=findRoom(s);if(!r)return;const u=r.users[s.id];if(u&&u.joinedAt)r.totalDuration=(r.totalDuration||0)+(Date.now()-u.joinedAt);
 if(u&&typeof micLog418==='function')micLog418(r,s,u.seat!==null&&u.seat!==undefined?'seat-down-leave':'leave',u,'خروج من الروم');
 if(u&&u.seat!==null&&u.seat!==undefined){r.seats[u.seat]=null;
  if(u.userId){r._seatGrace=r._seatGrace||{};r._seatGrace[u.userId]={seat:u.seat,until:Date.now()+120000};}}
 delete r.users[s.id];delete r.muted[s.id];
 s.data._micOpenReq=null;
 r.requests=r.requests.filter(x=>x.socketId!==s.id);ludoLeave(r,s);s.leave(r.id);s.data.roomId=null;sync(r);broadcastRooms();}
function gameEnabled(id){return !(db.gameSettings&&db.gameSettings[id]===false);}
const QUESTIONS=[
 ['عاصمة السعودية؟',['الرياض','جدة','مكة'],0,'ثقافة'],['كم عدد أيام الأسبوع؟',['5','7','10'],1,'عام'],['أكبر كوكب؟',['الأرض','المريخ','المشتري'],2,'ثقافة'],
 ['لون السماء الصافية؟',['أزرق','أخضر','أحمر'],0,'عام'],['كم 5+7؟',['10','12','14'],1,'ألعاب'],['أسرع حيوان بري؟',['الأسد','الفهد','الحصان'],1,'ثقافة'],
 ['عاصمة مصر؟',['القاهرة','الإسكندرية','الجيزة'],0,'ثقافة'],['كم شهر بالسنة؟',['10','11','12'],2,'عام'],['أكبر محيط؟',['الأطلسي','الهادئ','الهندي'],1,'ثقافة'],
 ['لون الليمون؟',['أصفر','بنفسجي','أسود'],0,'عام'],['كم 9×9؟',['72','81','99'],1,'ألعاب'],['أطول نهر بالعالم؟',['النيل','الأمازون','الفرات'],0,'ثقافة'],
 ['كم لاعب بفريق كرة القدم بالملعب؟',['9','10','11'],2,'رياضة'],['أول سورة بالمصحف؟',['البقرة','الفاتحة','الإخلاص'],1,'ثقافة'],
 ['مخترع المصباح الكهربائي؟',['نيوتن','إديسون','أينشتاين'],1,'ثقافة'],['كم 100÷4؟',['20','25','40'],1,'ألعاب'],
 ['عاصمة اليابان؟',['سيول','طوكيو','بكين'],1,'ثقافة'],['أقرب كوكب للشمس؟',['عطارد','الزهرة','الأرض'],0,'ثقافة'],
 ['كم عدد ألوان قوس قزح؟',['5','6','7'],2,'عام'], ['أكبر قارة؟',['أفريقيا','آسيا','أوروبا'],1,'ثقافة'],
 ['كم لاعب بفريق كرة السلة بالملعب؟',['4','5','6'],1,'رياضة'],['كل كم سنة كأس العالم؟',['2','3','4'],2,'رياضة'],
 ['كم دقيقة مباراة كرة القدم؟',['80','90','100'],1,'رياضة'],['رياضة التنس تُلعب بـ؟',['مضرب','عصا','قدم فقط'],0,'رياضة'],
 ['كم حلقة بشعار الأولمبياد؟',['4','5','6'],1,'رياضة'],['أسرع سباق جري أولمبي؟',['100 متر','400 متر','ماراثون'],0,'رياضة'],
 ['عاصمة فرنسا؟',['لندن','باريس','روما'],1,'ثقافة'],['كم 15×3؟',['35','45','55'],1,'ألعاب'],
 ['لون البحر؟',['أزرق','أصفر','وردي'],0,'عام'],['أول شهر هجري؟',['رمضان','محرم','شوال'],1,'ثقافة']];
const WORDS=[['قهوة','مشروب عربي مشهور'],['مطر','ينزل من السحاب'],['قمر','يضيء الليل'],['بحر','ماء واسع ومالح'],['كتاب','تقرأ فيه'],['سيارة','وسيلة نقل'],['وردة','زهرة جميلة'],['نجم','يلمع بالسماء'],['باب','تدخل منه'],['شمس','تشرق كل صباح']];

// ===== Ludo (اللودو الأصلي) — server-authoritative, inside rooms =====
const LUDO_COLORS=[{id:'red',name:'الأحمر',hex:'#e11d48',offset:0},{id:'green',name:'الأخضر',hex:'#16a34a',offset:13},
 {id:'yellow',name:'الأصفر',hex:'#ca8a04',offset:26},{id:'blue',name:'الأزرق',hex:'#2563eb',offset:39}];
const LUDO_SAFE=[0,8,13,21,26,34,39,47]; // start squares + star squares
function ludoPub(r){const g=r.ludo;if(!g)return null;
 return {phase:g.phase,creatorSocketId:g.creatorSocketId,creatorUserId:g.creatorUserId,turn:g.turn,dice:g.dice,
  movable:g.movable||[],winner:g.winner||null,lastEvent:g.lastEvent||'',
  players:g.players.map((pl,i)=>({idx:i,socketId:pl.socketId,userId:pl.userId,name:pl.name,
   color:LUDO_COLORS[pl.color].id,colorName:LUDO_COLORS[pl.color].name,hex:LUDO_COLORS[pl.color].hex,
   pieces:pl.pieces.slice(),finished:pl.pieces.filter(x=>x===56).length,connected:pl.connected!==false,out:!!pl.out}))};}
function ludoEmit(r){io.to(r.id).emit('ludo',ludoPub(r));}
function ludoChat(r,text){io.to(r.id).emit('chat',{name:'🎲 لودو',text});}
function ludoMovable(pl,dice){const out=[];pl.pieces.forEach((pos,i)=>{if(pos===56)return;
 if(pos===-1){if(dice===6)out.push(i);}else if(pos+dice<=56)out.push(i);});return out;}
function ludoNextTurn(r,extra){const g=r.ludo;if(!g||g.phase==='finished')return;
 g.dice=null;g.movable=[];g.phase='rolling';g.sixStreak=extra?(g.sixStreak||0):0;
 if(extra&&!g.players[g.turn].out)return;
 const n=g.players.length;
 for(let k=0;k<n;k++){g.turn=(g.turn+1)%n;if(!g.players[g.turn].out)return;}}
function ludoFinish(r,pl,reason){const g=r.ludo;g.phase='finished';g.dice=null;g.movable=[];
 g.winner={idx:g.players.indexOf(pl),name:pl.name,color:LUDO_COLORS[pl.color].id};
 g.lastEvent='🏆 فاز '+pl.name+' بلعبة اللودو'+(reason?' ('+reason+')':'');
 const _wd463=String(reason||'').includes('انسحاب');if(pl.userId&&!_wd463){const u=byId(pl.userId);if(u){u.points=(u.points||0)+50;addXp(u,50);save();}}
 r.gameScores=r.gameScores||{};r.gameScores[pl.userId||pl.name]=(r.gameScores[pl.userId||pl.name]||0)+50;
 r.activity=(r.activity||0)+5;
 db.matchResults=db.matchResults||[];db.matchResults.unshift({id:'match'+Date.now(),game:'ludo',roomId:r.id,roomName:r.name,winner:pl.name,winnerId:pl.userId||null,players:g.players.map(x=>x.name),at:Date.now()});db.matchResults=db.matchResults.slice(0,500);save();
 ludoChat(r,g.lastEvent+(_wd463?' (بدون مكافأة انسحاب)':' +50 نقطة خبرة 🎉'));ludoEmit(r);sync(r);}
function ludoLeave(r,s){const g=r.ludo;if(!g)return;
 const i=g.players.findIndex(pl=>pl.socketId===s.id);if(i<0)return;
 if(g.phase==='lobby'){g.players.splice(i,1);g.players.forEach((pl,k)=>pl.color=k);
  if(!g.players.length)r.ludo=null;
  else if(g.creatorSocketId===s.id){g.creatorSocketId=g.players[0].socketId;g.creatorUserId=g.players[0].userId;}
  ludoEmit(r);return;}
 if(g.phase==='finished')return;
 const pl=g.players[i];pl.out=true;pl.connected=false;pl.pieces=[-1,-1,-1,-1];
 g.lastEvent=pl.name+' انسحب من لعبة اللودو';
 const alive=g.players.filter(x=>!x.out);
 if(alive.length===1){ludoFinish(r,alive[0],'انسحاب الباقين');return;}
 if(g.turn===i)ludoNextTurn(r,false);
 ludoChat(r,g.lastEvent);ludoEmit(r);}
function ludoStartGame(r){const g=r.ludo;if(!g)return;
 g.players.forEach(pl=>{pl.pieces=[-1,-1,-1,-1];pl.out=false;pl.connected=true;});
 g.phase='rolling';g.turn=0;g.dice=null;g.movable=[];g.winner=null;g.sixStreak=0;
 g.lastEvent='بدأت لعبة اللودو 🎲 دور '+g.players[0].name;
 r.activity=(r.activity||0)+3;
 ludoChat(r,g.lastEvent+' — اللاعبون: '+g.players.map(pl=>pl.name+' ('+LUDO_COLORS[pl.color].name+')').join('، '));
 ludoEmit(r);}
function _magicHead418(v){try{const b64=String(v).split(',')[1]||'';return Buffer.from(b64.slice(0,96),'base64');}catch(e){return Buffer.alloc(0);}}
function _is418(buf,bytes,off){off=off||0;if(buf.length<off+bytes.length)return false;for(let i=0;i<bytes.length;i++)if(buf[off+i]!==bytes[i])return false;return true;}
function _ascii418(buf,str,off){off=off||0;if(buf.length<off+str.length)return false;for(let i=0;i<str.length;i++)if(buf[off+i]!==str.charCodeAt(i))return false;return true;}
function _polyglot472(v){try{const t=Buffer.from(String(v).split(',')[1]||'','base64').toString('latin1').toLowerCase();
 return /<script|<\?php|<html|<svg|<body|<iframe|<object|<embed|javascript\s*:|onerror\s*=|onload\s*=/.test(t);}catch(e){return true;}}
const validGiftMedia451=v=>validImg(v)||(typeof v==='string'&&v.length<900000&&/^data:video\/(mp4|webm);base64,[A-Za-z0-9+/=]+$/.test(v)&&(()=>{const hd=_magicHead418(v);if(_polyglot472(v))return false;return v.startsWith('data:video/mp4')?_ascii418(hd,'ftyp',4):_is418(hd,[0x1a,0x45,0xdf,0xa3]);})());
const validImg=v=>{if(!(typeof v==='string'&&v.length<900000&&/^data:image\/(jpeg|jpg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(v)))return false;
 const type=v.slice(11,v.indexOf(';'));const h=_magicHead418(v);
 /* 4.71 (136-140): رفض متعدد الأشكال (سكريبت داخل صورة) وقنابل الأبعاد */
 if(_polyglot472(v))return false; /* 4.72 (141-150): polyglot أوسع */
 if(type==='jpeg'||type==='jpg'){if(!_is418(h,[0xff,0xd8,0xff]))return false;
  try{const b=Buffer.from(v.split(',')[1]||'','base64');let o=2;
   while(o+9<b.length){if(b[o]!==0xff){o++;continue;}const m=b[o+1];
    if(m>=0xc0&&m<=0xcf&&m!==0xc4&&m!==0xc8&&m!==0xcc){const hh=b.readUInt16BE(o+5),w=b.readUInt16BE(o+7);return w>0&&hh>0&&w<=4096&&hh<=4096&&w*hh<=16777216;}
    if(m===0xd9||m===0xda)break;const len=b.readUInt16BE(o+2);if(len<2)break;o+=2+len;}
   return false;}catch(e){return false;}} /* 4.85 (14): JPEG بلا أبعاد مقروءة مرفوض */
 if(type==='png'){if(!_is418(h,[0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a])||h.length<24)return false;
  const w=h.readUInt32BE(16),hh=h.readUInt32BE(20);return w>0&&hh>0&&w<=4096&&hh<=4096&&w*hh<=16777216;}
 if(type==='gif'){if(!_ascii418(h,'GIF8')||h.length<10)return false;
  const w=h.readUInt16LE(6),hh=h.readUInt16LE(8);return w>0&&hh>0&&w<=4096&&hh<=4096&&w*hh<=16777216;}
 if(type==='webp'){if(!_ascii418(h,'RIFF')||!_ascii418(h,'WEBP',8))return false;
  try{const b=Buffer.from(v.split(',')[1]||'','base64');const tag=b.toString('latin1',12,16);let w=0,hh=0;
   if(tag==='VP8X'&&b.length>=30){w=1+(b[24]|b[25]<<8|b[26]<<16);hh=1+(b[27]|b[28]<<8|b[29]<<16);}
   else if(tag==='VP8L'&&b.length>=25){const x=b.readUInt32LE(21);w=1+(x&0x3fff);hh=1+((x>>14)&0x3fff);}
   else if(tag==='VP8 '&&b.length>=30){w=b.readUInt16LE(26)&0x3fff;hh=b.readUInt16LE(28)&0x3fff;}
   else return false; /* 4.73 (151-159): WebP بترويسة فقط/ناقص يُرفض */
   return w>0&&hh>0&&w<=4096&&hh<=4096&&w*hh<=16777216;}catch(e){return false;}} /* 4.71-review: أبعاد WebP */
 return false;};
const validAudio=v=>{if(!(typeof v==='string'&&v.length<1500000&&/^data:audio\/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=]+$/.test(v)))return false;
 const type=v.slice(11,v.indexOf(';'));const h=_magicHead418(v);if(_polyglot472(v))return false;
 if(type.includes('mpeg')||type.includes('mp3'))return _ascii418(h,'ID3')||_is418(h,[0xff,0xfb])||_is418(h,[0xff,0xf3])||_is418(h,[0xff,0xf2]);
 if(type.includes('ogg'))return _ascii418(h,'OggS');
 if(type.includes('webm'))return _is418(h,[0x1a,0x45,0xdf,0xa3]);
 if(type.includes('wav'))return _ascii418(h,'RIFF')&&_ascii418(h,'WAVE',8);
 if(type.includes('mp4')||type.includes('m4a')||type.includes('aac'))return _ascii418(h,'ftyp',4)||_is418(h,[0xff,0xf1])||_is418(h,[0xff,0xf9]);
 return false;};
// DM permission: follow relationship (either direction) enables private chat per privacy.dmFrom
/* 4.82 (8/9): فئات عمر مركزية — قاصر معروف لا يراسل بالغًا ولا مجهول العمر، ومجهول العمر لا يراسل بالغًا إلا صديقًا أو بقبول طلب صريح */
function ageCat482(u){const a=u?+u.age:0;if(a>=13&&a<18)return 'minor';if(a>=18)return 'adult';return 'unknown';}
function agePairBlock482(a,b){const x=ageCat482(a),y=ageCat482(b);return (x==='minor')!==(y==='minor');}
function ageUnknownAdult482(a,b){const x=ageCat482(a),y=ageCat482(b);return (x==='unknown'&&y==='adult')||(x==='adult'&&y==='unknown');}
function dmAllowed(sender,target){
 if(!sender||!target||sender.id===target.id)return false;
 if((target.blocked||[]).includes(sender.id)||(sender.blocked||[]).includes(target.id))return false;
 if(agePairBlock482(sender,target))return false; /* 4.82 (8) */
 if(ageCat482(sender)==='unknown'||ageCat482(target)==='unknown')return false; /* 4.82 (9): مجهول العمر لا يراسل خاصًا حتى يضبط عمره */
 let mode=(target.privacy&&target.privacy.dmFrom)||((target.privacy&&target.privacy.allowDm===false)?'friends':'all');
 if(ageCat482(target)==='minor'&&(mode==='all'||mode==='follow'))mode='friends'; /* 4.82 (10): سقف خصوصية القاصر فعليًا أصدقاء */
 if(mode==='none')return false; // 'none' is absolute, even inside an existing conversation
 if((target.dmApproved||[]).includes(sender.id)&&(mode!=='friends'||(((target.dmApprovedAt479||{})[sender.id]||0)>0&&((target.dmApprovedAt479||{})[sender.id]||0)>=((target.privacy&&target.privacy.dmFromAt479)||0))))return true; /* 4.79: قبول صريح بعد التشديد يفعّل المراسلة، وقبول قديم قبل تشديد friends لا يتجاوزه */
 if(mode!=='friends'&&ageCat482(target)==='adult'&&db.dms.some(m=>!m.groupId&&m.from===target.id&&m.to===sender.id))return true; // reply inside existing conversation (تشديد friends يسري)
 const isFriend=(target.friends||[]).includes(sender.id)||(sender.friends||[]).includes(target.id);
 if(mode==='all')return true;
 if(mode==='friends')return isFriend;
 // 'follow': sender follows target OR target follows sender (followed can message follower and vice versa); friends too
 return isFriend||(sender.following||[]).includes(target.id)||(target.following||[]).includes(sender.id);
}
function guestName418(raw){
 let n=clean(raw,24).replace(/^ضيف\s*/,'').trim();
 if(!n)n='زائر';
 const taken=db.users.some(u=>normName485(u.name)===normName485(n)||u.username===n.toLowerCase())||reservedName485(n);
 if(taken)n='زائر';
 return 'ضيف '+n;}
function dmDenyReason(sender,target){
 if(!sender)return 'guest';
 if(!target||sender.id===target.id)return 'self';
 if((target.blocked||[]).includes(sender.id)||(sender.blocked||[]).includes(target.id))return 'blocked';
 let mode=(target.privacy&&target.privacy.dmFrom)||((target.privacy&&target.privacy.allowDm===false)?'friends':'all');
 if(ageCat482(target)==='minor'&&(mode==='all'||mode==='follow'))mode='friends'; /* 4.82 (10) */
 if(mode==='none')return 'none';
 if(agePairBlock482(sender,target))return 'age'; /* 4.82 (8) */
 if(ageCat482(sender)==='unknown'||ageCat482(target)==='unknown')return 'ageVerify'; /* 4.82 (9) */
 if(dmAllowed(sender,target))return null;
 return mode; // 'follow' or 'friends'
}
function groupMsgVisible479(m,viewer){if(!m||!viewer)return false;if(m.from===viewer.id)return true;const g=(db.groupChats||[]).find(x=>x.id===m.groupId);if(!g||!(g.members||[]).includes(viewer.id))return false;const ja=g.joinedAt479&&g.joinedAt479[viewer.id];if(ja&&m.at<ja)return false;return dmAllowed(byId(m.from),viewer);} /* 4.79: رؤية رسالة المجموعة واحدة في القراءة/البحث/التصدير/القائمة، ولا تاريخ قبل الانضمام */
function sanitizeReply479(m,viewer){if(!m||!m.replyTo||!viewer)return null;const src=db.dms.find(x=>String(x.id)===String(m.replyTo.id));
 if(src&&((src.deletedFor||[]).includes(viewer.id)||(src.deletedFor||[]).includes(src.from)))return{id:m.replyTo.id,name:'',text:'رسالة محذوفة'};
 if(src&&src.groupId&&src.from!==viewer.id&&!groupMsgVisible479(src,viewer))return{id:m.replyTo.id,name:'',text:'🔒 رسالة خاصة'};
 return m.replyTo;} /* 4.79: الاقتباس لا يسرّب محذوفًا ولا رسالة محجوبة عن القارئ */
const DM_DENY_TEXT={guest:'سجّل دخولك أول عشان ترسل رسالة خاصة',self:'ما تقدر تراسل نفسك',blocked:'ما تقدر تراسل هذا الشخص (فيه حظر بينكم) 🚫',none:'هذا الشخص مقفل الرسائل الخاصة 🔒',age:'ما تقدر تراسل هذا الشخص بسبب اختلاف الفئة العمرية',follow:'هذا الشخص يستقبل الخاص من المتابِعين فقط — تابعه أول ثم أرسل له ➕',friends:'هذا الشخص يستقبل الخاص من الأصدقاء فقط — أرسل له طلب صداقة أول 👥',ageVerify:'عمر أحدكما غير مسجل — اضبط العمر من الملف أول عشان تشتغل الرسائل الخاصة 🛡️'}; /* 4.82 (9) */
const _guestConnHits=new Map();function sockIp455(s){try{const parts=String((s.handshake&&s.handshake.headers&&s.handshake.headers['x-forwarded-for'])||'').split(',').map(x=>x.trim()).filter(Boolean);return parts.length?parts[parts.length-1]:String((s.handshake&&s.handshake.address)||'');}catch(e){return '';}} /* 4.61: آخر قيمة XFF يضيفها البروكسي، لا الأولى القابلة للحقن */
io.on('connection',s=>{
 const _on=s.on.bind(s);
 try{const _ip=sockIp455(s);const _nowC=Date.now();
  const _arr=(_guestConnHits.get(_ip)||[]).filter(x=>_nowC-x<60000);
  _arr.push(_nowC);_guestConnHits.set(_ip,_arr);
  if(_guestConnHits.size>5000)_guestConnHits.clear();
  if(_arr.length>60){s.emit('roomError','اتصالات كثيرة بسرعة، انتظر شوي');s.disconnect(true);return;}
 }catch(e){}
 s.on=(ev,fn)=>_on(ev,(...a)=>{try{const r=fn(...a);if(r&&r.catch)r.catch(e=>console.error('socket',ev,e&&e.message));}catch(e){console.error('socket',ev,e&&e.message);}});
 const token=(s.handshake.auth&&s.handshake.auth.token)||parseCookies477(s.handshake.headers&&s.handshake.headers.cookie)[SESS_COOKIE477]||''; /* 4.77: كوكي HttpOnly في handshake */const uid=(token&&!sessionExpired(token)&&!(typeof sessionIdleExpired418==='function'&&sessionIdleExpired418(token)))?db.sessions[tokHash(token)]:null;let me=uid&&byId(uid);if(me&&(me.suspended||(me.selfSuspendedUntil&&me.selfSuspendedUntil>Date.now()))){s.emit('roomError','حسابك موقوف مؤقتًا');s.disconnect(true);return;}
 s.data={roomId:null,tokenHash:token?tokHash(token):null,userId:me?me.id:null,name:me?me.name:'ضيف',color:me?me.color:'#888',vip:me?vipLevel(me):0,isAdmin:!!(me&&me.isAdmin),lastChat:0};
 function broadcastActive(){const seen={};for(const x of io.sockets.sockets.values())if(x.data.userId)seen[x.data.userId]={id:x.data.userId,name:x.data.name,color:x.data.color,vip:x.data.vip||0};io.emit('active',Object.values(seen).filter(x=>{const _u=byId(x.id);return !_u||onlineVisible465(_u);}).sort((a,b)=>(b.vip||0)-(a.vip||0)));}
 s.emit('rooms',roomList(me));broadcastActive();
 if(me){let _deliveredAny=false;for(const m of db.dms){if(m.to===me.id&&!m.groupId&&!m.deliveredAt){m.deliveredAt=Date.now();_deliveredAny=true;
   for(const x of io.sockets.sockets.values())if(x.data.userId===m.from)x.emit('dmDelivered',{id:m.id,by:me.id,at:m.deliveredAt});}}
  const prev=me.lastSeen||0;me.lastSeen=Date.now();save();
  if(Date.now()-prev>3600000&&onlineVisible465(me))for(const fid of (me.friends||[]))notify(fid,'صديقك '+me.name+' صار متصل الآن 🟢','friend');}
 s.on('setName',n=>{if(!s.data.userId)s.data.name=guestName418(n);});
 s.on('createRoom',(p,ack)=>{if(!s.data.userId)return ack&&ack({ok:false,error:'سجل دخولك لإنشاء روم'});
   if(db.rooms.filter(x=>x.ownerId===s.data.userId).length>=5&&!s.data.isAdmin)return ack&&ack({ok:false,error:'عندك 5 رومات، احذف روم قبل إنشاء جديد'});
  const name=clean(p&&p.name,40);if(!name)return ack&&ack({ok:false,error:'اكتب اسم الروم'});
  const sc=[8,9,12,15,20].includes(+p.seatsCount)?+p.seatsCount:12;
  const cover=(typeof p.cover==='string'&&validImg(p.cover))?p.cover:'';
  const bgv=String(p.bg||'');const bg=(BG_CATALOG.some(b=>b.id===bgv)||(validImg(bgv)))?bgv:'';
  const id='room-'+(++db.roomSeq)+'-'+Date.now().toString(36);
  const _code457=String(p.password||'').trim();if(_code457&&(_code457.length<6||_code457.length>50))return ack&&ack({ok:false,error:'رمز الروم من 6 إلى 50 رقم/حرف 🔐'});
  const meta={id,name,ownerId:s.data.userId,ownerName:s.data.name,passHash:_code457?hash(_code457):null,chatLocked:false,
   desc:clean(p.desc,160),category:(CATEGORIES.includes(p.category)||((db.content&&db.content.categories)||[]).includes(p.category))?p.category:'عام',cover,bg,seatsCount:sc,
   speakMode:p.speakMode==='request'?'request':'open',entryMode:p.entryMode==='friends'?'friends':'public',locked:false,suspended:false,mods:{},modPerms:{},cameraAllowed:true,cameraBanned:{},lockedSeats:[],visits:0,activity:0,createdAt:Date.now(),totalDuration:0,language:['ar','en','ur','hi','bn','tl','id','ms','tr','fr','es','pt','ru','zh','am','so'].includes(p.language)?p.language:'ar',interests:(Array.isArray(p.interests)?p.interests:String(p.interests||'').split(',')).map(x=>clean(x,30)).filter(Boolean).slice(0,8),slowSec:0};
  db.rooms.push(meta);save();rooms.push({...meta,fixed:false,gameScores:{},seats:Array(sc).fill(null),users:{},muted:{},requests:[],quiz:null,wordGame:null,ludo:null});
  const meU=byId(s.data.userId);if(meU)addXp(meU,10);
  broadcastRooms();ack&&ack({ok:true,room:{id,name}});});
 s.on('join',(p,ack)=>{const r=rooms.find(x=>x.id===(p&&p.roomId));if(!r)return ack&&ack({ok:false,error:'الروم غير موجود'});
  const _alreadyIn423=s.data.roomId===r.id&&!!r.users[s.id];
  /* emergency rooms stop blocks NEW entries only; members already inside
     (client re-emits join on enter/reconnect) must not be thrown out */
  if(!_alreadyIn423&&db.killSwitches&&db.killSwitches.rooms&&s.data.userId!==db.firstAdminId)return ack&&ack({ok:false,error:'الرومات موقوفة مؤقتًا من المالك من مركز الأمان'}); 
  const _nowJ=Date.now();s.data.joinTimes=(s.data.joinTimes||[]).filter(t=>_nowJ-t<60000);
  if(!_alreadyIn423&&(s.data.joinTimes.length>=20||(s.data.userId&&!acctRate468('join:'+s.data.userId,20,60000))))return ack&&ack({ok:false,error:'دخول وخروج كثير بسرعة، انتظر شوي'});
  if(!_alreadyIn423)s.data.joinTimes.push(_nowJ);
  if(!s.data.userId){db.guestBans=db.guestBans||{};
   const _ip=sockIp455(s);
   const _gb=db.guestBans[r.id+'|'+_ip];
   if(_gb&&_gb.until>_nowJ)return ack&&ack({ok:false,error:'أنت محظور مؤقتًا من هذا الروم 🚫'});
   const _sb473=(db.suspendIps473||{})[_ip];if(_sb473&&_sb473.until>_nowJ){const _su473=byId(_sb473.userId);if(_su473&&_su473.suspended)return ack&&ack({ok:false,error:'هذا الاتصال موقوف من الإدارة — سجل دخولك بحسابك بعد فك الإيقاف ⛔'});}} /* 4.73 */
  const alreadyIn=s.data.roomId===r.id&&!!r.users[s.id];
  if(!alreadyIn&&r.suspended&&!(s.data.userId&&r.ownerId===s.data.userId)&&s.data.userId!==db.firstAdminId)return ack&&ack({ok:false,error:'هذا الروم موقوف من الإدارة'});
   if(!alreadyIn&&r.ownerClosed&&!(s.data.userId&&r.ownerId===s.data.userId)&&s.data.userId!==db.firstAdminId)return ack&&ack({ok:false,error:'هذا الروم مغلق من صاحبه'});
  if(!alreadyIn&&s.data.userId&&(r.bannedUsers||[]).includes(s.data.userId)&&s.data.userId!==db.firstAdminId)return ack&&ack({ok:false,error:'أنت محظور من هذا الروم 🚫'});
  if(!alreadyIn&&r.familyId&&s.data.userId!==db.firstAdminId&&!(s.data.userId&&r.ownerId===s.data.userId)){const _fam=(db.families||[]).find(f=>f.id===r.familyId);if(!_fam||!s.data.userId||!_fam.members.some(m=>m.userId===s.data.userId))return ack&&ack({ok:false,error:'هذه غرفة عائلة خاصة بأعضائها 👨‍👩‍👧'});}
  if(!alreadyIn&&Object.keys(r.users).length>=200)return ack&&ack({ok:false,error:'الروم ممتلئ الحين'});if(!alreadyIn&&r.locked&&!canOwner(r,s.data.userId)&&!(canPerm432(r,s.data.userId,'room')&&canUndoDecision470(r,s.data.userId,r.lockedBy470)))return ack&&ack({ok:false,error:'الروم مقفل من صاحبه'}); /* 4.70 (121) */
   if(!alreadyIn&&r.entryMode==='friends'&&!(s.data.userId&&r.ownerId===s.data.userId)&&s.data.userId!==db.firstAdminId){const ow=byId(r.ownerId||db.firstAdminId);if(!s.data.userId||!(ow&&(ow.friends||[]).includes(s.data.userId)))return ack&&ack({ok:false,error:'هذا الروم لأصدقاء صاحبه فقط 👥'});}
  if(!alreadyIn&&s.data.userId&&r._kickCool455&&r._kickCool455[s.data.userId]>Date.now()&&s.data.userId!==db.firstAdminId)return ack&&ack({ok:false,error:'انطردت من الروم، انتظر دقيقة قبل الرجوع 🚪'});
  if(!alreadyIn&&s.data.userId&&r.ownerId&&r.ownerId!==s.data.userId&&s.data.userId!==db.firstAdminId){const _owB=byId(r.ownerId),_meB=byId(s.data.userId);if(_owB&&_meB&&((_owB.blocked||[]).includes(s.data.userId)||(_meB.blocked||[]).includes(r.ownerId)))return ack&&ack({ok:false,error:'ما تقدر تدخل روم هذا الشخص (فيه حظر بينكم) 🚫'});}
  if(!alreadyIn&&r.category==='18+'){const mu=s.data.userId?byId(s.data.userId):null;if(!mu||!mu.age||mu.age<18)return ack&&ack({ok:false,error:'هذا الروم للبالغين فقط'});}
  if(!alreadyIn&&r.passHash&&!canOwner(r,s.data.userId)){
   const _pk=r.id+'|'+(s.data.userId||(sockIp455(s)||s.id));
   db.roomPassFails=db.roomPassFails||{};const _pf=db.roomPassFails[_pk]||{n:0,until:0};
   const _gf0=(db.roomPassFails[r.id+'|*']||{});const _trusted471=!!(s.data.userId&&((r.mods&&r.mods[s.data.userId])||((byId(r.ownerId)||{}).friends||[]).includes(s.data.userId))); /* 4.71: القفل الجماعي لا يحجب المشرفين/أصدقاء صاحب الروم */
   if((_pf.until&&_pf.until>Date.now())||(!_trusted471&&_gf0.until&&_gf0.until>Date.now()))return ack&&ack({ok:false,error:'محاولات رمز كثيرة، انتظر 10 دقائق',needPass:true,locked:true});
   if(!verify(String(p.password||''),r.passHash)){_pf.n=(_pf.n||0)+1;
    if(typeof secLog417==='function')secLog417('room-pass-fail',s.data.userId,r.ownerId,'كلمة سر روم خاص غلط: '+r.name,sockIp455(s)||null,'warn');
    if(_pf.n>=5){_pf.until=Date.now()+10*60*1000;_pf.n=0;
     if(typeof secLog417==='function')secLog417('room-pass-lockout',s.data.userId,r.ownerId,'قفل محاولات كلمة سر روم '+r.name,null,'warn');}
    db.roomPassFails[_pk]=_pf;const _gk=r.id+'|*';const _gf=db.roomPassFails[_gk]||{n:0,until:0};_gf.n=(_gf.n||0)+1;if(_gf.n>=30){_gf.until=Date.now()+10*60*1000;_gf.n=0;} /* 4.71-review: عتبة التخمين الأصلية، والمشرف/الصديق يتجاوز القفل الجماعي */db.roomPassFails[_gk]=_gf;save();
    return ack&&ack({ok:false,error:'رمز الروم غلط 🔐',needPass:true});}
   delete db.roomPassFails[_pk];
   if(typeof secLog417==='function')secLog417('private-room-join',s.data.userId,r.ownerId,'دخول روم خاص '+r.name,null,'info');}
  if(s.data.roomId&&s.data.roomId!==r.id)leaveRoom(s);
  let _restoredSeat=null,_sameUserIn=false;const _prev474=r.users[s.id]||null;let _prevAdminMuted474=_prev474&&_prev474.adminMuted?{by:_prev474.adminMutedBy||null,rank:_prev474.adminMutedByRank||0}:null;
  const _am480=s.data.userId&&r.adminMutedByUser480?r.adminMutedByUser480[s.data.userId]:null;if(_am480)_prevAdminMuted474={by:_am480.by||null,rank:_am480.byRank||0}; /* 4.80: الكتم الإداري ينجو من المغادرة والعودة */
  if(s.data.userId){for(const sid of Object.keys(r.users)){const ou=r.users[sid];
    if(sid!==s.id&&ou.userId===s.data.userId){_sameUserIn=true;if(ou.adminMuted)_prevAdminMuted474={by:ou.adminMutedBy||null,rank:ou.adminMutedByRank||0};if(ou.seat!==null&&ou.seat!==undefined)_restoredSeat=ou.seat;
     const os=io.sockets.sockets.get(sid);if(os){os.emit('replaced','تم فتح حسابك من جهاز/نافذة ثانية، طلعت من الغرفة هنا');leaveRoom(os);}else{delete r.users[sid];}}}}
  if(!s.data.userId)s.data.name=guestName418(p.name||s.data.name);
  const meNow=s.data.userId?byId(s.data.userId):null;if(meNow){s.data.vip=vipLevel(meNow);s.data.isAdmin=!!meNow.isAdmin;s.data.name=meNow.name;s.data.color=meNow.color;}
  if(_restoredSeat===null&&s.data.userId&&r._seatGrace&&r._seatGrace[s.data.userId]){
   const _g=r._seatGrace[s.data.userId];delete r._seatGrace[s.data.userId];
   if(_g.until>Date.now()&&r.seats[_g.seat]===null&&!(r.lockedSeats||[]).includes(_g.seat))_restoredSeat=_g.seat;}
  s.data.roomId=r.id;const prevSeat=(r.users[s.id]&&r.users[s.id].seat!==undefined&&r.users[s.id].seat!==null)?r.users[s.id].seat:((_restoredSeat!==null&&r.seats[_restoredSeat]===null)?_restoredSeat:null);
  r.users[s.id]={name:s.data.name,userId:s.data.userId,color:s.data.color,vip:s.data.vip||0,seat:prevSeat,joinedAt:Date.now(),speaking:false,hand:false,selfMuted:true,
   verified:meNow?!!meNow.verified:false,frame:meNow?(meNow.frame||'none'):'none',frameCss:meNow&&typeof frameCssOf==='function'?frameCssOf(meNow):'',hostBadge:meNow?!!meNow.hostBadge:false,title:meNow?(meNow.title||''):'',level:meNow?levelOf(meNow):1,avatar:meNow?(meNow.avatar||''):'' ,avatarEmoji:meNow?(meNow.avatarEmoji||''):'' ,verified:meNow?!!meNow.verified:false};
  if(prevSeat!==null)r.seats[prevSeat]=s.id;
  if(_prevAdminMuted474){r.users[s.id].adminMuted=true;r.users[s.id].adminMutedBy=_prevAdminMuted474.by;r.users[s.id].adminMutedByRank=_prevAdminMuted474.rank;r.muted[s.id]=true;s.emit('forceMute',true);s.emit('micState',{locked:false,adminMuted:true});} /* 4.74+4.80: إعادة join/العودة لا تفك الكتم الإداري */
  if(_prev474&&_prev474.cameraOn&&prevSeat!==null)r.users[s.id].cameraOn=true; /* 4.74: ولا تُسقط SDP الصوت لعدم تزامن الكاميرا */
  if(typeof applyMicState418==='function')applyMicState418(r,s);
  if(!alreadyIn&&!_sameUserIn){r.visits=(r.visits||0)+1;r.activity=(r.activity||0)+1;const meta=db.rooms.find(x=>x.id===r.id);if(meta){meta.visits=r.visits;meta.activity=r.activity;save();}if(meNow){meNow.visitedRooms=[r.id].concat((meNow.visitedRooms||[]).filter(x=>x!==r.id)).slice(0,30);
   meNow._joinTask441=meNow._joinTask441||{};const _jk441=new Date().toISOString().slice(0,10)+':'+r.id;
   if(typeof taskBump==='function'&&!meNow._joinTask441[_jk441]){meNow._joinTask441[_jk441]=1;taskBump(meNow,'join');}save();}if(typeof roomLog==='function')roomLog(r,'join',s.data.name,'');}
  s.join(r.id);sync(r);broadcastRooms();
  if(!alreadyIn&&!_sameUserIn){const v=s.data.vip||0;const _ent=meNow&&typeof entranceOf==='function'?entranceOf(meNow):null;io.to(r.id).emit('entrance',{name:s.data.name,userId:s.data.userId,vip:v,avatar:avatarOf465(meNow),avatarEmoji:meNow?(meNow.avatarEmoji||''):'' ,color:s.data.color||'#7c3aed',isAdmin:!!s.data.isAdmin,verified:meNow?!!meNow.verified:false,hostBadge:meNow?!!meNow.hostBadge:false,frame:meNow?(meNow.frame||'none'):'none',frameCss:meNow&&typeof frameCssOf==='function'?frameCssOf(meNow):'',title:meNow?(meNow.title||''):'',entrance:_ent,entranceOff:meNow?!!meNow.entranceOff:false,effect:meNow&&typeof roomEffectOf==='function'?roomEffectOf(meNow):null,roomId:r.id,text:(_ent?_ent.icon+' ':'')+(v>=1?('👑 '+s.data.name+' دخل • VIP'+v):('👋 '+s.data.name+' دخل'))+(_ent?' • '+_ent.name:'')});}
  ack&&ack({ok:true});});
 s.on('leave',()=>{const n=Date.now();s.data.leaveTimes=(s.data.leaveTimes||[]).filter(t=>n-t<60000);if(s.data.leaveTimes.length>=20)return;s.data.leaveTimes.push(n);leaveRoom(s);});
 s.on('seat',n=>{const r=findRoom(s);if(!r||!r.users[s.id])return;if(!s.data.userId){s.emit('roomError','المايك للمسجلين فقط، سجل دخولك 🎙️');return;}const u=r.users[s.id];
   if(n===null){if(u.seat!==null)r.seats[u.seat]=null;u.seat=null;u.cameraOn=false;u.hand=false;u.approved=false;u.speaking=false;u.selfMuted=true;if(typeof micLog418==='function')micLog418(r,s,'seat-down',u,'نزول من المقعد');}
  else if(Number.isInteger(n)&&n>=0&&n<(r.seatsCount||9)&&r.seats[n]===null){
    if(s.data.userId)for(const sid of Object.keys(r.users)){const ou=r.users[sid];if(sid!==s.id&&ou.userId===s.data.userId&&ou.seat!==null){r.seats[ou.seat]=null;ou.seat=null;}}
   if((r.lockedSeats||[]).includes(n)&&!canPerm432(r,s.data.userId,'seats'))return s.emit('roomError','هذا المقعد مقفل 🔒');
   if(r.speakMode==='request'&&!canPerm432(r,s.data.userId,'micReq')&&u.seat===null&&!u.approved) /* 4.78 */return s.emit('roomError','ارفع يدك وانتظر قبول المشرف ✋');
   if(u.seat!==null)r.seats[u.seat]=null;r.seats[n]=s.id;u.seat=n;u.hand=false;u.selfMuted=true;u.speaking=false; /* 4.63: الصعود/التبديل يبدأ مكتومًا دائمًا */
   if(typeof applyMicState418==='function')applyMicState418(r,s);
   if(typeof micLog418==='function')micLog418(r,s,'seat-up',u,'صعود مقعد '+(n+1));}
  else return;io.to(r.id).emit('seatSound',{kind:n===null?'down':'up',name:s.data.name});sync(r);});
 s.on('speaking',v=>{const _n454=Date.now();s.data.spk454=(s.data.spk454||[]).filter(t=>_n454-t<10000);if(s.data.spk454.length>=40)return;s.data.spk454.push(_n454);const r=findRoom(s);if(!r||!r.users[s.id])return;const val=!!v&&typeof micCanSpeak418==='function'&&micCanSpeak418(r,s);
  if(r.users[s.id].speaking!==val){r.users[s.id].speaking=val;sync(r);}});
 s.on('raiseHand',()=>{const r=findRoom(s);if(!r||!r.users[s.id])return;const n=Date.now();s.data.handTimes=(s.data.handTimes||[]).filter(t=>n-t<60000);if(s.data.handTimes.length>=15)return;s.data.handTimes.push(n);r.users[s.id].hand=!r.users[s.id].hand;
   if(r.users[s.id].hand&&r.users[s.id].seat===null&&!r.requests.some(x=>x.socketId===s.id))
    r.requests.push({socketId:s.id,name:s.data.name,userId:s.data.userId,vip:s.data.vip||0,at:Date.now()});
   if(!r.users[s.id].hand)r.requests=r.requests.filter(x=>x.socketId!==s.id);
   sync(r);});
 s.on('setMod',({userId,role}={})=>{const r=findRoom(s);if(!r)return;
  const _own432=canOwner(r,s.data.userId);
  if(!_own432&&!canPerm432(r,s.data.userId,'mods'))
   return s.emit('roomError','إضافة/إزالة المشرفين لصاحب الروم فقط، أو مشرف منحه صاحب الروم هذي الصلاحية');
  const tid=+userId;if(!tid||tid===r.ownerId||tid===db.firstAdminId||!byId(tid)||(r.bannedUsers||[]).includes(tid))return s.emit('roomError','حساب مالك التطبيق محمي ولا تُدار إشرافيته');r.mods=r.mods||{};
  if(role&&!['manager','mod','host'].includes(role))return s.emit('roomError','دور غير معروف'); /* 4.70 (123) */
  if(!_own432&&(role==='manager'||r.mods[tid]==='manager'||tid===s.data.userId))
   return s.emit('roomError','المشرف المخوّل يقدر يعيّن/يزيل مشرفين ومضيفين بس، مو مدير ولا نفسه ولا صاحب الروم');
  if(!_own432&&role&&!['mod','host'].includes(role))return s.emit('roomError','تعيين المدير لصاحب الروم فقط');
  const _oldRole=r.mods[tid]||null;
  if(!_own432&&_oldRole){ /* 4.70 (122): المفوَّض لا يمس مشرفًا أقوى منه ولا يعيد تعيين قائم */
   if(role)return s.emit('roomError','المشرف موجود أصلًا — تعديل دوره لصاحب الروم فقط');
   const _mine470=roomPerms432(r,s.data.userId),_theirs470=roomPerms432(r,tid);
   if(ROOM_PERMS432.some(k=>_theirs470[k]&&!_mine470[k]))
    return s.emit('roomError','ما تقدر تزيل مشرفًا منحه صاحب الروم صلاحيات أوسع منك');}
  if(role){r.mods[tid]=role;
   if(_oldRole!==role){ /* 4.78: التعيين/تغيير الدور = صفر صلاحيات حتى يمنح صاحب الروم بنفسه، ولو عيّنه مشرف مفوَّض */
    r.modPerms=r.modPerms||{};const _zero={};for(const k of ROOM_PERMS432)_zero[k]=false;r.modPerms[tid]=_zero;
    if(r.micManage)delete r.micManage[tid];}
  }else delete r.mods[tid];
  persistRoomMeta(r);
  if((_oldRole&&_oldRole!==role&&role!=='host')||!role)for(const sid of Object.keys(r.users))if(r.users[sid].userId===tid)
   io.to(sid).emit('micSessionRevoked',{reason:!role?'انشالت إشرافيتك، أُقفل مايكك إداريًا 🔒':'تغيّرت صلاحيتك، انسحبت صلاحية تحكمك بالمايك 🎙️'});
  if(!role){if(r.micManage)delete r.micManage[tid];
   if(typeof applyMicLock418==='function')applyMicLock418(r,tid,s,'سحب صلاحية الإشراف','revoke');
   persistRoomMeta(r);}
  if(!role&&r.modPerms)delete r.modPerms[tid];persistRoomMeta(r);if(typeof roomLog==='function')roomLog(r,role?'mod-add':'mod-remove',s.data.name,byId(tid).name+' '+(role||''));notify(tid,role?('صرت '+(role==='manager'?'مدير':role==='host'?'مضيف':'مشرف')+' في روم '+r.name):('انشالت إشرافيتك من روم '+r.name),'invite');if(typeof secLog417==='function')secLog417('perm-change',s.data.userId,tid,(role?'تعيين ':'إزالة ')+(role||_oldRole||'مشرف')+' في روم '+r.name,null,'warn'); /* 4.70 (128) */if(!_own432&&r.ownerId)notify(r.ownerId,'🛡️ مشرفك '+s.data.name+' '+(role?'عيّن':'أزال')+' '+byId(tid).name+' ('+(role||_oldRole||'')+') في روم '+r.name,'security');sync(r);broadcastRooms();});
 s.on('moveSeat',({socketId,to}={})=>{const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'seatMove')) /* 4.78: نقل الأعضاء صلاحية مستقلة */return s.emit('roomError','نقل المقاعد لصاحب الروم أو مشرف منحه صاحب الروم صلاحية المقاعد');
  const u=r.users[socketId];if(!u||!u.userId||!Number.isInteger(to)||to<0||to>=(r.seatsCount||9)||r.seats[to]!==null||(r.lockedSeats||[]).includes(to))return s.emit('roomError','المقعد مقفل أو الضيف ما يصعد 🔒');
   if(r.speakMode==='request'&&u.seat===null&&!u.approved&&!canPerm432(r,s.data.userId,'micReq'))return s.emit('roomError','الروم بوضع طلب المايك — نقل عضو غير جالس يحتاج صلاحية قبول طلبات المايك 🎙️'); /* 4.78 */
   if(['owner','manager'].includes(roomRole(r,u.userId))&&!canOwner(r,s.data.userId))return;
   if(typeof micRank418==='function'&&micRank418(r,u.userId)>=micRank418(r,s.data.userId)&&socketId!==s.id)return s.emit('roomError','ما تقدر تنقل صاحب صلاحية أعلى أو مساوية');
  if(u.seat!==null)r.seats[u.seat]=null;r.seats[to]=socketId;u.seat=to;u.approved=true;if(typeof micLog418==='function')micLog418(r,s,'seat-move',u,'نقل لمقعد '+(to+1));sync(r);});
 s.on('removeSeat',socketId=>{const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'seats'))return s.emit('roomError','إنزال الأعضاء لصاحب الروم أو مشرف منحه صاحب الروم صلاحية المقاعد');
  const u=r.users[socketId];if(!u||u.seat===null)return;
  if(typeof micRank418==='function'&&micRank418(r,u.userId)>=micRank418(r,s.data.userId)&&socketId!==s.id)
   return s.emit('roomError','ما تقدر تنزّل صاحب صلاحية أعلى أو مساوية');
  r.seats[u.seat]=null;u.seat=null;u.approved=false;u.speaking=false;u.selfMuted=true;if(u.cameraOn){u.cameraOn=false;io.to(socketId).emit('cameraForceOff',{byName:s.data.name,reason:'seat-remove'});}
  if(typeof micLog418==='function')micLog418(r,s,'seat-remove',u,'إنزال إداري');
  io.to(socketId).emit('micDenied');sync(r);});
 s.on('lockSeat',({seat,locked}={})=>{const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'seats'))return s.emit('roomError','قفل المقاعد لصاحب الروم أو مشرف منحه صاحب الروم صلاحية المقاعد');
  if(!Number.isInteger(seat)||seat<0||seat>=(r.seatsCount||9))return;r.lockedSeats=r.lockedSeats||[];r.lockedSeatsBy470=r.lockedSeatsBy470||{};
  if(locked&&!r.lockedSeats.includes(seat)){r.lockedSeats.push(seat);r.lockedSeatsBy470[seat]=s.data.userId;}
  if(!locked){if(!canUndoDecision470(r,s.data.userId,r.lockedSeatsBy470[seat]))return s.emit('roomError','المقعد قفله صاحب صلاحية أعلى — فكه له أو لصاحب الروم 🔒'); /* 4.70 (121) */
   r.lockedSeats=r.lockedSeats.filter(x=>x!==seat);delete r.lockedSeatsBy470[seat];}
  persistRoomMeta(r);sync(r);});
 s.on('lockAllSeats',({locked}={})=>{const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'seats'))return s.emit('roomError','قفل/فتح كل المقاعد لصاحب الروم أو مشرف منحه صاحب الروم صلاحية المقاعد');
  const n=r.seatsCount||12;r.lockedSeatsBy470=r.lockedSeatsBy470||{};
  if(!locked&&!canOwner(r,s.data.userId)){ /* 4.70 (121): فتح الكل لا يفك قفل الأعلى */
   r.lockedSeats=(r.lockedSeats||[]).filter(i=>!canUndoDecision470(r,s.data.userId,r.lockedSeatsBy470[i]));
   for(const i of Object.keys(r.lockedSeatsBy470))if(!r.lockedSeats.includes(+i))delete r.lockedSeatsBy470[i];}
  else{r.lockedSeats=locked?Array.from({length:n},(_,i)=>i).filter(i=>!r.seats[i]):[];
   r.lockedSeatsBy470={};if(locked)for(const i of r.lockedSeats)r.lockedSeatsBy470[i]=s.data.userId;}
  if(typeof roomLog==='function')roomLog(r,locked?'seats-lock-all':'seats-unlock-all',s.data.name,'');
  persistRoomMeta(r);sync(r);});
 s.on('roomToggle436',({key,value}={})=>{const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'settings'))return s.emit('roomError','إعدادات الروم لصاحب الروم فقط، أو مشرف منحه صاحب الروم صلاحية الإعدادات');
  if(key==='giftsEnabled')r.giftsEnabled=!!value;else if(key==='bgAnim')r.bgAnim=!!value;else return;
  if(typeof roomLog==='function')roomLog(r,'room-toggle-'+key,s.data.name,String(!!value));
  persistRoomMeta(r);sync(r);});
 s.on('lockRoom',v=>{const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'room'))return s.emit('roomError','إغلاق/فتح الروم لصاحب الروم فقط، أو مشرف منحه صاحب الروم صلاحية الدخول');
  if(!v&&r.locked&&!canUndoDecision470(r,s.data.userId,r.lockedBy470))return s.emit('roomError','الروم قفله صاحب صلاحية أعلى — فكه له أو لصاحب الروم 🔒'); /* 4.70 (121) */
  r.locked=!!v;r.lockedBy470=v?s.data.userId:null;
  if(typeof roomLog==='function')roomLog(r,r.locked?'room-lock':'room-unlock',s.data.name,'');
  persistRoomMeta(r);sync(r);broadcastRooms();});
 s.on('editRoom',(p={})=>{const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'settings'))return s.emit('roomError','إعدادات الروم لصاحب الروم فقط، أو مشرف منحه صاحب الروم صلاحية الإعدادات');
  if(p.entryMode&&(p.entryMode==='friends'?'friends':'public')!==r.entryMode&&!canOwner(r,s.data.userId))return s.emit('roomError','خصوصية دخول الروم لصاحب الغرفة فقط 🔐'); /* 4.78: فحص قبل أي تعديل */
  if(p.speakMode&&(p.speakMode==='request'?'request':'open')!==r.speakMode&&!canPerm432(r,s.data.userId,'micReq'))return s.emit('roomError','وضع طلب المايك يحتاج صلاحية قبول طلبات المايك من صاحب الروم 🎙️'); /* 4.78 */
  if((p.clearPassword===true||(typeof p.password==='string'&&p.password.trim().length))&&!canPerm432(r,s.data.userId,'roomPass'))return s.emit('roomError','رمز الروم لصاحب الغرفة، أو مشرف منحه صاحب الروم صلاحية كلمة مرور الروم 🔐'); /* 4.78 */
  if(typeof p.password==='string'&&p.password.trim().length&&(p.password.trim().length<6||p.password.trim().length>50))return s.emit('roomError','رمز الروم من 6 إلى 50 رقم/حرف 🔐');
  if([8,9,12,15,20].includes(+p.seatsCount)&&r.seats.some((x,i)=>x&&i>=+p.seatsCount))return s.emit('roomError','ما تقدر تصغّر المقاعد وفيه جالسين فوق المقعد '+p.seatsCount+' — أنزلهم أول'); /* 4.86 */
  if(p.name)r.name=clean(p.name,40)||r.name;if(p.desc!==undefined)r.desc=clean(p.desc,160);
  if(CATEGORIES.includes(p.category)||((db.content&&db.content.categories)||[]).includes(p.category))r.category=p.category;
  if(p.speakMode)r.speakMode=p.speakMode==='request'?'request':'open';
   if(p.entryMode){const _em470=p.entryMode==='friends'?'friends':'public';if(_em470!==r.entryMode&&!canOwner(r,s.data.userId))return s.emit('roomError','خصوصية دخول الروم لصاحب الغرفة فقط 🔐');r.entryMode=_em470;} /* 4.70 (121) */
   if(typeof p.cover==='string'&&(p.cover===''||(validImg(p.cover))))r.cover=p.cover;
   if(p.clearPassword===true)r.passHash=null;
   else if(typeof p.password==='string'&&p.password.trim().length)r.passHash=hash(p.password.trim());
   if(['ar','en','ur','hi','bn','tl','id','ms','tr','fr','es','pt','ru','zh','am','so'].includes(p.language))r.language=p.language;
   if(p.interests!==undefined)r.interests=(Array.isArray(p.interests)?p.interests:String(p.interests||'').split(',')).map(x=>clean(x,30)).filter(Boolean).slice(0,8);
   if(p.slowSec!==undefined&&canPerm432(r,s.data.userId,'chat'))r.slowSec=Math.max(0,Math.min(120,Math.floor(+p.slowSec||0)));
  if([8,9,12,15,20].includes(+p.seatsCount)){const sc=+p.seatsCount;const occupied=r.seats.map((x,i)=>x?i:-1).filter(i=>i>=0);
   if(occupied.some(i=>i>=sc))return s.emit('roomError','ما تقدر تصغّر المقاعد وفيه جالسين فوق المقعد '+sc+' — أنزلهم أول');
   r.seatsCount=sc;const old=r.seats;r.seats=Array(sc).fill(null);old.forEach((x,i)=>{if(i<sc)r.seats[i]=x;});}
   if(typeof roomLog==='function')roomLog(r,'room-edit',s.data.name,r.name);
   persistRoomMeta(r);sync(r);broadcastRooms();});
 s.on('micRequest',()=>{const r=findRoom(s);if(!s.data.userId)return s.emit('roomError','سجل دخولك عشان تصعد على مقعد 🎙️');if(!r||!r.users[s.id]||r.users[s.id].seat!==null)return;const n=Date.now();s.data.micReqTimes=(s.data.micReqTimes||[]).filter(t=>n-t<60000);if(s.data.micReqTimes.length>=10)return s.emit('roomError','طلبات مايك كثيرة، انتظر شوي');s.data.micReqTimes.push(n);
  if(!r.requests.some(x=>x.socketId===s.id))r.requests.push({socketId:s.id,name:s.data.name,userId:s.data.userId,vip:s.data.vip||0});sync(r);});
 s.on('micDecision',({socketId,accept}={})=>{const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'micReq')) /* 4.78: قبول/رفض طلبات المايك مستقلة */return s.emit('roomError','قرارات المايك لصاحب الروم أو مشرف منحه صاحب الروم صلاحية المايك');
  r.requests=r.requests.filter(x=>x.socketId!==socketId);
  if(accept&&r.users[socketId]&&r.users[socketId].userId){r.users[socketId].approved=true;r.users[socketId].hand=false;r.users[socketId].selfMuted=true;r.users[socketId].speaking=false;const free=r.seats.findIndex((x,i)=>x===null&&!(r.lockedSeats||[]).includes(i));
   if(free>=0){r.seats[free]=socketId;r.users[socketId].seat=free;
    const _ts=io.sockets.sockets.get(socketId);if(_ts&&typeof applyMicState418==='function')applyMicState418(r,_ts);
    io.to(socketId).emit('micGranted',free);}}
  else io.to(socketId).emit('micDenied');sync(r);});
 s.on('adminMute',(payload,ack)=>{const done=o=>{if(typeof ack==='function')ack(o);};
  const socketId=(payload&&typeof payload==='object')?payload.socketId:payload;
  const explicitMuted=(payload&&typeof payload==='object'&&typeof payload.muted==='boolean')?payload.muted:null;
  if(typeof micRateOk418==='function'&&!micRateOk418(s,'admin'))return done({ok:false,error:'أوامر مايك كثيرة بسرعة، انتظر شوي'});
  const r=findRoom(s);if(!r||!canMicManage417(r,s.data.userId))return done({ok:false,error:'ما عندك صلاحية تحكم بالمايك'});
  const u=r.users[socketId];if(!u)return done({ok:false,error:'العضو مو بالروم'});
  if(typeof micRank418==='function'&&micRank418(r,u.userId)>=micRank418(r,s.data.userId)&&socketId!==s.id)
   return done({ok:false,error:'ما تقدر تكتم صاحب صلاحية أعلى أو مساوية'});
  const lock=u.userId&&r.micLocksByUser?r.micLocksByUser[u.userId]:null;
  const _wantMuted=explicitMuted!==null?explicitMuted:!u.adminMuted;
  if(_wantMuted){
   if(lock&&r.muted[socketId])return done({ok:false,error:'مايكه مقفل إداريًا أصلًا 🔒'});
   u.adminMuted=true;u.adminMutedBy=s.data.userId;
   u.adminMutedByRank=typeof micRank418==='function'?micRank418(r,s.data.userId):5;
   if(u.userId){r.adminMutedByUser480=r.adminMutedByUser480||{};r.adminMutedByUser480[u.userId]={by:s.data.userId,byName:s.data.name,byRank:u.adminMutedByRank,at:Date.now()};persistRoomMeta(r);} /* 4.80 */
   r.muted[socketId]=true;u.speaking=false;
   io.to(socketId).emit('forceMute',true);io.to(socketId).emit('micState',{locked:false,adminMuted:true,byName:s.data.name});
   if(typeof micLog418==='function')micLog418(r,s,'admin-mute',u,'');
   sync(r);return done({ok:true,muted:true,adminMuted:true,state:'admin-muted'});}
  /* 4.25: unmute clears EVERY admin layer the actor may clear (lock +
     admin mute + policy denial), so one tap really frees the member.
     Self-mute stays: the member opens their own mic (consent). */
  if(typeof clearAdminMic425==='function'){
   const out=clearAdminMic425(r,u.userId,s,'فك كتم إداري');
   if(!out.ok)return done(out);
   sync(r);return done({ok:true,muted:!!r.muted[socketId],adminMuted:!!u.adminMuted,
    cleared:out.cleared,state:out.state,
    note:out.state==='self'?'انفك الكتم الإداري — يفتح مايكه بنفسه':'لسا فيه منع أعلى'});}
  u.adminMuted=false;if(u.userId&&r.adminMutedByUser480){delete r.adminMutedByUser480[u.userId];persistRoomMeta(r);}r.muted[socketId]=false;u.selfMuted=true;u.speaking=false; /* 4.80 */
  io.to(socketId).emit('micState',{locked:false,adminMuted:false,selfMuted:true,byName:s.data.name,note:'انفك الكتم، افتح مايكك بنفسك'});
  sync(r);done({ok:true,muted:!!r.muted[socketId],adminMuted:false});});
 s.on('kick',(payload,ack)=>{const done=o=>{if(typeof ack==='function')ack(o);};
  const socketId=(payload&&typeof payload==='object')?payload.socketId:payload;
  const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'kick'))return done({ok:false,error:'الطرد لصاحب الروم فقط، أو مشرف منحه صاحب الروم صلاحية الطرد'});
  const u=r.users[socketId];if(!u||socketId===s.id)return done({ok:false,error:'اختر عضوًا موجودًا غيرك'});
  const _rank={owner:7,admin:6,manager:4,mod:3,host:3,member:2,guest:1}; /* 4.86 */if(s.data.userId===db.firstAdminId)_rank.owner=8; /* 4.69: المدير لا يطرد صاحب الغرفة */
  const _ar=_rank[roomRole(r,s.data.userId)]||2,_tr=_rank[roomRole(r,u.userId)]||1;
  if(_tr>=_ar)return done({ok:false,error:'ما تقدر تطرد صاحب صلاحية أعلى أو مساوية'});
  const t=io.sockets.sockets.get(socketId);if(!t)return done({ok:false,error:'العضو غير متصل'});
  if(typeof roomLog==='function')roomLog(r,'kick',s.data.name,t.data.name);
  t.emit('kicked','طردك '+s.data.name+' من الروم 🚪');db.guestBans=db.guestBans||{};db.guestBans[r.id+'|'+sockIp455(t)]={until:Date.now()+60000,name:t.data.name,by:s.data.userId,at:Date.now()};leaveRoom(t);if(u.userId&&r._seatGrace)delete r._seatGrace[u.userId];r._kickCool455=r._kickCool455||{};if(u.userId)r._kickCool455[u.userId]=Date.now()+60000;save();sync(r);
  done({ok:true,name:t.data.name});});
 s.on('signal',({to,data}={})=>{const _host474=!!(data&&data.ice&&typeof data.ice.candidate==='string'&&/\styp host(\s|$)/.test(data.ice.candidate));const _n454=Date.now();s.data.sig454=(s.data.sig454||[]).filter(t=>_n454-t<10000);if(!_host474&&s.data.sig454.length>=400)return;if(!_host474)s.data.sig454.push(_n454); /* 4.74: حد Mesh أوسع، وhost المحذوف لا يُحسب */const r=findRoom(s);if(!r||!to||!data||!r.users[to]||!r.users[s.id])return;
  /* Signalling is not audio. A seated member who merely self-muted MUST still
     exchange offer/answer/ICE, otherwise renegotiation deadlocks and they
     stop hearing others (one-way voice) while their own track stays disabled.
     Only hard blocks (unseated, admin-locked, admin-muted, policy-denied) are
     barred from sending audio: their SDP must be recvonly/inactive so they
     can still hear. ICE and renegotiate requests always pass in-room. */
  const _u=r.users[s.id];
  const _hardBlocked=_u.seat===null||_u.seat===undefined||!s.data.userId /* 4.85 (9): selfMuted لا يُحجب خادميًا عمدًا — جواب WebRTC للمقعد المكتوم sendrecv وحجبه يكسر سماع المتحدث؛ صوته هو فقط */
   ||(typeof micLock418==='function'&&!!micLock418(r,s.data.userId))
   ||!!(r.muted&&r.muted[s.id])
   ||(r.micOpenAllowed===false&&!(typeof canMicManage418==='function'&&canPerm432(r,s.data.userId,'micLock'))&&!(r.micPolicyExceptions&&r.micPolicyExceptions[s.data.userId]));
  if(data.sdp&&data.sdp.sdp){
   /* 4.62: فحص كل قسم m= على حدة — قسم بلا اتجاه افتراضيًا sendrecv */
   const _secs462=String(data.sdp.sdp||'').split(/\nm=/).slice(1);
   if(_hardBlocked&&!_secs462.some(x=>x.startsWith('audio')))return;
   for(const _sec462 of _secs462){
    const _kind462=_sec462.split(/[ \r\n]/)[0];
    const _send462=/a=(sendrecv|sendonly)/.test(_sec462)||!/a=(recvonly|inactive)/.test(_sec462);
    if(_kind462==='application'&&_send462)return;
    if(_kind462==='audio'&&_hardBlocked&&_send462){
     if(typeof micLog418==='function')micLog418(r,s,'signal-blocked',_u,'signal صوتي من مقفل/غير جالس');
     return;}
    if(_kind462==='video'&&(!_u.cameraOn||_u.seat===null||_u.seat===undefined)&&_send462)return;}}
  /* 4.32 camera: a video m-line may only be SENT by a seated member whose
     camera the server has marked on (own consent + owner policy). Answers
     may carry recvonly video; sendrecv/sendonly video from a camera-off
     sender is dropped so policy cannot be bypassed from the client. */
  try{if(JSON.stringify(data).length>30000)return;}catch(e){return;}
  /* 4.65 (75): مرشحات host تكشف IP الشبكة المحلية — تُحذف خادميًا من ICE وSDP */
  try{if(data.ice&&typeof data.ice.candidate==='string'&&/\styp host(\s|$)/.test(data.ice.candidate))return;
   if(data.sdp&&data.sdp.sdp&&String(data.sdp.sdp).includes('typ host'))
    data=Object.assign({},data,{sdp:Object.assign({},data.sdp,{sdp:String(data.sdp.sdp).split(/\r?\n/).filter(l=>!/^a=candidate:.*\styp host(\s|$)/.test(l)).join('\r\n')})});
  }catch(e){}
  io.to(to).emit('signal',{from:s.id,data});});
 const rate=()=>{const now=Date.now();s.data.msgTimes=(s.data.msgTimes||[]).filter(t=>now-t<5000);if(now-s.data.lastChat<350||s.data.msgTimes.length>=6){s.emit('roomError','هدّي شوي 😅 رسائل كثيرة بسرعة');return false;}s.data.lastChat=now;s.data.msgTimes.push(now);return true;};
 s.on('chat',(payload,ack)=>{const r=findRoom(s);if(!r||!r.users[s.id])return ack&&ack({ok:false,error:'مو بالروم'});
  const isObj=payload&&typeof payload==='object';
   const t=clean(isObj?payload.text:payload,1000);
   if(r.chatLocked&&!canChatLock457(r,s.data.userId))return ack&&ack({ok:false,error:'محادثة التكست مقفلة 🔒'});
   if(r.chatMutedUntil&&r.chatMutedUntil>Date.now()&&!canPerm432(r,s.data.userId,'chat'))return ack&&ack({ok:false,error:'الشات مكتوم مؤقتًا من المشرف 🔇'});
   if(r.slowSec&&!canPerm432(r,s.data.userId,'chat')&&Date.now()-(s.data.lastRoomChatAt||0)<r.slowSec*1000)return ack&&ack({ok:false,error:'الوضع البطيء مفعّل: انتظر '+r.slowSec+' ثواني بين الرسائل 🐢'});
   const _ab=abuseCheck(s.data.userId||s.id,t);if(_ab)return ack&&ack({ok:false,error:_ab});
  const _cu0=s.data.userId?byId(s.data.userId):null;
  if(/https?:\/\/|www\./i.test(t)&&(!_cu0||(_cu0.created&&Date.now()-_cu0.created<86400000)&&!canPerm432(r,s.data.userId,'chat')))
   return ack&&ack({ok:false,error:'الروابط غير مسموحة للضيوف والحسابات الجديدة أول يوم 🔗'});
  const sticker=(isObj&&typeof stickerAllowed==='function'&&stickerAllowed(s.data.userId?byId(s.data.userId):null,clean(payload.sticker,16)))?clean(payload.sticker,16):'';
  if(!t&&!sticker)return ack&&ack({ok:false,error:'رسالة فاضية'});
  const clientId=isObj?clean(payload.clientId,60):'';
  s.data.chatIds=s.data.chatIds||new Set();
  if(clientId&&s.data.chatIds.has(clientId))return ack&&ack({ok:true,duplicate:true});
  const now=Date.now();s.data.chatTimes=(s.data.chatTimes||[]).filter(x=>now-x<10000);
  if(s.data.chatTimes.length>=20||(s.data.userId&&!acctRate468('chat:'+s.data.userId,20,10000))){s.emit('roomError','هدّي شوي 😅 رسائل كثيرة بسرعة');return ack&&ack({ok:false,error:'رسائل كثيرة بسرعة'});}
   s.data.chatTimes.push(now);s.data.lastRoomChatAt=now;if(clientId)s.data.chatIds.add(clientId);
  r.activity=(r.activity||0)+1;
  const cu=s.data.userId?byId(s.data.userId):null;
  if(cu){if(typeof taskBump==='function')taskBump(cu,'chat');if(now-(s.data.lastXp||0)>60000){s.data.lastXp=now;addXp(cu,1);}}
  try{pruneRoomChat456(r,now);}catch(e){}
  const msg={id:'c'+now+Math.floor(Math.random()*1e6),clientId:clientId||null,name:s.data.name,userId:s.data.userId,
   color:(cu&&cu.nameColor)||s.data.color,vip:s.data.vip||0,text:t,sticker:sticker||null,at:now,
   replyTo:(()=>{if(!isObj||!payload.replyTo)return null;const src=(r.chatLog||[]).find(x=>x.id===clean(payload.replyTo.id,60));return src?{id:src.id,name:src.name,text:clean(src.text||src.sticker||'',120)}:null;})(),socketId:s.id,
   reactions:{}};
  r.chatLog=r.chatLog||[];r.chatLog.push(msg);r.chatLog=r.chatLog.slice(-500);persistRoomChat(r);
   io.to(r.id).emit('chat',msg);if(cu&&typeof mentionNotify418==='function')mentionNotify418(cu,t,'روم '+r.name);ack&&ack({ok:true,id:msg.id,at:now});});
 s.on('chatReact',({id,emoji}={})=>{try{const _r456=findRoom(s);if(_r456)pruneRoomChat456(_r456);}catch(e){}const _n454=Date.now();s.data.cr454=(s.data.cr454||[]).filter(t=>_n454-t<10000);if(s.data.cr454.length>=20)return;s.data.cr454.push(_n454);const r=findRoom(s);if(!r||!r.users[s.id])return;const m=(r.chatLog||[]).find(x=>x.id===id);const e=clean(emoji,8);
  if(!m||!e)return;m.reactions=m.reactions||{};m.reactions[e]=m.reactions[e]||[];
  const key=s.data.userId||s.id;const i=m.reactions[e].indexOf(key);
  if(i>=0)m.reactions[e].splice(i,1);else m.reactions[e].push(key);
  persistRoomChat(r);io.to(r.id).emit('chatReact',{id,reactions:m.reactions});});
 s.on('chatDelete',p=>{const id=(p&&typeof p==='object')?p.id:p;const r=findRoom(s);if(!r||!r.users[s.id])return;try{pruneRoomChat456(r);}catch(e){}const m=(r.chatLog||[]).find(x=>x.id===id);
  if(!m)return;const _own=(s.data.userId&&m.userId===s.data.userId)||(m.socketId&&m.socketId===s.id);if(!_own&&(m.userId===db.firstAdminId||(r.ownerId&&m.userId===r.ownerId&&!canOwner(r,s.data.userId))))return s.emit('roomError','رسائل المالك محمية');
  if(!_own&&!canPerm432(r,s.data.userId,'chat'))return s.emit('roomError','حذف رسائل غيرك لصاحب الروم أو مشرف منحه صاحب الروم صلاحية الشات');
  r.chatLog=r.chatLog.filter(x=>x.id!==id);persistRoomChat(r);
   if(typeof roomLog==='function')roomLog(r,'chat-delete',s.data.name,'رسالة محذوفة');
  io.to(r.id).emit('chatDelete',{id});});
 s.on('chatHistory',(p,ack)=>{const cb=typeof p==='function'?p:ack;const r=findRoom(s);const _in462=!!(r&&r.users[s.id]);if(_in462)try{pruneRoomChat456(r);}catch(e){}if(cb)cb({ok:_in462,messages:_in462?(r.chatLog||[]).slice(-10):[]});});
 s.on('banUser',(payload,ack)=>{const done=o=>{if(typeof ack==='function')ack(o);};
  const socketId=(payload&&typeof payload==='object')?payload.socketId:payload;
  const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'ban')) /* 4.78: الحظر مستقل عن الطرد */return done({ok:false,error:'الحظر لصاحب الروم فقط، أو مشرف منحه صاحب الروم صلاحية الطرد/الحظر'});
  const t=io.sockets.sockets.get(socketId);if(!t||socketId===s.id||!r.users[socketId])return done({ok:false,error:'اختر عضوًا موجودًا في غرفتك غيرك'});
   if(!t.data.userId){db.guestBans=db.guestBans||{};
    const _ip=sockIp455(t);
    db.guestBans[r.id+'|'+_ip]={until:Date.now()+24*3600000,name:t.data.name,by:s.data.userId,at:Date.now()};
    if(typeof roomLog==='function')roomLog(r,'ban-guest',s.data.name,t.data.name);
    t.emit('kicked','انحظرت من الروم 🚫');leaveRoom(t);save();sync(r);return done({ok:true,name:t.data.name});}
  if(t.data.userId===r.ownerId||t.data.isAdmin||(['manager','mod','host'].includes(roomRole(r,t.data.userId))&&!canOwner(r,s.data.userId))){s.emit('roomError','لا يمكن حظر صاحب الروم أو الإدارة أو المشرفين');return done({ok:false,error:'لا يمكن حظر صاحب الروم أو الإدارة أو المشرفين'});}
  r.bannedUsers=r.bannedUsers||[];r.bannedBy486=r.bannedBy486||{};r.bannedBy486[t.data.userId]=s.data.userId;if(!r.bannedUsers.includes(t.data.userId))r.bannedUsers.push(t.data.userId); /* 4.86 */
  db.guestBans=db.guestBans||{};db.guestBans[r.id+'|'+sockIp455(t)]={until:Date.now()+24*3600000,name:t.data.name,by:s.data.userId,at:Date.now()};save();
  if(typeof roomLog==='function')roomLog(r,'ban',s.data.name,t.data.name);
   persistRoomMeta(r);
  t.emit('kicked','انحظرت من الروم 🚫');leaveRoom(t);sync(r);done({ok:true,name:t.data.name});});
 s.on('typing',()=>{const _n454=Date.now();if(s.data.typ454&&_n454-s.data.typ454<1500)return;s.data.typ454=_n454;const r=findRoom(s);if(r&&r.users[s.id]&&!(r.chatLocked&&!canChatLock457(r,s.data.userId)))io.to(r.id).emit('typing',{name:s.data.name,userId:s.data.userId});});
  s.on('image',d=>{if(!s.data.userId)return;if(!rate())return;const r=findRoom(s);if(!r||!r.users[s.id])return;if(r.chatLocked&&!canChatLock457(r,s.data.userId))return s.emit('roomError','محادثة التكست مقفلة 🔒');if(r.chatMutedUntil&&r.chatMutedUntil>Date.now()&&!canPerm432(r,s.data.userId,'chat'))return s.emit('roomError','الشات مكتوم مؤقتًا من المشرف 🔇');if(validImg(d))io.to(r.id).emit('image',{name:s.data.name,userId:s.data.userId,vip:s.data.vip||0,data:d});});
 s.on('gift',(g,ack)=>{const done=o=>{if(typeof ack==='function')ack(o);};
  const r=findRoom(s),x=clean(g&&typeof g==='object'?g.gift:g,8);
  if(!r||!r.users[s.id])return done({ok:false,error:'ادخل الروم أول'});
  if(!s.data.userId||r.users[s.id].seat===null)return done({ok:false,error:'المؤثر المجاني للجالسين على مقعد 🎙️'});
  if(!['🌹','❤️','👏'].includes(x))return done({ok:false,error:'مؤثر غير معروف'});
  const now=Date.now();s.data.freeGiftTimes=(s.data.freeGiftTimes||[]).filter(t=>now-t<60000);
  if(s.data.freeGiftTimes.length>=10)return done({ok:false,error:'مؤثرات كثيرة بسرعة، انتظر شوي'});
  s.data.freeGiftTimes.push(now);
  db.giftEffectLog=db.giftEffectLog||[];db.giftEffectLog.unshift({userId:s.data.userId,name:s.data.name,roomId:r.id,gift:x,at:now});
  db.giftEffectLog=db.giftEffectLog.slice(0,1000);save();
  io.to(r.id).emit('gift',{name:s.data.name,fromId:s.data.userId,vip:s.data.vip||0,gift:x,free:true});
  done({ok:true});});
 s.on('react',e=>{const r=findRoom(s),x=clean(e,8);if(!r||!r.users[s.id]||!['❤️','⭐','😂','👏','🔥','😍','🥳','👍','🌹','💎','🎉','😎'].includes(x))return;const now=Date.now();s.data.reactTimes=(s.data.reactTimes||[]).filter(t=>now-t<10000);if(s.data.reactTimes.length>=5)return s.emit('roomError','هدّي التفاعلات شوي 😅');s.data.reactTimes.push(now);io.to(r.id).emit('react',{name:s.data.name,userId:s.data.userId,socketId:s.id,emoji:x,seat:(r.users[s.id]&&r.users[s.id].seat!=null?r.users[s.id].seat:null),at:now});});
 s.on('voice',d=>{if(!s.data.userId)return;if(!rate())return;const r=findRoom(s);if(!r||!r.users[s.id])return;if(r.chatLocked&&!canChatLock457(r,s.data.userId))return s.emit('roomError','محادثة التكست مقفلة 🔒');
  const u=r.users[s.id];const _lock=typeof micLock418==='function'?micLock418(r,s.data.userId):null;
  if(u.seat===null||_lock||r.muted[s.id]||(r.micOpenAllowed===false&&!(typeof canMicManage418==='function'&&canPerm432(r,s.data.userId,'micLock')))||(r.chatMutedUntil&&r.chatMutedUntil>Date.now()&&!canPerm432(r,s.data.userId,'chat'))){
   s.emit('roomError','المايك مقفل أو ممنوع حاليًا، ما تقدر ترسل صوتية 🔒');return;}
  if(validAudio(d))io.to(r.id).emit('voice',{name:s.data.name,vip:s.data.vip||0,data:d});});
 s.on('dm',({toUserId,text,image,sticker,replyTo,audio}={},ack)=>{const _ack=r=>{if(typeof ack==='function')ack(r);};const _now=Date.now();s.data.dmTimes=(s.data.dmTimes||[]).filter(x=>_now-x<10000);if(s.data.dmTimes.length>=30)return _ack({ok:false,reason:'rate',error:'رسائل كثيرة بسرعة، انتظر شوي وحاول'});s.data.dmTimes.push(_now);if(s.data.userId&&!acctRate468('dm:'+s.data.userId,30,10000))return _ack({ok:false,reason:'rate',error:'رسائل كثيرة بسرعة، انتظر شوي وحاول'});if(s.data.userId&&toUserId&&!acctRate468('dmpair479:'+s.data.userId+'>'+(+toUserId),20,10000))return _ack({ok:false,reason:'rate',error:'رسائل كثيرة لنفس الشخص بسرعة، انتظر شوي'}); /* 4.79 (9): حد لكل مستقبِل */if(!s.data.userId)return _ack({ok:false,reason:'guest',error:DM_DENY_TEXT.guest});
   const t=clean(text,1000);const _dab=abuseCheck(s.data.userId,t);if(_dab)return _ack({ok:false,error:_dab});const _dlb=linkBlock468(s.data.userId?byId(s.data.userId):null,t);if(_dlb)return _ack({ok:false,error:_dlb});const img=validImg(image)?image:null;if(image&&!img)return _ack({ok:false,error:'صورة غير صالحة أو كبيرة'});if(img&&img.length>=400000)return _ack({ok:false,error:'الصورة كبيرة، جرّب أصغر'});
   const stk=(typeof stickerAllowed==='function'&&stickerAllowed(byId(s.data.userId),clean(sticker,16)))?clean(sticker,16):null;const aud=(validAudio(audio)&&audio.length<900000)?audio:null;if(audio&&!aud)return _ack({ok:false,error:'رسالة صوتية غير صالحة أو كبيرة'});
   if(!t&&!img&&!stk&&!aud)return _ack({ok:false,error:'رسالة فاضية'});
   const target=byId(+toUserId);if(!target)return _ack({ok:false,error:'مستخدم غير موجود'});
   const senderU=byId(s.data.userId);
   const _deny=dmDenyReason(senderU,target);
   if(_deny)return _ack({ok:false,reason:_deny,error:DM_DENY_TEXT[_deny]||'ما تقدر تراسل هذا الشخص'});
   if((img||aud)&&senderU&&Date.now()-(senderU.created||0)<7*86400000&&!(senderU.kyc439&&senderU.kyc439.status==='approved')&&!((target.friends||[]).includes(senderU.id)||(senderU.friends||[]).includes(target.id)||(target.dmApproved||[]).includes(senderU.id)))
    return _ack({ok:false,reason:'mediaNew',error:'الصور والصوتيات بالخاص لغير الأصدقاء بعد أسبوع من إنشاء الحساب أو بتوثيق الهوية 🛡️'}); /* 4.82 (11) */
   const dmId='m'+Date.now()+Math.floor(Math.random()*1e6);
   const reply=(()=>{if(!replyTo)return null;const src=db.dms.find(m=>!m.groupId&&String(m.id)===String(replyTo.id)
     &&((m.from===s.data.userId&&m.to===target.id)||(m.from===target.id&&m.to===s.data.userId)));
    if(!src||(src.deletedFor||[]).includes(s.data.userId)||(src.deletedFor||[]).includes(target.id))return null; /* 4.79 */
    return{id:src.id,name:src.fromName||'',text:clean(src.text||src.sticker||'',120)};})();
   const rec={id:dmId,from:s.data.userId,fromName:s.data.name,to:target.id,text:t,sticker:stk,replyTo:reply,image:img,audio:aud,at:Date.now(),readBy:[s.data.userId],deliveredAt:null};
   db.dms.push(rec);
   trimDms();if(senderU&&typeof taskBump==='function')taskBump(senderU,'dm');
   let online=false;for(const x of io.sockets.sockets.values())if(x.data.userId===target.id){x.emit('dm',{from:s.id,fromUserId:s.data.userId,name:s.data.name,vip:s.data.vip||0,text:t,image:img,audio:aud,sticker:stk,replyTo:reply,id:dmId,at:rec.at});online=true;}
   if(online)rec.deliveredAt=Date.now();
   save();
   s.emit('dmSent',{id:dmId,toUserId:target.id,at:rec.at,delivered:online});_ack({ok:true,id:dmId,at:rec.at,delivered:online});
   if(!(target.mutedChats||[]).includes('u'+s.data.userId))notify(target.id,'رسالة خاصة من '+s.data.name,'dm');});
  s.on('invite',({userId}={})=>{if(!rate())return;const r=findRoom(s);if(!r||!r.users[s.id]||!userId)return;const _t=byId(+userId);if(!_t||!s.data.userId)return;if(typeof privacyModeAllowed418==='function'&&!privacyModeAllowed418(byId(s.data.userId),_t,(_t.privacy&&_t.privacy.roomInviteFrom)||'all'))return s.emit('roomError','هذا الشخص ما يستقبل دعوات روم منك');notify(+userId,s.data.name+' دعاك لروم '+r.name,'invite');
  for(const x of io.sockets.sockets.values())if(x.data.userId===+userId)x.emit('invite',{from:s.data.name,roomId:r.id,roomName:r.name});});
 s.on('setRoomBg',bg=>{const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'settings'))return s.emit('roomError','خلفية الروم لصاحب الروم فقط، أو مشرف منحه صاحب الروم صلاحية الإعدادات');
  const presets=[''].concat(BG_CATALOG.map(b=>b.id)).concat(((db.content&&db.content.backgrounds)||[]).map(b=>b.id));const v=String(bg||'');
  if(!presets.includes(v)&&!(validImg(v))&&!/^(linear|radial)-gradient\([#0-9a-zA-Z,%() .\-]+\)$/.test(v))return s.emit('bgError','خلفية غير صالحة');
  r.bg=v;persistRoomMeta(r);
  sync(r);io.to(r.id).emit('chat',{name:'🖼️ الروم',text:'غيّر المضيف خلفية الروم'});});
 s.on('quizStart',(cat,ack)=>{const r=findRoom(s);const opts=(cat&&typeof cat==='object')?cat:{category:cat};
  const category=opts.category||opts.cat;const rounds=Math.max(1,Math.min(5,Math.floor(+opts.rounds||1)));
  if(!r||r.quiz||!s.data.userId)return ack&&ack({ok:false,error:'في جولة شغالة'});
  if(!gameEnabled('quiz'))return s.emit('roomError','لعبة الأسئلة موقوفة من الإدارة مؤقتًا');
  if(Date.now()-(r.lastQuizAt||0)<5000)return s.emit('roomError','انتظر شوي قبل جولة جديدة');r.lastQuizAt=Date.now();
  const startRound=(left)=>{
   const pool=QUESTIONS.filter(q=>!category||q[3]===category);
   const q=(pool.length?pool:QUESTIONS)[Math.floor(Math.random()*(pool.length?pool.length:QUESTIONS.length))];
   r.quiz={q:q[0],opts:q[1],answer:q[2],cat:q[3],answered:{},participants:[],matchId:null,roundsLeft:left,round:rounds-left+1,rounds};
   r.activity=(r.activity||0)+2;
   io.to(r.id).emit('quiz',{q:q[0],opts:q[1],by:s.data.name,cat:q[3],round:r.quiz.round,rounds});
   io.to(r.id).emit('chat',{name:'🎮 اللعبة',text:'سؤال '+(rounds>1?('الجولة '+r.quiz.round+'/'+rounds+': '):'')+q[0]+' — '+q[1].map((o,i)=>(i+1)+') '+o).join(' • ')});
   r.quiz.timer=setTimeout(()=>{if(r.quiz&&r.quiz.q===q[0]){
     io.to(r.id).emit('quizEnd',{answer:r.quiz.opts[r.quiz.answer],scores:r.gameScores||{},round:r.quiz.round,rounds});
     const left2=r.quiz.roundsLeft-1;r.quiz=null;
     if(left2>0)setTimeout(()=>{if(!r.quiz)startRound(left2);},2500);
    }},30000);};
  startRound(rounds);ack&&ack({ok:true,rounds});});
 s.on('quizAnswer',i=>{const r=findRoom(s);if(!r||!r.quiz||!s.data.userId||r.quiz.answered[s.data.userId])return;
  r.quiz.answered[s.data.userId]=true;const ok=i===r.quiz.answer;
  r.quiz.participants=r.quiz.participants||[];
  if(!r.quiz.participants.some(x=>x.userId===s.data.userId))
   r.quiz.participants.push({userId:s.data.userId,name:s.data.name,ok,score:ok?10:0});
  db.matchResults=db.matchResults||[];
  let _mr=r.quiz.matchId?db.matchResults.find(x=>x.id===r.quiz.matchId):null;
  if(!_mr){_mr={id:'match'+Date.now()+Math.floor(Math.random()*1e6),game:'quiz',roomId:r.id,roomName:r.name,winner:null,winnerId:null,winnerName:'',score:0,at:Date.now()};
   r.quiz.matchId=_mr.id;db.matchResults.unshift(_mr);}
  _mr.players=r.quiz.participants.map(x=>x.name);_mr.playerIds=r.quiz.participants.map(x=>x.userId);
  _mr.participants=r.quiz.participants.slice();
  if(ok&&!_mr.winnerId){_mr.winner=s.data.name;_mr.winnerId=s.data.userId;_mr.winnerName=s.data.name;_mr.score=10;}
  db.matchResults=db.matchResults.slice(0,500);save();
  if(ok){const u=byId(s.data.userId);if(u){u.points=(u.points||0)+10;addXp(u,10);save();}
   r.gameScores=r.gameScores||{};r.gameScores[s.data.userId||s.data.name]=(r.gameScores[s.data.userId||s.data.name]||0)+10;}
  s.emit('quizResult',{ok,points:ok?10:0});
  io.to(r.id).emit('chat',{name:'🎮 اللعبة',text:s.data.name+(ok?' جاوب صح +10 نقاط':' جاوب غلط')});sync(r);});
 s.on('wordStart',()=>{const r=findRoom(s);if(!r||r.wordGame||!s.data.userId)return;if(!gameEnabled('word'))return s.emit('roomError','لعبة تخمين الكلمة موقوفة من الإدارة مؤقتًا');if(Date.now()-(r.lastWordAt||0)<15000)return s.emit('roomError','انتظر شوي قبل جولة جديدة');r.lastWordAt=Date.now();const w=WORDS[Math.floor(Math.random()*WORDS.length)];
  r.wordGame={word:w[0],hint:w[1],by:s.data.name,byId:s.data.userId,guesses:{},guessers:[]};r.activity=(r.activity||0)+2;
  io.to(r.id).emit('wordGame',{hint:w[1],len:w[0].length,by:s.data.name});
  io.to(r.id).emit('chat',{name:'🔤 تخمين كلمة',text:'بدأت لعبة تخمين: '+w[1]+' ('+w[0].length+' حروف) — اكتب تخمينك بالشات'});
  setTimeout(()=>{if(r.wordGame){const _wg=r.wordGame;
     if((_wg.guessers||[]).length){db.matchResults=db.matchResults||[];
      db.matchResults.unshift({id:'match'+Date.now()+Math.floor(Math.random()*1e6),game:'word',roomId:r.id,roomName:r.name,winner:null,winnerId:null,winnerName:'',score:0,players:_wg.guessers.map(x=>x.name),playerIds:_wg.guessers.map(x=>x.userId),participants:_wg.guessers.slice(),at:Date.now()});
      db.matchResults=db.matchResults.slice(0,500);save();}
     io.to(r.id).emit('chat',{name:'🔤 تخمين كلمة',text:'انتهت اللعبة، الكلمة: '+_wg.word});r.wordGame=null;}},60000);});
 s.on('wordGuess',t=>{const r=findRoom(s);if(!r||!r.wordGame||!s.data.userId)return;const g=clean(t,30);r.wordGame.guesses=r.wordGame.guesses||{};r.wordGame.guessers=r.wordGame.guessers||[];if(!r.wordGame.guessers.some(x=>x.userId===s.data.userId))r.wordGame.guessers.push({userId:s.data.userId,name:s.data.name,ok:false,score:0});r.wordGame.guesses[s.data.userId]=(r.wordGame.guesses[s.data.userId]||0)+1;if(r.wordGame.guesses[s.data.userId]>10)return s.emit('roomError','خلصت محاولاتك بهالجولة');
  if(g===r.wordGame.word){const u=s.data.userId?byId(s.data.userId):null;
   if(u){u.points=(u.points||0)+15;addXp(u,15);save();}
   r.gameScores=r.gameScores||{};r.gameScores[s.data.userId||s.data.name]=(r.gameScores[s.data.userId||s.data.name]||0)+15;const _gp=r.wordGame.guessers.map(x=>x.userId===s.data.userId?Object.assign({},x,{ok:true,score:15}):x);db.matchResults=db.matchResults||[];db.matchResults.unshift({id:'match'+Date.now()+Math.floor(Math.random()*1e6),game:'word',roomId:r.id,roomName:r.name,winner:s.data.name,winnerId:s.data.userId,winnerName:s.data.name,score:15,players:_gp.map(x=>x.name),playerIds:_gp.map(x=>x.userId),participants:_gp,at:Date.now()});db.matchResults=db.matchResults.slice(0,500);
   io.to(r.id).emit('chat',{name:'🔤 تخمين كلمة',text:s.data.name+' خمّن صح 🎉 الكلمة: '+r.wordGame.word+' +15 نقطة'});
   r.wordGame=null;sync(r);}else s.emit('roomError','تخمين غلط، حاول مرة ثانية');});
 s.on('ludoCreate',()=>{const r=findRoom(s);if(!r||!r.users[s.id])return;if(!gameEnabled('ludo'))return s.emit('roomError','اللودو موقوف من الإدارة مؤقتًا');
  if(r.ludo&&r.ludo.phase!=='finished')return s.emit('roomError','في لعبة لودو شغالة بالغرفة 🎲');
  r.ludo={phase:'lobby',creatorSocketId:s.id,creatorUserId:s.data.userId,turn:0,dice:null,movable:[],winner:null,sixStreak:0,
   lastEvent:s.data.name+' فتح طاولة لودو، بانتظار لاعبين (2 إلى 4)',
   players:[{socketId:s.id,userId:s.data.userId,name:s.data.name,color:0,pieces:[-1,-1,-1,-1],connected:true,out:false}]};
  ludoChat(r,'🎲 '+s.data.name+' فتح لعبة لودو — اضغط «العب لودو» للانضمام');ludoEmit(r);});
 s.on('ludoJoin',()=>{const r=findRoom(s);if(!r||!r.users[s.id]||!r.ludo)return;
  const g=r.ludo;
  if(g.players.some(pl=>pl.socketId===s.id||(s.data.userId&&pl.userId===s.data.userId)))return s.emit('roomError','أنت أصلًا باللعبة 🎲');
  if(g.phase!=='lobby')return s.emit('roomError','اللعبة بدأت، تقدر تتفرج 👀');
  if(g.players.length>=4)return s.emit('roomError','الطاولة مليانة (4 لاعبين)');
  g.players.push({socketId:s.id,userId:s.data.userId,name:s.data.name,color:g.players.length,pieces:[-1,-1,-1,-1],connected:true,out:false});
  g.lastEvent=s.data.name+' انضم للودو ('+g.players.length+'/4)';ludoEmit(r);});
 s.on('ludoStart',()=>{const r=findRoom(s);if(!r||!r.ludo)return;const g=r.ludo;
  const isCreator=g.creatorSocketId===s.id||(s.data.userId&&g.creatorUserId===s.data.userId);
  if(!isCreator&&!canPerm432(r,s.data.userId,'seats'))return s.emit('roomError','بدء اللعبة من صاحب الطاولة أو مشرف عنده صلاحية المقاعد'); /* 4.70 (122) */
  if(g.phase==='rolling'||g.phase==='moving')return s.emit('roomError','اللعبة شغالة أصلًا');
  if(g.players.length<2)return s.emit('roomError','يلزم لاعبين على الأقل لبدء اللودو');
  ludoStartGame(r);});
 s.on('ludoEnd',()=>{const r=findRoom(s);if(!r||!r.ludo)return;const g=r.ludo;
  const isPlayer=g.players.some(pl=>pl.socketId===s.id);
  const isCreator=g.creatorSocketId===s.id||(s.data.userId&&g.creatorUserId===s.data.userId);
  if(!isCreator&&!canPerm432(r,s.data.userId,'seats'))return s.emit('roomError','إنهاء اللعبة من صاحب الطاولة أو مشرف عنده صلاحية المقاعد'); /* 4.70 (122) */
  r.ludo=null;ludoChat(r,'انتهت طاولة اللودو 🎲');io.to(r.id).emit('ludo',null);});
 s.on('ludoRoll',()=>{const r=findRoom(s);if(!r||!r.ludo)return;const g=r.ludo;
  if(g.phase!=='rolling')return;
  const pl=g.players[g.turn];if(!pl||pl.socketId!==s.id)return s.emit('roomError','مو دورك الحين 🎲');
  const dice=1+Math.floor(Math.random()*6);g.dice=dice;
  g.sixStreak=dice===6?(g.sixStreak||0)+1:0;
  if(g.sixStreak>=3){g.lastEvent=pl.name+' جاب 6 ثلاث مرات ورا بعض، راح دوره 😅';
   ludoChat(r,g.lastEvent);ludoNextTurn(r,false);ludoEmit(r);return;}
  g.movable=ludoMovable(pl,dice);
  if(!g.movable.length){g.lastEvent=pl.name+' رمى '+dice+' وما عنده حركة ممكنة';
   ludoChat(r,g.lastEvent);ludoNextTurn(r,false);ludoEmit(r);return;}
  g.phase='moving';g.lastEvent=pl.name+' رمى النرد: '+dice+(dice===6?' 🎉 دور إضافي بعد الحركة':'');
  ludoEmit(r);});
 s.on('ludoMove',idx=>{const r=findRoom(s);if(!r||!r.ludo)return;const g=r.ludo;
  if(g.phase!=='moving')return;
  const pl=g.players[g.turn];if(!pl||pl.socketId!==s.id)return s.emit('roomError','مو دورك الحين 🎲');
  const i=+idx;if(!Number.isInteger(i)||!g.movable.includes(i))return s.emit('roomError','هذي القطعة ما تقدر تتحرك بالنرد الحالي');
  const dice=g.dice;let extra=dice===6,captured=[],reached=false;
  if(pl.pieces[i]===-1){pl.pieces[i]=0;g.lastEvent=pl.name+' طلّع قطعة من البيت 🏠';}
  else{pl.pieces[i]+=dice;g.lastEvent=pl.name+' حرّك قطعة إلى '+pl.pieces[i];}
  const pos=pl.pieces[i];
  if(pos===56){reached=true;extra=true;g.lastEvent=pl.name+' وصّل قطعة للمركز ⭐ ('+pl.pieces.filter(x=>x===56).length+'/4)';}
  else if(pos>=0&&pos<=50){const global=(LUDO_COLORS[pl.color].offset+pos)%52;
   if(!LUDO_SAFE.includes(global)){
    for(const op of g.players){if(op===pl||op.out)continue;
     op.pieces.forEach((opPos,oi)=>{if(opPos>=0&&opPos<=50&&(LUDO_COLORS[op.color].offset+opPos)%52===global){
      op.pieces[oi]=-1;captured.push(op.name);}});}
    if(captured.length){extra=true;g.lastEvent=pl.name+' أكل قطعة '+captured.join(' و')+' ورجعها البيت 💥 دور إضافي';}}}
  if(pl.pieces.every(x=>x===56)){ludoFinish(r,pl,'أدخل قطعه الأربع');return;}
  ludoChat(r,g.lastEvent);
  ludoNextTurn(r,extra);
  if(extra&&g.phase!=='finished')g.lastEvent+=' — دورك مرة ثانية يا '+pl.name;
  else if(g.phase!=='finished')g.lastEvent+=' — الدور على '+g.players[g.turn].name;
  ludoEmit(r);});
 s.on('disconnect',()=>{leaveRoom(s);broadcastActive();});
});

// ===== Audit-fix extension v2 (22 Dec 2026): gaps found re-reading the full spec =====
const _idemFlight=new Set();
function idem(q,r){const k=clean(q.body&&q.body.clientRequestId,80);if(!k)return false;
 ensureExt();
 const path=String(q.path||q.url||'').split('?')[0];
 const bodyCopy=Object.assign({},q.body);delete bodyCopy.clientRequestId;delete bodyCopy.pin;delete bodyCopy.confirm;delete bodyCopy.password;delete bodyCopy.confirmPassword;delete bodyCopy.totp;delete bodyCopy.stepUpPassword;
 const hash=crypto.createHash('sha256').update(path+'|'+JSON.stringify(bodyCopy,Object.keys(bodyCopy).sort())).digest('hex').slice(0,32);
 const key=q.user.id+':'+path+':'+k;
 const prev=db.processedReqs[key];
 if(prev){const prevHash=(prev&&typeof prev==='object')?prev.hash:null;
  if(prevHash&&prevHash!==hash){r.status(409).json({error:'رقم الطلب مستخدم لعملية مختلفة — حدّث وحاول من جديد'});return true;}
  r.json({ok:true,duplicate:true,coins:q.user.coins||0,diamonds:q.user.diamonds||0});return true;}
 if(db.processedReqs[q.user.id+':'+k]){ // legacy pre-4.13 key
  r.json({ok:true,duplicate:true,coins:q.user.coins||0,diamonds:q.user.diamonds||0});return true;}
 if(_idemFlight.has(key)){r.status(409).json({error:'العملية جارية، انتظر لحظة'});return true;}
 _idemFlight.add(key);
 const _json=r.json.bind(r);
 r.json=(body)=>{ _idemFlight.delete(key);
   if(r.statusCode>=200&&r.statusCode<400){db.processedReqs[key]={at:Date.now(),hash,fin:true};
     if(typeof pruneProcessed418==='function')pruneProcessed418();
     save();}
   return _json(body);};
 return false;}
function checkWalletPin(q){if(!q.user||!q.user.walletPinHash)return true;
 if(q.user.pinLockUntil&&q.user.pinLockUntil>Date.now())return false;
 const ok=verify(String((q.body&&q.body.pin)||''),q.user.walletPinHash);
 if(ok){q.user.pinFails=0;}else{q.user.pinFails=(q.user.pinFails||0)+1;if(q.user.pinFails>=5){q.user.pinLockUntil=Date.now()+10*60*1000;q.user.pinFails=0;notify(q.user.id,'انقفل رمز PIN للمحفظة 10 دقائق بعد محاولات غلط 🔒','security');if(typeof secLog417==='function')secLog417('pin-lockout',q.user.id,q.user.id,'قفل رمز PIN للمحفظة بعد محاولات غلط',q.ip,'high'); /* 4.70 (129) */}save();}
 return ok;}
app.post('/api/wallet/pin',auth,(q,r)=>{const pin=String(q.body.pin||'');
 if(!q.user.walletPinHash&&pin!==''){ /* 4.70 (129): التعيين الأول بكلمة سر الحساب */
  {const _pg=pwGate468(q,q.body.password,'pin-first-set');if(!_pg.ok)return r.status(_pg.locked?429:403).json({error:_pg.locked?'محاولات كثيرة غلط، انتظر 10 دقائق':'تعيين رمز PIN أول مرة يحتاج كلمة سر حسابك 🔐',needPassword:true});}}
 if(q.user.walletPinHash){
  {const _pg486=pwGate468(q,q.body.password,'pin-change');if(!_pg486.ok)return r.status(_pg486.locked?429:403).json({error:_pg486.locked?'محاولات كثيرة غلط، انتظر 10 دقائق':'تغيير/إزالة رمز PIN يحتاج كلمة سر حسابك أيضًا 🔐',needPassword:true});} /* 4.86 */
  if(q.user.pinLockUntil&&q.user.pinLockUntil>Date.now())return r.status(403).json({error:'رمز PIN مقفل مؤقتًا بعد محاولات غلط'});
  if(!verify(String(q.body.oldPin||''),q.user.walletPinHash)){
   q.user.pinFails=(q.user.pinFails||0)+1;
   if(q.user.pinFails>=5){q.user.pinLockUntil=Date.now()+10*60*1000;q.user.pinFails=0;notify(q.user.id,'انقفل رمز PIN للمحفظة 10 دقائق بعد محاولات غلط 🔒','security');if(typeof secLog417==='function')secLog417('pin-lockout',q.user.id,q.user.id,'قفل رمز PIN للمحفظة بعد محاولات غلط',q.ip,'high'); /* 4.70 (129) */}
   save();return r.status(403).json({error:'رمز PIN الحالي غلط'});}
  q.user.pinFails=0;}
 if(pin===''){const _hadPin470=!!q.user.walletPinHash;delete q.user.walletPinHash;
  if(_hadPin470){if(typeof secLog417==='function')secLog417('pin-remove',q.user.id,q.user.id,'إزالة رمز PIN للمحفظة',q.ip,'warn');notify(q.user.id,'أُزيل رمز PIN محفظتك 🔐 إذا مو أنت غيّر كلمة السر فورًا','security');}
  save();return r.json({ok:true,pinSet:false});}
 if(!/^\d{4,8}$/.test(pin))return r.status(400).json({error:'رمز PIN أرقام من 4 إلى 8'});
 const _pinKind470=q.user.walletPinHash?'pin-change':'pin-set';
 q.user.walletPinHash=hash(pin);
 if(typeof secLog417==='function')secLog417(_pinKind470,q.user.id,q.user.id,(_pinKind470==='pin-set'?'تعيين':'تغيير')+' رمز PIN للمحفظة',q.ip,'warn'); /* 4.70 (129) */
 notify(q.user.id,(_pinKind470==='pin-set'?'تفعّل':'تغيّر')+' رمز PIN محفظتك 🔐 إذا مو أنت غيّر كلمة السر فورًا','security');
 save();r.json({ok:true,pinSet:true});});
function riyadhDay(){try{return new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Riyadh'}).format(new Date());}
 catch(e){return new Date().toISOString().slice(0,10);}}
app.get('/api/daily',auth,(q,r)=>r.json({claimed:q.user.lastDaily===riyadhDay(),reward:{coins:10,xp:20}}));
app.post('/api/daily',auth,(q,r)=>{if(idem(q,r))return;const day=riyadhDay();
 if(q.user.lastDaily===day)return r.status(400).json({error:'أخذت مكافأة اليوم، تعال بكرة 🌅'});
 q.user.lastDaily=day;q.user.coins=(q.user.coins||0)+10;
 db.gifts.unshift({id:Date.now()+Math.random(),type:'reward',fromId:0,fromName:'التطبيق',toId:q.user.id,toName:q.user.name,giftId:'daily',icon:'🌅',title:'مكافأة نشاط يومية',cost:10,at:Date.now(),roomId:''});
 db.gifts=db.gifts.slice(0,100000);balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:q.user.id,kind:'daily',amount:10,coinsDelta:10,diamondsDelta:0,currency:'coins',coins:q.user.coins,diamonds:q.user.diamonds||0,at:Date.now(),by:'daily'});addXp(q.user,20);save();
 r.json({ok:true,coins:q.user.coins,xp:q.user.xp,level:levelOf(q.user)});});
// sessions / devices (metadata only; tokens never leave the server)
db.sessionMeta=db.sessionMeta||{};
function noteSession(req,token,userId){db.sessionMeta=db.sessionMeta||{};
 const _ua=clean(req.headers['user-agent'],120),_ip=clean(req.ip,45);
 const _known=Object.values(db.sessionMeta).filter(m=>m&&m.userId===userId);
 const _u458=typeof byId==='function'?byId(userId):null;const _devH458=tokHash(_ua||'unknown');
 let _newDevice=_known.length>0&&!_known.some(m=>(m.ua||'')===_ua);
 if(_u458){_u458.knownDevices458=Array.isArray(_u458.knownDevices458)?_u458.knownDevices458:[];
  if(!_u458.knownDevices458.length&&_known.length)_u458.knownDevices458=[...new Set(_known.map(m=>tokHash(m.ua||'unknown')))].map(x=>({h:x,at:Date.now(),last:Date.now()}));
  _newDevice=_u458.knownDevices458.length>0&&!_u458.knownDevices458.some(d=>d.h===_devH458);
  const _ex458=_u458.knownDevices458.find(d=>d.h===_devH458);
  if(_ex458)_ex458.last=Date.now();else _u458.knownDevices458.push({h:_devH458,at:Date.now(),last:Date.now()});
  _u458.knownDevices458=_u458.knownDevices458.slice(-20);}
 db.sessionMeta[tokHash(token)]={userId,at:Date.now(),expiresAt:Date.now()+SESSION_TTL_MS,
 ua:_ua,ip:_ip,lastActivity:Date.now()};
 if(_newDevice){notify(userId,'تم تسجيل دخول من جهاز جديد لحسابك 🔐 إذا مو أنت غيّر كلمة السر وأنهِ الجلسات','security');
  if(typeof secLog417==='function')secLog417('new-device-login',userId,userId,'دخول من جهاز جديد (UA مختلف)',_ip,'warn');}
 else if(_u458&&_u458.knownDevices458&&_u458.knownDevices458.length===1&&_known.length===0){
  if(typeof secLog417==='function')secLog417('first-device-login',userId,userId,'أول جهاز مسجل للحساب',_ip,'info');} /* 4.70 (126) */
 save();}
app.get('/api/sessions',auth,(q,r)=>{const list=Object.entries(db.sessionMeta||{})
 .filter(([t,m])=>m.userId===q.user.id&&db.sessions[t]===q.user.id)
 .map(([t,m])=>({id:t.slice(0,12),at:m.at,lastActivity:m.lastActivity||m.at,ua:m.ua,current:t===tokHash(q.token)})).sort((a,b)=>b.at-a.at);
 r.json({sessions:list});});
app.post('/api/sessions/revoke-others',auth,(q,r)=>{if((()=>{const _p=pwGate468(q,q.body.password||q.body.confirmPassword,'revoke-others');if(!_p.ok)return true;
 return q.user.totpEnabled&&!totpGate418(q.user,String(q.body.totp||''),q.ip,'revoke-others').ok;})())return r.status(403).json({error:'إنهاء الجلسات الأخرى يحتاج كلمة السر أو رمز التحقق 🔐',needStepUp:true,needTotp:!!q.user.totpEnabled&&(!!q.body.password||!!q.body.confirmPassword)});let n=0;notify(q.user.id,'تم إنهاء جلساتك الأخرى 🔐','security');
 for(const t in db.sessions)if(db.sessions[t]===q.user.id&&t!==tokHash(q.token)){tombstone477(t,q.user.id,'revoke-others',q.ip);delete db.sessions[t];delete db.sessionMeta[t];n++;} /* 4.86 */
 if(typeof disconnectSessions417==='function')disconnectSessions417(q.user.id,tokHash(q.token));
 if(typeof secLog417==='function')secLog417('sessions-revoke-others',q.user.id,q.user.id,'إنهاء '+n+' جلسة أخرى',q.ip,'warn');
 save();r.json({ok:true,revoked:n});});
// room owner statistics panel
app.get('/api/room-stats',auth,(q,r)=>{const room=rooms.find(x=>x.id===clean(q.query.roomId,40));
 if(!room)return r.status(404).json({error:'الروم غير موجود'});
 if(!canOwner(room,q.user.id))return r.status(403).json({error:'إحصائيات الروم لصاحبه فقط'}); /* 4.86 */
 const sup=db.gifts.filter(g=>g.roomId===room.id&&g.type==='support');
 const gft=db.gifts.filter(g=>g.roomId===room.id&&g.type==='gift');
 r.json({room:{id:room.id,name:room.name,category:room.category,seatsCount:room.seatsCount,
  entryMode:room.entryMode||'public',locked:!!room.locked,createdAt:room.createdAt||null},
  visits:room.visits||0,activity:room.activity||0,now:Object.keys(room.users).length,
  minutes:Math.round((room.totalDuration||0)/60000),
  supportTotal:sup.reduce((a,g)=>a+(g.cost||0),0),supportCount:sup.length,
  giftTotal:gft.reduce((a,g)=>a+(g.cost||0),0),giftCount:gft.length,
  supporters:supportersOf(g=>g.roomId===room.id).slice(0,10),
  gameScores:room.gameScores||{}});});
// admin: delete a content item (background/frame/badge)
app.post('/api/admin/content-delete',auth,ownerOnly,(q,r)=>{
 const kind=clean(q.body.kind,20),id=clean(q.body.id,60);
 if(!['backgrounds','frames','badges'].includes(kind))return r.status(400).json({error:'نوع غير صحيح'});
 db.content=db.content||{backgrounds:[],frames:[],badges:[],categories:[]};
 const before=(db.content[kind]||[]).length;
 db.content[kind]=(db.content[kind]||[]).filter(x=>x.id!==id);
 logAdmin(q.user,'content-delete',kind+' '+id);save();
 r.json({ok:true,removed:before-db.content[kind].length,content:db.content});});

// ===== v3 extension (22 Dec 2026): diamonds, verified, favorites, daily event, admin balance =====
// First admin (db.firstAdminId) is protected: cannot be deleted/suspended/unverified;
// new accounts never get admin automatically (only the very first account ever did).
app.post('/api/fav-room',auth,(q,r)=>{const id=clean(q.body.roomId,40);
 if(!rooms.some(x=>x.id===id))return r.status(400).json({error:'الروم غير موجود'});
 q.user.favRooms=q.user.favRooms||[];const i=q.user.favRooms.indexOf(id);
 if(i>=0)q.user.favRooms.splice(i,1);else q.user.favRooms.push(id);
 save();r.json({ok:true,favRooms:q.user.favRooms,favorite:i<0});});
app.post('/api/wallet/convert',auth,(q,r)=>{const dir=clean(q.body.dir,20),amount=Number(q.body.amount);if(!Number.isInteger(amount))return r.status(400).json({error:'كمية التحويل عدد صحيح — الكسور مرفوضة، ما انقصّ شي'});
 if(idem(q,r))return;
 if(!(amount>=1&&amount<=100000))return r.status(400).json({error:'اكتب مبلغ صحيح'});
 if(!checkWalletPin(q))return r.status(403).json({error:'رمز PIN للمحفظة مطلوب أو غلط'});
 finSettings438();const _d2c=db.fin438.diaToCoins,_c2d=db.fin438.coinsToDia;
 let _cd=0,_dd=0;
 if(dir==='dia2coins'){if((q.user.diamonds||0)<amount)return r.status(402).json({error:'ماساتك ما تكفي'});
  finDiaWallet440(q.user);q.user.diamonds-=amount;const _sp=finDiaDebit440(q.user,amount);
  _cd=amount*_d2c;_dd=-amount;q.user.coins=(q.user.coins||0)+_cd;
  const _eligDia=_sp.eligible,_freeDia=amount-_eligDia;
  finCredit438(q.user,_eligDia*_d2c,'granted');finCredit438(q.user,_freeDia*_d2c,'free');}
 else if(dir==='coins2dia'){const cost=amount*_c2d;if((q.user.coins||0)<cost)return r.status(402).json({error:'تحتاج '+cost+' كوينز مقابل '+amount+' ماسة'});
  finReconcile438(q.user);q.user.coins-=cost;const _sp2=finDebit438(q.user,cost);
  _cd=-cost;_dd=amount;q.user.diamonds=(q.user.diamonds||0)+amount;
  const _eligFrac=cost>0?_sp2.eligible/cost:0,_eligDia2=Math.floor(amount*_eligFrac);
  finDiaCredit440(q.user,_eligDia2,'granted');finDiaCredit440(q.user,amount-_eligDia2,'free');}
 else return r.status(400).json({error:'اتجاه تحويل غير صحيح'});
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:q.user.id,kind:'convert',dir,amount,coinsDelta:_cd,diamondsDelta:_dd,coins:q.user.coins,diamonds:q.user.diamonds,at:Date.now(),by:'self'});
 save();
 r.json({ok:true,coins:q.user.coins,diamonds:q.user.diamonds,rate:'1 ماسة = '+_d2c+' كوينز عند التحويل، وشراء الماسة بالكوينز = '+_c2d+' كوينز'});});
app.post('/api/admin/balance',auth,ownerOnly,(q,r)=>{const t=byId(+q.body.id);
 if(!t)return r.status(400).json({error:'غير موجود'});
 if(idem(q,r))return;
 const reason=clean(q.body.reason,200);
 if(reason.length<2)return r.status(400).json({error:'اكتب سبب المنح/الخصم'});
 if(q.body.confirm!==true)return r.status(400).json({error:'لازم تأكيد العملية'});
 const dc=Number(q.body.coins||0),dd=Number(q.body.diamonds||0);
 if(!Number.isInteger(dc)||!Number.isInteger(dd)||Math.abs(dc)>1000000||Math.abs(dd)>100000)
  return r.status(400).json({error:'كمية صحيحة ضمن الحد (كوينز ±1,000,000، ماسات ±100,000)'});
 if(!dc&&!dd)return r.status(400).json({error:'اكتب مبلغ منح أو خصم'});
 if((t.coins||0)+dc<0||(t.diamonds||0)+dd<0)return r.status(400).json({error:'الخصم أكبر من الرصيد'});
 const _bc=t.coins||0,_bd=t.diamonds||0;finReconcile438(t);finDiaWallet440(t);
 if(dc<0||dd<0)finOwnerDebit447(t,Math.max(0,-dc),Math.max(0,-dd));t.coins=_bc+dc;t.diamonds=_bd+dd;if(dc>0)finCredit438(t,dc,'granted');if(dd>0)finDiaCredit440(t,dd,'granted');
 const kind=(dc<0||dd<0)&&(dc<=0&&dd<=0)?'owner-revoke':((dc>0&&dd<0)||(dc<0&&dd>0)?'owner-adjust':'owner-grant');
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:t.id,kind,coinsDelta:dc,diamondsDelta:dd,coins:t.coins,diamonds:t.diamonds,beforeCoins:_bc,beforeDiamonds:_bd,at:Date.now(),by:q.user.name,byId:q.user.id,reversesOpId:clean(q.body.correctionOf,60)||null,correction:!!q.body.correctionOf,reason});
 legacyGrantLog(q,t,'currency','كوينز '+(dc>=0?'+':'')+dc+' ماسات '+(dd>=0?'+':'')+dd+' (balance)',kind==='owner-revoke'?'revoke':'grant');save();
 notify(t.id,'عدّل المالك رصيدك: كوينز '+(dc>=0?'+':'')+dc+' • ماسات '+(dd>=0?'+':'')+dd+' — السبب: '+reason+' • رصيدك الآن 🪙 '+t.coins+' 💎 '+t.diamonds,'payment');
 r.json({ok:true,user:Object.assign(pub(t),{coins:t.coins,diamonds:t.diamonds})});});
app.post('/api/admin/set-verified',auth,ownerOnly,(q,r)=>{const t=byId(+q.body.id);
 if(!t)return r.status(400).json({error:'غير موجود'});
 if(t.id===db.firstAdminId&&!q.body.verified)return r.status(403).json({error:'توثيق المدير الأول محمي'});
 t.verified=!!q.body.verified;logAdmin(q.user,t.verified?'verify':'unverify',t.username);save();
 notify(t.id,t.verified?'حصلت على شارة التوثيق ☑️':'انشالت شارة التوثيق','info');
 r.json({ok:true,user:pub(t)});});
const DAILY_QS=[['كم عدد أيام السنة الكبيسة؟',['364','365','366','367'],2],['ما عاصمة السعودية؟',['جدة','الرياض','مكة','الدمام'],1],['كم لون في قوس قزح؟',['5','6','7','8'],2],['ما أكبر كوكب؟',['المريخ','زحل','المشتري','نبتون'],2],['كم دقيقة في ساعتين؟',['90','100','120','140'],2],['ما أسرع حيوان بري؟',['الأسد','الفهد','الحصان','الغزال'],1],['كم عدد قارات العالم؟',['5','6','7','8'],2]];
function dailyQ(){const day=riyadhDay();let h=0;for(const c of day)h=(h*31+c.charCodeAt(0))>>>0;return DAILY_QS[h%DAILY_QS.length];}
app.get('/api/events',auth,(q,r)=>{const day=riyadhDay(),dq=dailyQ();
 r.json({day,dailyClaimed:q.user.lastDaily===day,eventDone:q.user.lastEventDay===day,
  event:{title:'🎉 فعالية اليوم: سؤال اليوم',question:dq[0],options:dq[1],reward:'2 ماسة + 30 خبرة'},
  dailyReward:{coins:10,xp:20}});});
app.post('/api/events/answer',auth,(q,r)=>{if(idem(q,r))return;const day=riyadhDay();
 if(q.user.lastEventDay===day)return r.status(400).json({error:'شاركت بفعالية اليوم، تعال بكرة 🎉'});
 const dq=dailyQ(),ok=+q.body.answer===dq[2];q.user.lastEventDay=day;
 if(ok){q.user.diamonds=(q.user.diamonds||0)+2;balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:q.user.id,kind:'daily-event',amount:2,coinsDelta:0,diamondsDelta:2,currency:'diamonds',coins:q.user.coins||0,diamonds:q.user.diamonds,at:Date.now(),by:'event'});addXp(q.user,30);}
 save();r.json({ok,correct:dq[1][dq[2]],diamonds:q.user.diamonds||0,xp:q.user.xp,level:levelOf(q.user)});});
app.get('/api/health',(q,r)=>r.json({ok:true,version:typeof APP_VERSION!=='undefined'?APP_VERSION:null,at:Date.now(),dbEnc:{required:typeof DB_ENC_REQUIRED488!=='undefined'&&DB_ENC_REQUIRED488,on:typeof _dbEncOn465!=='undefined'&&_dbEncOn465},cas:{enabled:typeof CAS484!=='undefined'&&CAS484,conflict:typeof supaCasConflict484!=='undefined'&&supaCasConflict484}})); /* 4.88 (6/7): حالة بلا قيم */


// ===== v4 comprehensive extension (23 Dec 2026) =====
// Language, app settings, username change, self-suspend, visited rooms, room bans/activity,
// owner transfer, enhanced chat data, group DMs + read receipts + mute + search,
// appearance shop, VIP expiry/renewal, tasks, notifications management,
// match results, admin events/reports/staff, support tickets. Nothing removed.
const APP_VERSION='4.88.0'; /* 4.83: مصدر الإصدار الوحيد — الواجهة تحمل 0.00.0 ويستبدلها الخادم عند التقديم بنفس الطول */
let _extReady=false;
function ensureExt(force){if(_extReady&&!force&&db.users.every(u=>u.taskCounters&&u.ownedItems&&u.itemGrants))return;
 if(!db.appSettings||typeof db.appSettings!=='object')db.appSettings={appName:'ملتقى الأحبة',primary:'#341c63',accent:'#f5c518',logoEmoji:'🎙️',logoImage:'',bg:'',version:APP_VERSION};
 db.appSettings.version=APP_VERSION;
 db.tickets=Array.isArray(db.tickets)?db.tickets:[];db.ticketSeq=db.ticketSeq||1000;
 db.groupChats=Array.isArray(db.groupChats)?db.groupChats:[];db.groupSeq=db.groupSeq||0;
 db.matchResults=Array.isArray(db.matchResults)?db.matchResults:[];
 db.adminEvents=Array.isArray(db.adminEvents)?db.adminEvents:[];
 db.shopCustom=Array.isArray(db.shopCustom)?db.shopCustom:[];
 db.shopPrices=(db.shopPrices&&typeof db.shopPrices==='object')?db.shopPrices:{};
 db.staffRoles=(db.staffRoles&&typeof db.staffRoles==='object')?db.staffRoles:{};
 for(const u of db.users){
  u.lang=u.lang==='en'?'en':'ar';u.visitedRooms=Array.isArray(u.visitedRooms)?u.visitedRooms:[];
  u.mutedChats=Array.isArray(u.mutedChats)?u.mutedChats:[];u.ownedItems=Array.isArray(u.ownedItems)?u.ownedItems:[];
  u.nameColor=u.nameColor||'';u.vipExpiresAt=u.vipExpiresAt||null;u.usernameChangedAt=u.usernameChangedAt||0;
  u.selfSuspendedUntil=u.selfSuspendedUntil||0;u.taskClaims=(u.taskClaims&&typeof u.taskClaims==='object')?u.taskClaims:{};
  if(!u.taskCounters||typeof u.taskCounters!=='object')u.taskCounters={day:'',week:'',chat:0,gift:0,join:0,dm:0,wChat:0,wGift:0,wJoin:0,follow:0,wFollow:0};
   u.itemGrants=(u.itemGrants&&typeof u.itemGrants==='object'&&!Array.isArray(u.itemGrants))?u.itemGrants:{};
   for(const _oid of u.ownedItems)if(!u.itemGrants[_oid])u.itemGrants[_oid]={expiresAt:null,source:'legacy',at:u.created||Date.now()};
   u.entranceId=u.entranceId||'';u.entranceOff=!!u.entranceOff;u.hostBadge=!!u.hostBadge;u.hostSince=u.hostSince||null;
   u.roomEffect=u.roomEffect||'';u.roomBgItem=u.roomBgItem||'';u.roomBgCss=u.roomBgCss||'';
 }
 for(const r of rooms){
  if(!Array.isArray(r.bannedUsers)){const meta=db.rooms.find(x=>x.id===r.id);r.bannedUsers=(meta&&Array.isArray(meta.bannedUsers))?meta.bannedUsers:[];}
  if(!Array.isArray(r.activityLog)){const meta=db.rooms.find(x=>x.id===r.id);r.activityLog=(meta&&Array.isArray(meta.activityLog))?meta.activityLog:[];}
  if(!Array.isArray(r.chatLog))r.chatLog=[];
 }
 db.processedReqs=(db.processedReqs&&typeof db.processedReqs==='object')?db.processedReqs:{};
 db.verifyReqs=Array.isArray(db.verifyReqs)?db.verifyReqs:[];
 db.packagePrices=(db.packagePrices&&typeof db.packagePrices==='object')?db.packagePrices:{};
 db.customPackages=Array.isArray(db.customPackages)?db.customPackages:[];
 db.packageOverrides=(db.packageOverrides&&typeof db.packageOverrides==='object')?db.packageOverrides:{};
 db.grantLog=Array.isArray(db.grantLog)?db.grantLog:[];
 if(!db.manualTopupSettings||typeof db.manualTopupSettings!=='object'||Array.isArray(db.manualTopupSettings))
  db.manualTopupSettings={methodName:'',accountNumber:'',beneficiary:'',notes:'',enabled:true};
 db.manualTopupRequests=Array.isArray(db.manualTopupRequests)?db.manualTopupRequests:[];
 _extReady=true;
}
function roomLog(r,action,by,detail){
 r.activityLog=r.activityLog||[];r.activityLog.unshift({id:Date.now()+Math.random(),action,by:by||'',detail:clean(detail,160),at:Date.now()});
 r.activityLog=r.activityLog.slice(0,200);
 if(r.fixed){db.fixedRooms=db.fixedRooms||{};db.fixedRooms[r.id]=Object.assign({},db.fixedRooms[r.id]||{},{activityLog:r.activityLog});save();} /* 4.80: سجل الغرف الثابتة يُحفظ */
 const meta=db.rooms.find(x=>x.id===r.id);if(meta){meta.activityLog=r.activityLog;meta.bannedUsers=r.bannedUsers||[];save();}
}
function taskBump(u,kind){
 if(!u)return;ensureExt();if(!u.taskCounters)u.taskCounters={day:'',week:'',chat:0,gift:0,join:0,dm:0,wChat:0,wGift:0,wJoin:0};const c=u.taskCounters,day=riyadhDay();
 const _d=new Date(day+'T12:00:00Z');const _dn=(_d.getUTCDay()+6)%7;_d.setUTCDate(_d.getUTCDate()-_dn+3);
 const _first=new Date(Date.UTC(_d.getUTCFullYear(),0,4));const _wkN=1+Math.round(((_d-_first)/86400000-3+((_first.getUTCDay()+6)%7))/7);
 const wk=_d.getUTCFullYear()+'-W'+String(_wkN).padStart(2,'0');
 if(c.day!==day){c.day=day;c.chat=0;c.gift=0;c.join=0;c.dm=0;c.follow=0;}
 if(c.week!==wk){c.week=wk;c.wChat=0;c.wGift=0;c.wJoin=0;c.wFollow=0;}
 if(kind==='chat'){c.chat++;c.wChat++;}else if(kind==='gift'){c.gift++;c.wGift++;}
 else if(kind==='join'){c.join++;c.wJoin++;}else if(kind==='dm'){c.dm++;}else if(kind==='follow'){c.follow=(c.follow||0)+1;}else if(kind==='wFollow'){c.wFollow=(c.wFollow||0)+1;}
}
app.use((q,r,n)=>{try{ensureExt();}catch(e){}n();});
app.get('/api/app-settings',(q,r)=>{ensureExt();const a=db.appSettings||{};const safe={};for(const k of ['appName','primary','accent','logoEmoji','logoImage','bg','version','announcement','maintenance'])if(a[k]!==undefined)safe[k]=a[k];r.json({settings:safe,version:APP_VERSION});});
app.post('/api/admin/app-settings',auth,admin,(q,r)=>{
 const s=db.appSettings;
 if(!isOwnerUser(q.user)&&(q.body.appName!==undefined||q.body.logoEmoji!==undefined||q.body.logoImage!==undefined))
  return r.status(403).json({error:'هوية التطبيق (الاسم والشعار) للمالك فقط'});
 if(q.body.appName!==undefined)s.appName=clean(q.body.appName,40)||s.appName;
 for(const k of ['primary','accent'])if(/^#[0-9a-fA-F]{6}$/.test(String(q.body[k]||'')))s[k]=q.body[k];
 if(q.body.logoEmoji!==undefined)s.logoEmoji=clean(q.body.logoEmoji,8)||'🎙️';
 if(q.body.logoImage!==undefined){const v=String(q.body.logoImage||'');if(v===''||(validImg(v)))s.logoImage=v;else return r.status(400).json({error:'صورة الشعار كبيرة'});}
 if(q.body.bg!==undefined){const v=String(q.body.bg||'');if(v.length<300&&(v===''||/^#[0-9a-fA-F]{6}$/.test(v)||v.startsWith('linear-gradient')))s.bg=v;}
 logAdmin(q.user,'app-settings',s.appName);save();{const _safe460={};for(const k of ['appName','primary','accent','logoEmoji','logoImage','bg','version','announcement','maintenance'])if(s[k]!==undefined)_safe460[k]=s[k];io.emit('appSettings',_safe460);}r.json({ok:true,settings:s});});
app.post('/api/settings/lang',auth,(q,r)=>{q.user.lang=q.body.lang==='en'?'en':'ar';save();r.json({ok:true,lang:q.user.lang});});
app.post('/api/account/username',auth,(q,r)=>{
 const nu=clean(q.body.username,30).toLowerCase();
 if(totpSelf460(q,r,'username-change'))return;
 {const _pg=pwGate468(q,q.body.password,'account-sensitive');if(!_pg.ok)return r.status(_pg.locked?429:400).json({error:_pg.locked?'محاولات كثيرة غلط، انتظر 10 دقائق':'كلمة السر غلط'});}
 if(!/^[a-z0-9_.-]{3,30}$/.test(nu))return r.status(400).json({error:'اسم المستخدم إنجليزي 3 أحرف على الأقل'});
 if(db.users.some(u=>u.id!==q.user.id&&u.username===nu))return r.status(400).json({error:'اسم المستخدم مستخدم'});
 if(q.user.id!==db.firstAdminId&&(nu===ownerEnv476()||['admin','owner','support','system','moderator','mod','help','official','multaqa','najm','root','staff','security','supervisor'].includes(nu)))return r.status(400).json({error:'اسم المستخدم هذا محجوز لإدارة التطبيق'}); /* 4.73/4.76: لا ترقية نفس بتغيير الاسم لاسم المالك */
 const wait=30*24*3600*1000-(Date.now()-(q.user.usernameChangedAt||0));
 if(q.user.usernameChangedAt&&wait>0&&!q.user.isAdmin)return r.status(429).json({error:'تقدر تغير اسم المستخدم مرة كل 30 يوم، باقي '+Math.ceil(wait/86400000)+' يوم'});
 const old=q.user.username;q.user.username=nu;q.user.usernameChangedAt=Date.now();if(typeof secLog417==='function')secLog417('username-change',q.user.id,q.user.id,'تغيير اسم المستخدم '+old+' ← '+nu,q.ip,'warn');notify(q.user.id,'تم تغيير اسم مستخدمك إلى '+nu+' 🔐','security');save();
 r.json({ok:true,old,username:nu,user:pub(q.user,true)});});
app.post('/api/account/self-suspend',auth,(q,r)=>{
 if(q.user.id===db.firstAdminId)return r.status(403).json({error:'حساب المدير الأول محمي'});
 {const _pg=pwGate468(q,q.body.password,'account-sensitive');if(!_pg.ok)return r.status(_pg.locked?429:400).json({error:_pg.locked?'محاولات كثيرة غلط، انتظر 10 دقائق':'كلمة السر غلط'});}
 const days=Math.max(1,Math.min(90,Math.floor(+q.body.days||7)));
 q.user.selfSuspendedUntil=Date.now()+days*86400000;
 for(const t in db.sessions)if(db.sessions[t]===q.user.id&&t!==tokHash(q.token))delete db.sessions[t];
 save();r.json({ok:true,until:q.user.selfSuspendedUntil,days});});
app.post('/api/account/reactivate',(q,r)=>{
 const ident=clean(q.body.username,80).toLowerCase();const lk='react:'+(q.ip||'')+'|'+ident;
 const _ph=normalizePhone(q.body.username);
 const u=db.users.find(x=>x.username===ident||(x.email&&x.email===ident)||(_ph&&normalizePhone(x.phone)===_ph));
 if(loginBlocked(lk)){if(typeof secLogThrottle470==='function')secLogThrottle470('rb|'+lk,'reactivate-blocked',u?u.id:null,u?u.id:null,'محاولة إعادة تفعيل أثناء القفل',q.ip,'warn');return r.status(429).json({error:'محاولات كثيرة، انتظر 10 دقائق'});} /* 4.70 (125) */
 if(!u||!verify(String(q.body.password||''),u.pass)){loginFail(lk);if(typeof secLog417==='function')secLog417('reactivate-fail',u?u.id:null,u?u.id:null,'محاولة إعادة تفعيل فاشلة ('+(u?'كلمة سر غلط':'حساب غير موجود')+')',q.ip,'warn');return r.status(401).json({error:'بيانات الدخول غلط'});}
 u.selfSuspendedUntil=0;if(typeof secLog417==='function')secLog417('account-reactivated',u.id,u.id,'إعادة تفعيل حساب موقوف ذاتيًا',q.ip,'info');save();r.json({ok:true});});
app.get('/api/visited',auth,(q,r)=>{
 const list=(q.user.visitedRooms||[]).map(id=>rooms.find(x=>x.id===id)).filter(Boolean)
  .map(x=>({id:x.id,name:x.name,count:Object.keys(x.users).length,ownerName:x.ownerName,category:x.category,private:!!x.passHash}));
 r.json({visited:list});});
app.get('/api/follow-lists',auth,(q,r)=>{
 const target=q.query.id?byId(+q.query.id):q.user;if(!target)return r.status(404).json({error:'غير موجود'});
 const _tp418=target.privacy||{};
 const _tCan418=!((target.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(target.id))&&(target.id===q.user.id||!_tp418.accountPrivate||(target.friends||[]).includes(q.user.id)||((db.followReqs||[]).some(x=>x.from===q.user.id&&x.to===target.id&&x.status==='accepted'))); /* 4.69 (112) */
 if(target.id!==q.user.id&&(_tp418.showProfile===false||!_tCan418))return r.json({following:[],followers:[],friends:[],private:true});
 const online=new Set();for(const s of io.sockets.sockets.values())if(s.data.userId)online.add(s.data.userId);
 const map=ids=>(ids||[]).map(id=>byId(id)).filter(Boolean).map(u=>Object.assign(pub(u),{online:onlineVisible465(u)&&online.has(u.id)}));
 r.json({following:(target.id===q.user.id||_tp418.showFollowing!==false)?map(target.following):[],followers:(target.id===q.user.id||_tp418.showFollowers!==false)?map(db.users.filter(x=>(x.following||[]).includes(target.id)).map(x=>x.id)):[],
  friends:(target.id===q.user.id||_tp418.showFollowers!==false)?map(target.friends):[]});});
app.get('/api/share-profile/:id',auth,(q,r)=>{const t=byId(+q.params.id);if(!t)return r.status(404).json({error:'غير موجود'});if(t.privacy&&(t.privacy.showProfile===false||t.privacy.accountPrivate)&&t.id!==q.user.id&&!(t.friends||[]).includes(q.user.id))return r.json({user:{id:t.id,name:t.name,username:t.username,private:true},shareText:'حساب خاص في ملتقى الأحبة — ID: '+t.id});
 r.json({user:pub(t),shareText:'حساب '+t.name+' في ملتقى الأحبة — ID: '+t.id});});
// notifications management
app.get('/api/notifs',auth,(q,r)=>r.json({notifs:q.user.notifs||[],unread:(q.user.notifs||[]).filter(n=>!n.read).length}));
app.post('/api/notifs/read-one',auth,(q,r)=>{const n=(q.user.notifs||[]).find(x=>String(x.id)===String(q.body.id));if(n)n.read=true;save();r.json({ok:true,unread:(q.user.notifs||[]).filter(x=>!x.read).length});});
app.post('/api/notifs/delete',auth,(q,r)=>{
 if(q.body.all)q.user.notifs=[];else q.user.notifs=(q.user.notifs||[]).filter(x=>String(x.id)!==String(q.body.id));
 save();r.json({ok:true,notifs:q.user.notifs});});
// room owner transfer / banned / activity
app.post('/api/rooms/transfer-owner',auth,(q,r)=>{
 const room=rooms.find(x=>x.id===clean(q.body.roomId,40));const to=byId(+q.body.toId);
 if(!room||room.fixed)return r.status(400).json({error:'الروم غير موجود أو ثابت'});
 if(room.ownerId!==q.user.id&&!isOwnerUser(q.user))return r.status(403).json({error:'نقل الملكية لصاحب الروم أو مالك التطبيق فقط'});
 if(room.ownerId!==q.user.id&&!isOwnerUser(q.user)&&+q.body.toId===q.user.id)
  return r.status(403).json({error:'المدير ما ينقل ملكية روم غيره لنفسه — لصاحب الروم أو مالك التطبيق'});
 if(!to||to.id===room.ownerId||to.suspended||(room.bannedUsers||[]).includes(to.id))return r.status(400).json({error:'اختر مالك جديد صحيح (مو محظور ولا موقوف)'});
 const oldName=room.ownerName;const _oldOwner470=room.ownerId;room.ownerId=to.id;room.ownerName=to.name;
 if(room.mods){delete room.mods[to.id];if(_oldOwner470)delete room.mods[_oldOwner470];}
 if(room.modPerms){delete room.modPerms[to.id];if(_oldOwner470)delete room.modPerms[_oldOwner470];} /* 4.70 (122): لا إحياء منح قديم */
 if(room.micManage){delete room.micManage[to.id];if(_oldOwner470)delete room.micManage[_oldOwner470];}
 const meta=db.rooms.find(x=>x.id===room.id);if(meta){meta.ownerId=to.id;meta.ownerName=to.name;meta.mods=room.mods;meta.modPerms=room.modPerms;meta.micManage=room.micManage;}
 roomLog(room,'transfer-owner',q.user.name,oldName+' ← '+to.name);
 if(typeof logAdmin==='function')logAdmin(q.user,'transfer-owner',room.name+': '+oldName+' ← '+to.name);
 if(typeof secLog417==='function')secLog417('room-transfer-owner',q.user.id,to.id,'نقل ملكية روم '+room.name+' إلى '+to.name,q.ip,'high');save();
 notify(to.id,'صرت مالك روم '+room.name+' 👑','invite');sync(room);broadcastRooms();
 r.json({ok:true,room:{id:room.id,name:room.name,ownerId:room.ownerId,ownerName:room.ownerName}});});
app.get('/api/rooms/manage-info',auth,(q,r)=>{
 const room=rooms.find(x=>x.id===clean(q.query.roomId,40));
 if(!room)return r.status(404).json({error:'الروم غير موجود'});
 if(!canPerm432(room,q.user.id,'ban'))return r.status(403).json({error:'القائمة السوداء لصاحب الروم فقط، أو مشرف منحه صاحب الروم صلاحية الطرد/الحظر'}); /* 4.69 */
 r.json({banned:(room.bannedUsers||[]).map(id=>byId(id)).filter(Boolean).map(u=>pub(u)),
  activityLog:(room.activityLog||[]).slice(0,100),ownerId:room.ownerId,ownerName:room.ownerName,mods:room.mods||{}});});
app.post('/api/rooms/ban',auth,(q,r)=>{
 const room=rooms.find(x=>x.id===clean(q.body.roomId,40));const t=byId(+q.body.userId);
 if(!room||!t)return r.status(400).json({error:'الروم أو المستخدم غير موجود'});
 if(!canPerm432(room,q.user.id,'ban'))return r.status(403).json({error:'الحظر لصاحب الروم فقط، أو مشرف منحه صاحب الروم صلاحية الطرد/الحظر'}); /* 4.69: المدير العام لا يفك حظر صاحب الغرفة */
 if(t.id===room.ownerId||t.isAdmin||t.id===q.user.id||(['manager','mod','host'].includes(roomRole(room,t.id))&&!canOwner(room,q.user.id)))return r.status(403).json({error:'لا يمكن حظر صاحب الروم أو الإدارة أو المشرفين'});
 room.bannedUsers=room.bannedUsers||[];room.bannedBy486=room.bannedBy486||{};
 if(q.body.ban===false){if(!canUndoDecision470(room,q.user.id,room.bannedBy486[t.id]))return r.status(403).json({error:'هذا الحظر فرضه صاحب صلاحية أعلى — فكه له أو لصاحب الروم 🚫'}); /* 4.86 */
  room.bannedUsers=room.bannedUsers.filter(x=>x!==t.id);delete room.bannedBy486[t.id];roomLog(room,'unban',q.user.name,t.name);}
 else{room.bannedBy486[t.id]=q.user.id;if(!room.bannedUsers.includes(t.id))room.bannedUsers.push(t.id);roomLog(room,'ban',q.user.name,t.name);
  for(const s of io.sockets.sockets.values())if(s.data.userId===t.id&&s.data.roomId===room.id){s.emit('kicked','انحظرت من الروم');leaveRoom(s);}}
 persistRoomMeta(room);sync(room);r.json({ok:true,banned:room.bannedUsers});});
// appearance shop (frames/backgrounds/titles/badges/appearances) — coins/diamonds, server-checked
const SHOP_CATALOG=[
 {id:'frame-gold',kind:'frame',name:'إطار ذهبي',icon:'🟡',css:'0 0 0 3px #f5c518',price:100,currency:'coins'},
 {id:'frame-diamond',kind:'frame',name:'إطار ألماسي',icon:'💎',css:'0 0 0 3px #67e8f9,0 0 14px #22d3ee',price:5,currency:'diamonds'},
 {id:'frame-fire',kind:'frame',name:'إطار ناري',icon:'🔥',css:'0 0 0 3px #f97316,0 0 14px #ef4444',price:200,currency:'coins'},
 {id:'frame-royal',kind:'frame',name:'إطار ملكي',icon:'👑',css:'0 0 0 3px #a855f7,0 0 14px #7c3aed',price:300,currency:'coins'},
 {id:'bg-royal',kind:'background',name:'خلفية ملكية',icon:'🏰',css:'linear-gradient(180deg,#1e1b4b,#6d28d9,#b8860b)',price:150,currency:'coins'},
 {id:'bg-ocean',kind:'background',name:'خلفية محيط',icon:'🌊',css:'linear-gradient(135deg,#082f49,#0369a1,#06b6d4)',price:150,currency:'coins'},
 {id:'bg-gold',kind:'background',name:'خلفية ذهبية',icon:'✨',css:'linear-gradient(180deg,#713f12,#271a02)',price:3,currency:'diamonds'},
 {id:'title-star',kind:'title',name:'لقب: نجم المجلس',icon:'⭐',value:'نجم المجلس',price:100,currency:'coins'},
 {id:'title-king',kind:'title',name:'لقب: ملك الرومات',icon:'👑',value:'ملك الرومات',price:500,currency:'coins'},
 {id:'title-legend',kind:'title',name:'لقب: الأسطورة',icon:'🏆',value:'الأسطورة',price:10,currency:'diamonds'},
 {id:'badge-crown',kind:'badge',name:'شارة التاج',icon:'👑',value:'crown-shop',price:250,currency:'coins'},
 {id:'badge-gem',kind:'badge',name:'شارة الجوهرة',icon:'💠',value:'gem-shop',price:8,currency:'diamonds'},
 {id:'name-gold',kind:'appearance',name:'اسم ذهبي',icon:'🟨',value:'#f5c518',price:200,currency:'coins'},
 {id:'name-pink',kind:'appearance',name:'اسم وردي',icon:'🩷',value:'#ec4899',price:150,currency:'coins'},
 {id:'name-cyan',kind:'appearance',name:'اسم سماوي',icon:'🩵',value:'#22d3ee',price:150,currency:'coins'}];
// ===== Stage 1 (v4.3.0): entrances, frames w/ duration, sectioned shop, owner powers, host badge =====
// Catalog kinds: frame/entrance/title/badge/background(profile)/appearance/sticker/room-effect/room-background.
// access: free|paid|vip|host|event. durationDays 0 = permanent. Prices are fixed & declared; no random boxes.
const SHOP_KINDS=['frame','entrance','title','badge','background','appearance','sticker','room-effect','room-background'];
const SHOP_SECTIONS=[
 {id:'frame',name:'🖼️ إطارات'},{id:'entrance',name:'🚪 دخوليات'},{id:'gift',name:'🎁 هدايا'},
 {id:'sticker',name:'🧸 ملصقات وإيموجي'},{id:'title',name:'🏷️ ألقاب'},{id:'badge',name:'🏅 شارات'},
 {id:'room-effect',name:'✨ مؤثرات غرف'},{id:'room-background',name:'🌆 خلفيات غرف'},
 {id:'background',name:'🎨 خلفيات ملف ومظاهر'},{id:'vip',name:'👑 VIP'},{id:'currency',name:'🪙 عملات'}];
const SHOP_EXTRA=[
 // entrances
 {id:'entry-welcome',kind:'entrance',name:'دخولية الترحيب',icon:'👋',desc:'دخولية مجانية بحركة انزلاق لطيفة عند دخول أي روم',css:'linear-gradient(90deg,#065f46,#059669,#34d399)',anim:'slide',price:0,currency:'coins',access:'free',durationDays:0},
 {id:'entry-stars',kind:'entrance',name:'دخولية النجوم',icon:'🌟',desc:'شريط نجوم متحرك باسمك عند الدخول',css:'linear-gradient(90deg,#1e1b4b,#6d28d9,#f5c518)',anim:'zoom',price:150,currency:'coins',access:'paid',durationDays:0},
 {id:'entry-fire',kind:'entrance',name:'دخولية النار',icon:'🔥',desc:'دخولية نارية نابضة لمدة 30 يوم',css:'linear-gradient(90deg,#7f1d1d,#dc2626,#f97316)',anim:'bounce',price:250,currency:'coins',access:'paid',durationDays:30},
 {id:'entry-diamond',kind:'entrance',name:'دخولية الألماس',icon:'💎',desc:'دخولية ألماسية فاخرة دائمة',css:'linear-gradient(90deg,#082f49,#0284c7,#67e8f9)',anim:'glow',price:8,currency:'diamonds',access:'paid',durationDays:0},
 {id:'entry-vip',kind:'entrance',name:'دخولية VIP الملكية',icon:'👑',desc:'خاصة بأعضاء VIP: شريط ذهبي ملكي باسمك',css:'linear-gradient(90deg,#713f12,#b8860b,#ffd700)',anim:'glow',price:0,currency:'coins',access:'vip',minVip:1,durationDays:0},
 {id:'entry-host',kind:'entrance',name:'دخولية المضيف',icon:'🎙️',desc:'خاصة بالمضيفين المعتمدين من المالك',css:'linear-gradient(90deg,#831843,#db2777,#f472b6)',anim:'slide',price:0,currency:'coins',access:'host',durationDays:0},
 {id:'entry-eid',kind:'entrance',name:'دخولية المناسبات',icon:'🌙',desc:'دخولية مناسبات يمنحها المالك في الفعاليات',css:'linear-gradient(90deg,#052e2b,#0f766e,#f59e0b)',anim:'drop',price:0,currency:'coins',access:'event',durationDays:30},
 // frames (extra types)
 {id:'frame-rose',kind:'frame',name:'إطار وردي',icon:'🌸',desc:'إطار وردي مجاني لصورتك',css:'0 0 0 3px #f472b6',price:0,currency:'coins',access:'free',durationDays:0},
 {id:'frame-neon',kind:'frame',name:'إطار نيون',icon:'💜',desc:'إطار نيون متوهج لمدة 30 يوم',css:'0 0 0 3px #a855f7,0 0 16px #ec4899',price:180,currency:'coins',access:'paid',durationDays:30},
 {id:'frame-vip',kind:'frame',name:'إطار VIP الذهبي',icon:'👑',desc:'إطار ذهبي خاص بأعضاء VIP',css:'0 0 0 3px #ffd700,0 0 16px #f5c518',price:0,currency:'coins',access:'vip',minVip:1,durationDays:0},
 {id:'frame-host',kind:'frame',name:'إطار المضيف',icon:'🎙️',desc:'إطار خاص بالمضيفين المعتمدين',css:'0 0 0 3px #db2777,0 0 14px #f472b6',price:0,currency:'coins',access:'host',durationDays:0},
 {id:'frame-eid',kind:'frame',name:'إطار المناسبات',icon:'🌙',desc:'إطار مناسبات يمنحه المالك',css:'0 0 0 3px #0f766e,0 0 14px #f59e0b',price:0,currency:'coins',access:'event',durationDays:30},
 // stickers / emoji packs (unlock extra stickers in room chat + DM, server-checked)
 {id:'sticker-animals',kind:'sticker',name:'ملصقات الحيوانات',icon:'🦁',desc:'تفتح ملصقات 🦁🐼🦊🐰 في الشات والخاص',value:'🦁,🐼,🦊,🐰',price:100,currency:'coins',access:'paid',durationDays:0},
 {id:'sticker-food',kind:'sticker',name:'ملصقات الأكل',icon:'🍕',desc:'تفتح ملصقات 🍕🍔🍩🍓 في الشات والخاص',value:'🍕,🍔,🍩,🍓',price:80,currency:'coins',access:'paid',durationDays:0},
 {id:'sticker-party',kind:'sticker',name:'ملصقات الاحتفال',icon:'🎈',desc:'ملصقات مجانية 🎈🎁🏆⚽',value:'🎈,🎁,🏆,⚽',price:0,currency:'coins',access:'free',durationDays:0},
 {id:'sticker-vip',kind:'sticker',name:'ملصقات VIP',icon:'👑',desc:'ملصقات 🛸🚀💎👑 خاصة بأعضاء VIP',value:'🛸,🚀,💎,👑',price:0,currency:'coins',access:'vip',minVip:1,durationDays:0},
 // titles / badges extra types
 {id:'title-member',kind:'title',name:'لقب: عضو ملتقى',icon:'🤝',desc:'لقب مجاني يظهر مع اسمك',value:'عضو ملتقى',price:0,currency:'coins',access:'free',durationDays:0},
 {id:'title-vip',kind:'title',name:'لقب: VIP المميز',icon:'👑',desc:'لقب خاص بأعضاء VIP',value:'VIP المميز',price:0,currency:'coins',access:'vip',minVip:1,durationDays:0},
 {id:'title-host',kind:'title',name:'لقب: مضيف معتمد',icon:'🎙️',desc:'لقب خاص بالمضيفين',value:'مضيف معتمد',price:0,currency:'coins',access:'host',durationDays:0},
 {id:'title-event',kind:'title',name:'لقب: نجم المناسبة',icon:'🌙',desc:'لقب مناسبات يمنحه المالك',value:'نجم المناسبة',price:0,currency:'coins',access:'event',durationDays:30},
 {id:'badge-star',kind:'badge',name:'شارة النجمة',icon:'⭐',desc:'شارة مجانية تظهر بملفك',value:'star-shop',price:0,currency:'coins',access:'free',durationDays:0},
 {id:'badge-vip',kind:'badge',name:'شارة VIP',icon:'👑',desc:'شارة خاصة بأعضاء VIP',value:'vip-shop',price:0,currency:'coins',access:'vip',minVip:1,durationDays:0},
 {id:'badge-event',kind:'badge',name:'شارة المناسبة',icon:'🌙',desc:'شارة مناسبات يمنحها المالك',value:'event-shop',price:0,currency:'coins',access:'event',durationDays:30},
 // room effects (shown with your entrance)
 {id:'effect-confetti',kind:'room-effect',name:'مؤثر الاحتفال',icon:'🎉',desc:'رموز احتفال تطير مع دخوليتك 30 يوم',value:'🎉',price:200,currency:'coins',access:'paid',durationDays:30},
 {id:'effect-stars',kind:'room-effect',name:'مؤثر النجوم',icon:'✨',desc:'نجوم تطير مع دخوليتك',value:'✨',price:150,currency:'coins',access:'paid',durationDays:0},
 {id:'effect-vip',kind:'room-effect',name:'مؤثر VIP',icon:'💎',desc:'ألماس يطير مع دخولية أعضاء VIP',value:'💎',price:0,currency:'coins',access:'vip',minVip:1,durationDays:0},
 // room backgrounds (applied to rooms you own when equipped)
 {id:'roombg-night',kind:'room-background',name:'خلفية روم: ليل النجوم',icon:'🌌',desc:'تُطبق على روماتك عند اختيارها',css:'linear-gradient(180deg,#0f172a,#312e81,#701a75)',price:200,currency:'coins',access:'paid',durationDays:0},
 {id:'roombg-sunset',kind:'room-background',name:'خلفية روم: غروب',icon:'🌇',desc:'غروب دافئ لروماتك، مجانية',css:'linear-gradient(180deg,#7c2d12,#db2777,#f59e0b)',price:0,currency:'coins',access:'free',durationDays:0},
 {id:'roombg-vip',kind:'room-background',name:'خلفية روم VIP',icon:'👑',desc:'خلفية ذهبية لرومات أعضاء VIP',css:'linear-gradient(180deg,#271a02,#713f12,#b8860b)',price:0,currency:'coins',access:'vip',minVip:1,durationDays:0},
 {id:'roombg-host',kind:'room-background',name:'خلفية روم المضيف',icon:'🎙️',desc:'خلفية خاصة برومات المضيفين',css:'linear-gradient(180deg,#500724,#9d174d,#db2777)',price:0,currency:'coins',access:'host',durationDays:0},
 {id:'title-vip3',kind:'title',name:'لقب: VIP3 النخبة',icon:'⭐',desc:'لقب خاص بأعضاء VIP3 فأعلى',value:'VIP3 النخبة',price:0,currency:'coins',access:'vip',minVip:3,durationDays:0},
 {id:'entry-vip5',kind:'entrance',name:'دخولية VIP5 الأسطورية',icon:'🏆',desc:'دخولية خاصة بأعضاء VIP5 فأعلى',css:'linear-gradient(90deg,#451a03,#b45309,#fde68a)',anim:'glow',price:0,currency:'coins',access:'vip',minVip:5,durationDays:0},
 {id:'frame-vip8',kind:'frame',name:'إطار VIP8 الماسي',icon:'💠',desc:'إطار خاص بأعضاء VIP8 فأعلى',css:'0 0 0 3px #67e8f9,0 0 18px #f5c518',price:0,currency:'coins',access:'vip',minVip:8,durationDays:0},
 {id:'badge-vip10',kind:'badge',name:'شارة VIP10 الملكية',icon:'👑',desc:'شارة خاصة بأعضاء VIP10',value:'vip10-shop',price:0,currency:'coins',access:'vip',minVip:10,durationDays:0}];
function safeCss(v){const x=clean(v,220);if(/url\(|javascript:|expression|<|>|;/.test(x))return '';return x;}
function normShopItem(it,ov){
 const o=Object.assign({},it,ov||{});
 o.price=Math.max(0,Math.floor(+o.price||0));
 o.currency=o.currency==='diamonds'?'diamonds':'coins';
 o.durationDays=Math.max(0,Math.min(3650,Math.floor(+o.durationDays||0)));
 o.access=['free','paid','vip','host','event','exclusive'].includes(o.access)?o.access:(o.price>0?'paid':'free');
 o.minVip=Math.max(0,Math.min(10,Math.floor(+o.minVip||0)));
 o.stock=(o.stock===undefined||o.stock===null||o.stock==='')?null:Math.max(0,Math.floor(+o.stock||0));o.hidden=!!o.hidden;o.desc=o.desc||(o.name+' — منتج مظهر داخل التطبيق');o.icon=o.icon||'✨';o.image=(typeof o.image==='string'&&validImg(o.image))?o.image:'';
 o.css=safeCss(o.css||'');o.value=clean(o.value,80);o.anim=['slide','zoom','bounce','glow','drop'].includes(o.anim)?o.anim:'zoom';
 return o;}
function shopItems(){ensureExt();
 return SHOP_CATALOG.concat(SHOP_EXTRA).concat(db.shopCustom.filter(x=>!x.deleted))
  .map(it=>normShopItem(it,db.shopPrices[it.id]));}
function shopItemById(id){return shopItems().find(x=>x.id===id)||null;}
function grantOf(u,id){return u&&u.itemGrants?u.itemGrants[id]:null;}
function ownsItem(u,id){
 if(!u||!(u.ownedItems||[]).includes(id))return false;
 const g=grantOf(u,id);
 if(g&&g.expiresAt&&g.expiresAt<Date.now())return false;
 const it=shopItemById(id);
 if(g&&g.source==='owner')return true;
 if(it&&it.access==='vip'&&vipLevel(u)<(it.minVip||1))return false;
 if(it&&it.access==='host'&&!u.hostBadge&&!u.isAdmin)return false;
 if(it&&it.access==='exclusive'&&!(db.firstAdminId&&u.id===db.firstAdminId)&&!(g&&g.source==='owner'))return false;
 return true;}
function addOwnership(u,it,expiresAt,source){
 u.ownedItems=u.ownedItems||[];u.itemGrants=u.itemGrants||{};
 if(!u.ownedItems.includes(it.id))u.ownedItems.push(it.id);
 const cur=u.itemGrants[it.id];
 const exp=(cur&&cur.expiresAt===null)?null:expiresAt;
 u.itemGrants[it.id]={expiresAt:exp,source:source||'buy',at:Date.now()};}
function unequipItem(u,it){
 if(!it)return;
 if(it.kind==='frame'&&(u.frame===it.id||u.frame===it.id.replace(/^frame-/,'')))u.frame='none';
 else if(it.kind==='title'&&u.title===it.value)u.title='';
 else if(it.kind==='badge')u.badges=(u.badges||[]).filter(b=>b!==it.value);
 else if(it.kind==='entrance'&&u.entranceId===it.id){u.entranceId='';u.entranceOff=true;}
 else if(it.kind==='appearance'&&u.nameColor===it.value)u.nameColor='';
 else if(it.kind==='background'&&u.coverBg===it.css)u.coverBg='';
 else if(it.kind==='room-effect'&&u.roomEffect===it.id)u.roomEffect='';
 else if(it.kind==='room-background'&&u.roomBgItem===it.id){u.roomBgItem='';u.roomBgCss='';
  for(const rm of rooms)if(rm.ownerId===u.id&&rm.bg===it.css){rm.bg='';const m=db.rooms.find(x=>x.id===rm.id);if(m)m.bg='';sync(rm);}}}
function removeOwnership(u,id){
 const it=shopItemById(id);
 u.ownedItems=(u.ownedItems||[]).filter(x=>x!==id);
 if(u.itemGrants)delete u.itemGrants[id];
 if(it)unequipItem(u,it);}
function pruneExpired(u){
 if(!u)return;let changed=false;
 for(const id of [...(u.ownedItems||[])]){const g=grantOf(u,id);
  if(g&&g.expiresAt&&g.expiresAt<Date.now()){const _it=shopItemById(id);removeOwnership(u,id);changed=true;
    notify(u.id,'انتهى عنصر '+( _it?_it.icon+' '+_it.name:id)+' وانشال من تجهيزاتك','info');}
   else if(g&&g.expiresAt&&g.expiresAt-Date.now()<3*86400000&&!g.warned){g.warned=true;changed=true;
    const _it=shopItemById(id);notify(u.id,'عنصر '+(_it?_it.name:id)+' ينتهي قريبًا (أقل من 3 أيام) ⏳','info');}}
 if(changed)save();}
function frameCssOf(u){
 if(!u||!u.frame||u.frame==='none')return '';
 const it=shopItems().find(x=>x.kind==='frame'&&(x.id===u.frame||x.id==='frame-'+u.frame));
 if(it)return ownsItem(u,it.id)||u.frame==='rose'?it.css:'';
 const f=(typeof FRAMES!=='undefined'?FRAMES:[]).concat((db.content&&db.content.frames)||[]).find(x=>x.id===u.frame);
 return f&&f.css!=='none'?f.css:'';}
function entranceOf(u){
 if(!u||u.entranceOff||!u.entranceId)return null;
 const it=shopItemById(u.entranceId);
 if(!it||it.kind!=='entrance'||!ownsItem(u,it.id))return null;
 return {id:it.id,name:it.name,icon:it.icon,css:it.css,anim:it.anim,image:it.image||''};}
function roomEffectOf(u){
 if(!u||!u.roomEffect)return null;
 const it=shopItemById(u.roomEffect);
 if(!it||it.kind!=='room-effect'||!ownsItem(u,it.id))return null;
 return {id:it.id,name:it.name,icon:it.value||it.icon};}
const BASE_STICKERS=['😂','❤️','🔥','👏','😍','🥳','👑','💎','🌹','🎉','😎','🤣','🧸'];
function stickerAllowed(u,st){
 if(!st)return false;
 if(BASE_STICKERS.includes(st))return true;
 if(!u)return false;
 return shopItems().some(it=>it.kind==='sticker'&&ownsItem(u,it.id)&&(it.value||'').split(',').includes(st));}
function grantAccessItems(u){
 // VIP / host privileges: linked entrance+frame+title+badge+effect+sticker+room bg become owned while eligible.
 if(!u)return;
 for(const it of shopItems()){
  const ok=(it.access==='vip'&&vipLevel(u)>=(it.minVip||1))||(it.access==='host'&&u.hostBadge);
  if(ok&&!ownsItem(u,it.id))addOwnership(u,it,it.access==='vip'?(u.vipExpiresAt||null):null,it.access);}}
function syncVipItems(u){
 if(!u)return;
 if(vipLevel(u)>=1){grantAccessItems(u);
  for(const it of shopItems()){if(it.access!=='vip')continue;const g=grantOf(u,it.id);
   if(g&&(g.source==='vip'||g.source==='buy'||g.source==='free')&&vipLevel(u)>=(it.minVip||1))g.expiresAt=u.vipExpiresAt||null;}
 }else{
  for(const it of shopItems())if(it.access==='vip')unequipItem(u,it);
 }
}
function vipBenefits(level){
 const base=['شارة 👑 VIP'+level+' بجانب اسمك','دخولية VIP الملكية الذهبية','إطار VIP الذهبي','لقب VIP المميز','شارة VIP','ملصقات VIP','مؤثر VIP وخلفية روم VIP'];
 if(level>=5)base.push('أولوية ظهور فعلية: تتقدم في قوائم الناس والنشطين الآن، وغرفك تتقدم في المقترحة والاكتشاف');
 if(level>=8)base.push('تمييز أعلى في الرومات والدخوليات وأولوية ظهور أقوى من VIP5');
 if(level>=10)base.push('أعلى مستوى VIP في التطبيق');
 return base;}
function vipLevelsInfo(){return [1,2,3,4,5,6,7,8,9,10].map(l=>({level:l,benefits:vipBenefits(l)}));}
function ownedInfo(u){
 pruneExpired(u);
 const out={};
 for(const id of (u.ownedItems||[])){const g=grantOf(u,id);
  out[id]={owned:ownsItem(u,id),expiresAt:g?g.expiresAt:null,permanent:!(g&&g.expiresAt),source:g?g.source:''};}
 return out;}
function equippedInfo(u){return {frame:u.frame||'none',entranceId:u.entranceId||'',entranceOff:!!u.entranceOff,
 title:u.title||'',badges:u.badges||[],nameColor:u.nameColor||'',coverBg:u.coverBg||'',
 roomEffect:u.roomEffect||'',roomBgItem:u.roomBgItem||''};}
app.get('/api/shop',auth,(q,r)=>{
 const all=q.query.all==='1'&&isOwnerUser(q.user);
 const items=shopItems().filter(it=>all||!it.hidden);
 r.json({items,sections:SHOP_SECTIONS,owned:(q.user.ownedItems||[]).filter(id=>ownsItem(q.user,id)),
  ownedInfo:ownedInfo(q.user),equipped:equippedInfo(q.user),
  coins:q.user.coins||0,diamonds:q.user.diamonds||0,vip:vipLevel(q.user),vipExpiresAt:q.user.vipExpiresAt||null,
  hostBadge:!!q.user.hostBadge,isOwner:isOwnerUser(q.user),vipLevels:vipLevelsInfo(),
  purchases:(db.balanceLog||[]).filter(x=>x.userId===q.user.id&&x.kind==='shop').slice(0,50)});});
app.post('/api/shop/buy',auth,(q,r)=>{
 if(idem(q,r))return;
 const it=shopItemById(clean(q.body.itemId,60));
 if(!it||it.hidden)return r.status(404).json({error:'المنتج غير موجود أو مخفي'});
 pruneExpired(q.user);
 const g=grantOf(q.user,it.id);
 if(ownsItem(q.user,it.id)&&(!g||!g.expiresAt))
  return r.json({ok:true,already:true,owned:q.user.ownedItems,ownedInfo:ownedInfo(q.user),note:'عندك هذا المنتج الدائم أصلًا، ما انخصم شيء'});
 if(it.access==='event')return r.status(403).json({error:'هذا منتج مناسبات يمنحه المالك، ما ينشرى'});
 if(it.access==='exclusive'&&!isOwnerUser(q.user))return r.status(403).json({error:'هذا منتج حصري للمالك فقط'});
 if(it.access==='vip'&&vipLevel(q.user)<(it.minVip||1))return r.status(403).json({error:'هذا المنتج لأعضاء VIP'+(it.minVip||1)+' فأعلى'});
 if(it.access==='host'&&!q.user.hostBadge&&!q.user.isAdmin)return r.status(403).json({error:'هذا المنتج للمضيفين المعتمدين فقط'});
 if(it.price>0&&!checkWalletPin(q))return r.status(403).json({error:'رمز PIN للمحفظة مطلوب أو غلط'});
 const cur=it.currency;
 if(it.stock!==undefined&&it.stock!==null&&it.stock<=0)return r.status(409).json({error:'نفد مخزون هذا المنتج'});
 if((q.user[cur]||0)<it.price)return r.status(402).json({error:'رصيدك ما يكفي'});
 let _split480=null;if(it.price>0){if(cur==='diamonds'){finDiaWallet440(q.user);q.user.diamonds-=it.price;_split480=finDiaDebit440(q.user,it.price);}else{finReconcile438(q.user);q.user.coins-=it.price;_split480=finDebit438(q.user,it.price);}} /* 4.80: خصم دلاء المتجر صراحة */
 const base=(g&&g.expiresAt&&g.expiresAt>Date.now())?g.expiresAt:Date.now();
 const expiresAt=it.durationDays>0?base+it.durationDays*86400000:null;
 addOwnership(q.user,it,expiresAt,it.price>0?'buy':'free');
 if(it.stock!==undefined&&it.stock!==null){db.shopPrices=db.shopPrices||{};
  const ov=db.shopPrices[it.id]||{price:it.price,currency:it.currency};ov.stock=Math.max(0,it.stock-1);db.shopPrices[it.id]=ov;
  const cust=db.shopCustom.find(x=>x.id===it.id);if(cust)cust.stock=ov.stock;}
 db.balanceLog=db.balanceLog||[];
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:q.user.id,kind:'shop',spendSplit480:_split480,itemId:it.id,itemName:it.name,price:it.price,coinsDelta:cur==='coins'?-it.price:0,diamondsDelta:cur==='diamonds'?-it.price:0,currency:cur,coins:q.user.coins,diamonds:q.user.diamonds,at:Date.now(),by:'self'});
 /* balanceLog kept (financial) */save();
 r.json({ok:true,item:it,owned:q.user.ownedItems,ownedInfo:ownedInfo(q.user),coins:q.user.coins,diamonds:q.user.diamonds});});
app.post('/api/shop/equip',auth,(q,r)=>{
 const it=shopItemById(clean(q.body.itemId,60));
 if(!it)return r.status(400).json({error:'المنتج غير موجود'});
 pruneExpired(q.user);
 if(!ownsItem(q.user,it.id))return r.status(403).json({error:'احصل على المنتج أول (شراء/مجاني/VIP/مضيف/منح مالك)'});
 if(it.kind==='frame')q.user.frame=it.id.replace(/^frame-/,'');
 else if(it.kind==='entrance'){q.user.entranceId=it.id;q.user.entranceOff=false;}
 else if(it.kind==='title')q.user.title=it.value;
 else if(it.kind==='appearance')q.user.nameColor=it.value;
 else if(it.kind==='background')q.user.coverBg=it.css;
 else if(it.kind==='badge'){q.user.badges=q.user.badges||[];if(!q.user.badges.includes(it.value))q.user.badges.push(it.value);}
 else if(it.kind==='room-effect')q.user.roomEffect=it.id;
 else if(it.kind==='room-background'){q.user.roomBgItem=it.id;q.user.roomBgCss=it.css;
  for(const rm of rooms)if(rm.ownerId===q.user.id){rm.bg=it.css;const m=db.rooms.find(x=>x.id===rm.id);if(m)m.bg=it.css;sync(rm);}}
 else if(it.kind==='sticker'){/* unlocked automatically in chat/DM */}
 save();r.json({ok:true,user:pub(q.user,true),equipped:equippedInfo(q.user)});});
app.post('/api/shop/unequip',auth,(q,r)=>{
 const kind=clean(q.body.kind,30);
 if(kind==='frame')q.user.frame='none';
 else if(kind==='entrance'){q.user.entranceId='';q.user.entranceOff=true;}
 else if(kind==='title')q.user.title='';
 else if(kind==='appearance')q.user.nameColor='';
 else if(kind==='background')q.user.coverBg='';
 else if(kind==='room-effect')q.user.roomEffect='';
 else if(kind==='badge'){const it=shopItemById(clean(q.body.itemId,60));if(it)q.user.badges=(q.user.badges||[]).filter(b=>b!==it.value);}
 else if(kind==='room-background'){const it=shopItemById(q.user.roomBgItem);if(it)unequipItem(q.user,it);else{q.user.roomBgItem='';q.user.roomBgCss='';}}
 else return r.status(400).json({error:'نوع غير معروف'});
 save();r.json({ok:true,user:pub(q.user,true),equipped:equippedInfo(q.user)});});
// Owner-only shop/entrance management: add, edit price/duration/access, hide/show. Ordinary admin cannot.
function shopSaveHandler(q,r){if(idem(q,r))return;
 ensureExt();
 if(q.body.price!==undefined&&q.body.price!==''&&(!Number.isInteger(Number(q.body.price))||Number(q.body.price)<0||Number(q.body.price)>1000000))return r.status(400).json({error:'السعر عدد صحيح حتى مليون — الكسور مرفوضة، ما انقصّ شي'});
 const id=clean(q.body.id,60)||('shop-'+Date.now().toString(36));
 if(!/^[a-z0-9][a-z0-9_-]{1,59}$/i.test(id))return r.status(400).json({error:'معرف المنتج إنجليزي بدون مسافات'});
 const kind=SHOP_KINDS.includes(q.body.kind)?q.body.kind:'appearance';
 const fields={kind,name:clean(q.body.name,50),icon:clean(q.body.icon,8),
  desc:clean(q.body.desc,200),css:safeCss(q.body.css||''),value:clean(q.body.value,80),
  anim:['slide','zoom','bounce','glow','drop'].includes(q.body.anim)?q.body.anim:'zoom',
  price:(q.body.price===undefined||q.body.price==='')?undefined:Number(q.body.price),
  currency:q.body.currency==='diamonds'?'diamonds':'coins',
  durationDays:(q.body.durationDays===undefined||q.body.durationDays==='')?undefined:Math.max(0,Math.min(3650,Math.floor(+q.body.durationDays||0))),
  access:['free','paid','vip','host','event','exclusive'].includes(q.body.access)?q.body.access:undefined,
   image:(typeof q.body.image==='string'&&(q.body.image===''||validImg(q.body.image)))?q.body.image:undefined,
  minVip:(q.body.minVip===undefined||q.body.minVip==='')?undefined:Math.max(0,Math.min(10,Math.floor(+q.body.minVip||0))),
  hidden:q.body.hidden===undefined?undefined:!!q.body.hidden,
  stock:q.body.stock==='unlimited'?null:(q.body.stock===undefined||q.body.stock===''||q.body.stock===null)?undefined:Math.max(0,Math.floor(+q.body.stock||0))};
 const existing=SHOP_CATALOG.concat(SHOP_EXTRA).find(x=>x.id===id);
 if(existing){
  const ov=Object.assign({},db.shopPrices[id]||{});
  for(const k of Object.keys(fields))if(fields[k]!==undefined&&fields[k]!=='')ov[k]=fields[k];
  if(q.body.hidden!==undefined)ov.hidden=!!q.body.hidden;
  if(fields.price!==undefined)ov.price=fields.price;
  if(fields.durationDays!==undefined)ov.durationDays=fields.durationDays;
  db.shopPrices[id]=ov;
 }else{
  const prev=db.shopCustom.find(x=>x.id===id)||{};
  const it=Object.assign({},prev,{id});
  for(const k of Object.keys(fields)){if(fields[k]===undefined)continue;if(fields[k]===''&&k!=='image'&&prev[k])continue;it[k]=fields[k];}
  if(!it.name)it.name='منتج';if(!it.icon)it.icon='✨';if(it.hidden===undefined)it.hidden=false;
  const i=db.shopCustom.findIndex(x=>x.id===id);if(i>=0)db.shopCustom[i]=it;else db.shopCustom.push(it);}
 logAdmin(q.user,'shop-save',id+' '+(fields.price===undefined?'':fields.price)+' '+fields.currency);save();
 r.json({ok:true,items:shopItems()});}
app.post('/api/admin/shop-save',auth,ownerOnly,shopSaveHandler);
app.post('/api/owner/item-save',auth,ownerOnly,shopSaveHandler);
app.post('/api/owner/item-visibility',auth,ownerOnly,(q,r)=>{if(idem(q,r))return;
 const id=clean(q.body.id,60);const it=shopItemById(id);
 if(!it)return r.status(404).json({error:'المنتج غير موجود'});
 const hidden=!!q.body.hidden;
 const cust=db.shopCustom.find(x=>x.id===id);
 if(cust)cust.hidden=hidden;
 else{db.shopPrices[id]=Object.assign({},db.shopPrices[id]||{price:it.price,currency:it.currency},{hidden});}
 logAdmin(q.user,hidden?'shop-hide':'shop-show',id);save();
 r.json({ok:true,item:shopItemById(id),items:shopItems()});});
app.post('/api/admin/shop-delete',auth,ownerOnly,(q,r)=>{if(idem(q,r))return;
 const id=clean(q.body.id,60);
 // Catalog items are hidden, not deleted (no feature/data loss); custom items soft-delete.
 const cust=db.shopCustom.find(x=>x.id===id);
 if(cust)cust.deleted=true;
 else{const it=shopItemById(id);if(it)db.shopPrices[id]=Object.assign({},db.shopPrices[id]||{price:it.price,currency:it.currency},{hidden:true});}
 logAdmin(q.user,'shop-delete',id);save();r.json({ok:true,items:shopItems()});});
// ===== Owner powers: grant/revoke anything, with reason + confirm + immutable log =====
function grantLogAdd(q,t,action,type,detail,reason){
 db.grantLog=db.grantLog||[];
 const rec={id:'g'+Date.now().toString(36)+Math.floor(Math.random()*1e6),action,
  byId:q.user.id,byName:q.user.name,toId:t.id,toName:t.name,toUsername:t.username,
  type,detail:clean(detail,200),reason:clean(reason,200),at:Date.now()};
 db.grantLog.unshift(rec);/* grantLog kept */
 logAdmin(q.user,'owner-'+action+'-'+type,t.username+' '+detail+' | '+reason);
 return rec;}
function durationDaysFrom(body,defDays){
 const d=clean(body.duration,20);
 if(d==='permanent')return 0;
 if(d==='day')return 1;
 if(d==='week')return 7;
 if(d==='month')return 30;
 if(d==='custom')return Math.max(1,Math.min(3650,Math.floor(+body.days||0)||1));
 if(body.days!==undefined&&body.days!==null&&body.days!=='')return Math.max(0,Math.min(3650,Math.floor(+body.days||0)));
 return defDays||0;}
function ownerTarget(q,r){
 const t=byId(+q.body.userId||+q.body.id);
 if(!t){r.status(404).json({error:'المستخدم غير موجود'});return null;}
 if(t.id===q.user.id){r.status(403).json({error:'لا يمكن منح/سحب نفسك'});return null;}
 const reason=clean(q.body.reason,200);
 if(reason.length<2){r.status(400).json({error:'اكتب سبب المنح/السحب'});return null;}
 if(q.body.confirm!==true){r.status(400).json({error:'لازم تأكيد العملية'});return null;}
 return t;}
function pushVipSockets(t){
 for(const sk of io.sockets.sockets.values())if(sk.data.userId===t.id){
  sk.data.vip=vipLevel(t);sk.emit('vipUpdated',{vip:vipLevel(t)});
  const rm=rooms.find(x=>x.id===sk.data.roomId);
  if(rm&&rm.users[sk.id]){rm.users[sk.id].vip=vipLevel(t);rm.users[sk.id].hostBadge=!!t.hostBadge;sync(rm);}}}
app.get('/api/owner/search',auth,ownerOnly,(q,r)=>{
 const s=clean(q.query.q,40).toLowerCase();
 const list=db.users.filter(u=>!s||String(u.id)===s||u.name.toLowerCase().includes(s)||u.username.includes(s))
  .sort((a,b)=>(String(b.id)===s)-(String(a.id)===s)||a.id-b.id)
  .slice(0,30).map(u=>Object.assign(pub(u),{ownedCount:(u.ownedItems||[]).length,coins:u.coins||0,diamonds:u.diamonds||0}));
 r.json({users:list});});
app.get('/api/owner/overview',auth,ownerOnly,(q,r)=>{
 r.json({isOwner:true,items:shopItems(),
  hosts:db.users.filter(u=>u.hostBadge).map(u=>Object.assign(pub(u),{hostSince:u.hostSince||null})),
  grantLog:(db.grantLog||[]).slice(0,100)});});
app.post('/api/owner/grant',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;
 const t=ownerTarget(q,r);if(!t)return;
 const type=clean(q.body.type,20),reason=clean(q.body.reason,200);
 let detail='';
 if(type==='item'){
  const it=shopItemById(clean(q.body.itemId,60));
  if(!it)return r.status(404).json({error:'المنتج غير موجود'});
  pruneExpired(t);
  const g=grantOf(t,it.id);
  if(ownsItem(t,it.id)&&(!g||!g.expiresAt))return r.status(409).json({error:'عنده هذا المنتج الدائم أصلًا'});
  const days=durationDaysFrom(q.body,it.durationDays);
  const base=(g&&g.expiresAt&&g.expiresAt>Date.now())?g.expiresAt:Date.now();
  addOwnership(t,it,days>0?base+days*86400000:null,'owner');
  detail=it.kind+': '+it.name+' ('+it.id+') '+(days>0?days+' يوم':'دائم');
  notify(t.id,'منحك المالك: '+it.icon+' '+it.name+(days>0?' لمدة '+days+' يوم':' (دائم)'),'grant');
 }else if(type==='vip'){
  if(t.isAdmin)return r.status(400).json({error:'المشرف VIP10 أصلًا'});
  const v=Math.max(1,Math.min(10,Math.floor(+q.body.vip||0)));
  if(!v)return r.status(400).json({error:'اختر مستوى VIP من 1 إلى 10'});
  const days=durationDaysFrom(q.body,30);
  t.vip=v;t.vipExpiresAt=days>0?Date.now()+days*86400000:null;
  grantAccessItems(t);pushVipSockets(t);
  detail='VIP'+v+' '+(days>0?days+' يوم':'دائم');
  notify(t.id,'منحك المالك 👑 VIP'+v+(days>0?' لمدة '+days+' يوم':' (دائم)'),'vip');
 }else if(type==='currency'){
  const coins=Number(q.body.coins||0),diamonds=Number(q.body.diamonds||0);
  if(!Number.isInteger(coins)||!Number.isInteger(diamonds)||coins<0||diamonds<0||coins>1000000||diamonds>100000)
   return r.status(400).json({error:'كمية صحيحة ضمن الحد (كوينز حتى مليون، ماسات حتى 100 ألف) — ما انقصّ شي'});
  if(!coins&&!diamonds)return r.status(400).json({error:'اكتب كمية كوينز أو ماسات'});
  const _bc=t.coins||0,_bd=t.diamonds||0;finReconcile438(t);finDiaWallet440(t);
  t.coins=_bc+coins;t.diamonds=_bd+diamonds;finCredit438(t,coins,'granted');finDiaCredit440(t,diamonds,'granted');
  db.balanceLog=db.balanceLog||[];
  balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:t.id,kind:'owner-grant',coinsDelta:coins,diamondsDelta:diamonds,coins:t.coins,diamonds:t.diamonds,beforeCoins:_bc,beforeDiamonds:_bd,at:Date.now(),by:q.user.name,byId:q.user.id,reversesOpId:clean(q.body.correctionOf,60)||null,correction:!!q.body.correctionOf,reason});
  detail='+'+coins+' كوينز +'+diamonds+' ماسة';
  notify(t.id,'منحك المالك '+(coins?coins+' كوينز ':'')+(diamonds?diamonds+' ماسة':'')+' — السبب: '+reason+' • رصيدك الآن 🪙 '+t.coins+' 💎 '+t.diamonds,'grant');
 }else if(type==='host'){
  t.hostBadge=true;t.hostSince=Date.now();grantAccessItems(t);pushVipSockets(t);
  detail='شارة مضيف 🎙️';if(typeof secLog417==='function')secLog417('perm-change',q.user.id,t.id,'منح شارة مضيف معتمد @'+t.username,q.ip,'info'); /* 4.70 (128) */
  notify(t.id,'صرت مضيفًا معتمدًا 🎙️ شارة المضيف ودخوليات وإطارات المضيفين صارت لك','grant');
 }else return r.status(400).json({error:'نوع منح غير معروف'});
 const rec=grantLogAdd(q,t,'grant',type,detail,reason);save();
 r.json({ok:true,detail,log:rec,user:pub(t)});});
app.post('/api/owner/revoke',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;
 const t=ownerTarget(q,r);if(!t)return;
 const type=clean(q.body.type,20),reason=clean(q.body.reason,200);
 let detail='';
 if(type==='item'){
  const it=shopItemById(clean(q.body.itemId,60));
  if(!it)return r.status(404).json({error:'المنتج غير موجود'});
  if(!(t.ownedItems||[]).includes(it.id))return r.status(400).json({error:'ما عنده هذا المنتج'});
  removeOwnership(t,it.id);
  detail=it.kind+': '+it.name+' ('+it.id+')';
  notify(t.id,'سحب المالك منك: '+it.icon+' '+it.name,'grant');
 }else if(type==='vip'){
  if(t.isAdmin)return r.status(400).json({error:'VIP المشرف محمي'});
  detail='سحب VIP'+vipLevel(t);t.vip=0;t.vipExpiresAt=null;syncVipItems(t);pushVipSockets(t);
  notify(t.id,'انشالت عنك شارة VIP بقرار المالك','vip');
 }else if(type==='currency'){
  const coins=Number(q.body.coins||0),diamonds=Number(q.body.diamonds||0);
  if(!Number.isInteger(coins)||!Number.isInteger(diamonds)||coins<0||diamonds<0||coins>1000000||diamonds>100000)return r.status(400).json({error:'كمية سحب ضمن الحد (كوينز حتى مليون، ماسات حتى 100 ألف)'});
  if(!coins&&!diamonds)return r.status(400).json({error:'اكتب كمية السحب'});
  if(coins>(t.coins||0)||diamonds>(t.diamonds||0))return r.status(400).json({error:'السحب أكبر من رصيده'});
  const _bc=t.coins||0,_bd=t.diamonds||0;
  finReconcile438(t);finDiaWallet440(t);finOwnerDebit447(t,coins,diamonds);
  t.coins-=coins;t.diamonds-=diamonds;
  db.balanceLog=db.balanceLog||[];
  balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:t.id,kind:'owner-revoke',coinsDelta:-coins,diamondsDelta:-diamonds,coins:t.coins,diamonds:t.diamonds,beforeCoins:_bc,beforeDiamonds:_bd,at:Date.now(),by:q.user.name,byId:q.user.id,reversesOpId:clean(q.body.correctionOf,60)||null,correction:!!q.body.correctionOf,reason});
  detail='-'+coins+' كوينز -'+diamonds+' ماسة';
  notify(t.id,'سحب المالك من رصيدك '+(coins?coins+' كوينز ':'')+(diamonds?diamonds+' ماسة':'')+' — السبب: '+reason+' • رصيدك الآن 🪙 '+t.coins+' 💎 '+t.diamonds,'grant');
 }else if(type==='host'){
  t.hostBadge=false;t.hostSince=null;pushVipSockets(t);
  detail='سحب شارة مضيف 🎙️';if(typeof secLog417==='function')secLog417('perm-change',q.user.id,t.id,'سحب شارة مضيف معتمد @'+t.username,q.ip,'info'); /* 4.70 (128) */
  notify(t.id,'انشالت عنك شارة المضيف بقرار المالك','grant');
 }else return r.status(400).json({error:'نوع سحب غير معروف'});
 const rec=grantLogAdd(q,t,'revoke',type,detail,reason);save();
 r.json({ok:true,detail,log:rec,user:pub(t)});});
// VIP info: benefits per level before buying + linked items + renew options
app.get('/api/vip',auth,(q,r)=>{
 r.json({vip:vipLevel(q.user),vipExpiresAt:q.user.vipExpiresAt||null,
  levels:vipLevelsInfo(),currentBenefits:vipLevel(q.user)?vipBenefits(vipLevel(q.user)):[],
  renewOptions:[7,30,90].map(d=>({days:d,cost:Math.ceil((d===7?10:d===30?30:75)*(0.5+Math.max(1,vipLevel(q.user)||1)/10)),currency:'diamonds'})),
  linkedItems:shopItems().filter(it=>it.access==='vip').map(it=>Object.assign({},it,{owned:ownsItem(q.user,it.id)})),
  packages:packagesList().filter(p=>p.vip>0),paymentEnabled:MOY_ON});});
// Gift inside DM (real transfer + DM record + live emit)
app.post('/api/dms/gift',auth,(q,r)=>{
 if(idem(q,r))return;
 const to=byId(+q.body.toId),g=giftById(clean(q.body.giftId,30));
 if(!to||to.id===q.user.id)return r.status(400).json({error:'اختر عضو ثاني'});
 if(!g)return r.status(400).json({error:'هدية غير موجودة'});
 if(g.minLevel&&levelOf(q.user)<g.minLevel)return r.status(403).json({error:'هذه الهدية تحتاج مستوى '+g.minLevel+' — مستواك '+levelOf(q.user)});if(g.minVip&&vipLevel(q.user)<g.minVip)return r.status(403).json({error:'هذه الهدية لأعضاء VIP'+g.minVip+' فأعلى 👑'});
 if(g.roomOnly||g.cat==='room'||g.cat==='group')return r.status(400).json({error:'هدية خاصة بالغرف/جماعية — أرسلها من داخل غرفة'});
 if(!giftRateOk(q.user.id,g.cost>0?'paid':'free'))return r.status(429).json({error:'هدايا كثيرة بسرعة، انتظر شوي'});
 const deny=typeof dmDenyReason==='function'?dmDenyReason(q.user,to):null;
 if(deny)return r.status(403).json({error:'ما تقدر تراسل/تهدي هذا الشخص حاليًا',reason:deny});
 if(g.cost>0&&!checkWalletPin(q))return r.status(403).json({error:'رمز PIN للمحفظة مطلوب أو غلط'});
 if((q.user.coins||0)<g.cost)return r.status(402).json({error:'رصيدك ما يكفي، اشحن كوينز من المتجر'});
 const rec={id:'gift_'+crypto.randomBytes(8).toString('hex'),type:'gift',fromId:q.user.id,fromName:q.user.name,toId:to.id,toName:to.name,giftId:g.id,icon:g.icon,title:g.title,cost:g.cost,at:Date.now(),roomId:'',via:'dm'};
 if(!transferCoins(q.user,to,g.cost,rec))return r.status(402).json({error:'رصيدك ما يكفي'});
 const dm={id:'m'+Date.now()+Math.floor(Math.random()*1e6),from:q.user.id,fromName:q.user.name,to:to.id,
  text:'',sticker:null,replyTo:null,image:null,gift:{giftId:g.id,icon:g.icon,title:g.title,cost:g.cost},
  at:Date.now(),readBy:[q.user.id],deliveredAt:null};
 db.dms.push(dm);trimDms();
 let online=false;
 for(const sk of io.sockets.sockets.values())if(sk.data.userId===to.id){
  sk.emit('dm',{from:sk.id,fromUserId:q.user.id,name:q.user.name,vip:vipLevel(q.user),text:'',image:null,sticker:null,gift:dm.gift,replyTo:null,id:dm.id,at:dm.at});online=true;}
 if(online)dm.deliveredAt=Date.now();
 addXp(q.user,g.cost>0?10:2);
 notify(to.id,q.user.name+' أرسل لك هدية بالخاص '+g.icon+' '+g.title,'gift');
 save();
 r.json({ok:true,coins:q.user.coins||0,gift:rec,dmId:dm.id,delivered:online});});
// External accounts: honest not-enabled state (needs provider keys + setup; nothing faked)
app.get('/api/auth/providers',(q,r)=>r.json({providers:[
 {id:'google',name:'Google',enabled:false,note:'غير مفعّل — يحتاج مفاتيح Google OAuth وإعداد نطاق'},
 {id:'facebook',name:'Facebook',enabled:false,note:'غير مفعّل — يحتاج مفاتيح Facebook Login ومراجعة تطبيق'},
 {id:'sms',name:'رسائل SMS',enabled:false,note:'غير مفعّل — يحتاج مزود SMS مدفوع ومفاتيح'},
 {id:'email',name:'البريد الإلكتروني',enabled:false,note:'غير مفعّل — يحتاج خدمة بريد ومفاتيح إرسال'},
 {id:'push',name:'إشعارات Push',enabled:false,note:'غير مفعّل — يحتاج خدمة Push (VAPID/FCM) ومفاتيح؛ الإشعارات داخل التطبيق تعمل'},
 {id:'moyasar',name:'دفع Moyasar',enabled:typeof MOY_ON!=='undefined'?!!MOY_ON:false,note:'الدفع الحقيقي غير مفعّل حتى حساب تاجر Moyasar ومفاتيحه في بيئة الخادم'},
 {id:'moment-video',name:'فيديو اللحظات',enabled:false,note:'غير منفذ — يحتاج تخزين فيديو خارجي وحدود حجم/معالجة؛ لحظات الصورة والصوت تعمل'}]}));
app.post('/api/auth/external',(q,r)=>r.status(503).json({error:'الدخول الخارجي غير مفعّل بعد — يحتاج مفاتيح وإعداد من المالك'}));
// VIP expiry + renewal (admin grant with days; user renews with diamonds)
app.post('/api/admin/vip-grant',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;
 const t=byId(+q.body.id);if(!t)return r.status(400).json({error:'غير موجود'});
 const v=t.isAdmin?10:Math.max(0,Math.min(10,Math.floor(+q.body.vip||0)));
 const days=Math.max(0,Math.min(3650,Math.floor(+q.body.days||0)));
 t.vip=v;t.vipExpiresAt=(v>0&&days>0&&!t.isAdmin)?Date.now()+days*86400000:null;t.vipWarnedFor=null;syncVipItems(t);
 legacyGrantLog(q,t,'vip','VIP'+v+' '+days+' يوم (vip-grant)');save();
 notify(t.id,v>0?('صار عندك 👑 VIP'+v+(days?' لمدة '+days+' يوم':'')):'انشالت عنك شارة VIP','vip');
 for(const sk of io.sockets.sockets.values())if(sk.data.userId===t.id){sk.data.vip=vipLevel(t);sk.emit('vipUpdated',{vip:vipLevel(t)});}
 r.json({ok:true,user:pub(t)});});
app.post('/api/vip/renew',auth,(q,r)=>{
 if(idem(q,r))return;
 const days=[7,30,90].includes(+q.body.days)?+q.body.days:30;
 const _lvl=Math.max(1,vipLevel(q.user)||q.user.vip||1);const cost=Math.ceil((days===7?10:days===30?30:75)*(0.5+_lvl/10));
 if(vipLevel(q.user)<1&&!((q.user.vip||0)>=1&&q.user.vipExpiresAt&&Date.now()-q.user.vipExpiresAt<30*86400000))return r.status(400).json({error:'ما عندك VIP للتجديد، اشترِ باقة VIP من المتجر'});
 if(!checkWalletPin(q))return r.status(403).json({error:'رمز PIN للمحفظة مطلوب أو غلط'});
 if((q.user.diamonds||0)<cost)return r.status(402).json({error:'تحتاج '+cost+' ماسة للتجديد'});
 finDiaWallet440(q.user);q.user.diamonds-=cost;const _split480=finDiaDebit440(q.user,cost); /* 4.80: خصم دلاء ماسات VIP صراحة */
 const base=Math.max(Date.now(),q.user.vipExpiresAt||0);
 q.user.vipExpiresAt=base+days*86400000;q.user.vipWarnedFor=null;syncVipItems(q.user);
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:q.user.id,kind:'vip-renew',spendSplit480:_split480,days,price:cost,coinsDelta:0,diamondsDelta:-cost,currency:'diamonds',coins:q.user.coins,diamonds:q.user.diamonds,at:Date.now(),by:'self'});
 save();r.json({ok:true,vip:vipLevel(q.user),vipExpiresAt:q.user.vipExpiresAt,diamonds:q.user.diamonds});});
// tasks daily/weekly
const TASKS=[
 {id:'d-chat',period:'daily',title:'أرسل 5 رسائل بالرومات',icon:'💬',goal:5,counter:'chat',rewardCoins:20,rewardXp:10},
 {id:'d-join',period:'daily',title:'ادخل روم اليوم',icon:'🚪',goal:1,counter:'join',rewardCoins:10,rewardXp:5},
 {id:'d-gift',period:'daily',title:'أرسل هدية',icon:'🎁',goal:1,counter:'gift',rewardCoins:15,rewardXp:10},
 {id:'d-dm',period:'daily',title:'أرسل رسالة خاصة',icon:'✉️',goal:1,counter:'dm',rewardCoins:10,rewardXp:5},
 {id:'w-chat',period:'weekly',title:'أرسل 50 رسالة هذا الأسبوع',icon:'🔥',goal:50,counter:'wChat',rewardCoins:100,rewardXp:50},
 {id:'w-gift',period:'weekly',title:'أرسل 5 هدايا هذا الأسبوع',icon:'🎁',goal:5,counter:'wGift',rewardCoins:80,rewardXp:40},
 {id:'w-join',period:'weekly',title:'ادخل الرومات 10 مرات هذا الأسبوع',icon:'🏠',goal:10,counter:'wJoin',rewardCoins:60,rewardXp:30},
 {id:'d-follow',period:'daily',title:'تابع مستخدمًا اليوم',icon:'➕',goal:1,counter:'follow',rewardCoins:10,rewardXp:5},
 {id:'w-follow',period:'weekly',title:'تابع 5 مستخدمين هذا الأسبوع',icon:'👥',goal:5,counter:'wFollow',rewardCoins:50,rewardXp:25},
 {id:'d-roomchat',period:'daily',title:'شارك بمحادثة غرفة',icon:'🎙️',goal:3,counter:'chat',rewardCoins:15,rewardXp:10}];
function taskState(u){taskBump(u,'_');const c=u.taskCounters;
 return TASKS.filter(t=>!(db.taskCfg439&&db.taskCfg439[t.id]&&db.taskCfg439[t.id].enabled===false)).map(t=>{const key=t.period==='daily'?c.day:c.week;const _o=(db.taskCfg439&&db.taskCfg439[t.id])||{};
  const _goal=_o.goal!==undefined?_o.goal:t.goal;
  return Object.assign({},t,{title:t.title.replace(/\d+/,String(_goal)),rewardCoins:_o.rewardCoins!==undefined?_o.rewardCoins:t.rewardCoins,rewardXp:_o.rewardXp!==undefined?_o.rewardXp:t.rewardXp,goal:_goal,progress:Math.min(_goal,c[t.counter]||0),
   done:(c[t.counter]||0)>=_goal,claimed:u.taskClaims[t.id]===key,periodKey:key});});}
app.get('/api/tasks',auth,(q,r)=>r.json({tasks:taskState(q.user)}));
app.post('/api/tasks/claim',auth,(q,r)=>{if(idem(q,r))return;
 const t=taskState(q.user).find(x=>x.id===clean(q.body.id,30));
 if(!t)return r.status(400).json({error:'المهمة غير موجودة'});
 if(!t.done)return r.status(400).json({error:'ما كملت المهمة بعد'});
 if(t.claimed)return r.status(400).json({error:'أخذت مكافأة المهمة'});
 q.user.taskClaims[t.id]=t.periodKey;q.user.coins=(q.user.coins||0)+t.rewardCoins;balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:q.user.id,kind:'task',title:t.title,amount:t.rewardCoins,coinsDelta:t.rewardCoins,diamondsDelta:0,currency:'coins',coins:q.user.coins,diamonds:q.user.diamonds||0,at:Date.now(),by:'task'});
 addXp(q.user,t.rewardXp);save();
 r.json({ok:true,coins:q.user.coins,xp:q.user.xp,tasks:taskState(q.user)});});
app.get('/api/rankings2',auth,(q,r)=>{
 const month=Date.now()-30*24*3600*1000,week=Date.now()-7*24*3600*1000;
 const gifters=since=>{const m={};for(const g of db.gifts)if(g.type==='gift'&&g.at>=since){m[g.fromId]=m[g.fromId]||{userId:g.fromId,name:g.fromName,total:0};m[g.fromId].total+=g.cost||0;}
  return Object.values(m).sort((a,b)=>b.total-a.total).slice(0,10);};
 r.json({monthlySupporters:supportersOf(g=>g.at>=month).slice(0,10),monthlyGifters:gifters(month),
  weeklyGifters:gifters(week),topUsers:db.users.filter(u=>!u.privacy||(u.privacy.showProfile!==false&&!u.privacy.accountPrivate)).slice().sort((a,b)=>vipLevel(b)-vipLevel(a)||(b.xp||0)-(a.xp||0)).slice(0,10).map(u=>pub(u)),
  matches:(db.matchResults||[]).filter(m=>{const rm=rooms.find(x=>x.id===m.roomId);return (rm&&!rm.passHash&&!rm.familyId)||(rm&&rm.ownerId===q.user.id)||(m.playerIds||[]).includes(q.user.id);}).slice(0,20)});});
app.get('/api/matches',auth,(q,r)=>r.json({matches:(db.matchResults||[]).filter(m=>{const rm=rooms.find(x=>x.id===m.roomId);return (rm&&!rm.passHash&&!rm.familyId)||(rm&&rm.ownerId===q.user.id)||(m.playerIds||[]).includes(q.user.id);}).slice(0,50)}));
// admin events weekly/monthly
function eventVisible(e,user){if(!e||e.deleted)return false;const scope=e.scope||'public';
 if(scope==='public')return true;
 if(scope==='family')return (db.families||[]).some(f=>f.id===e.scopeId&&f.members.some(m=>m.userId===user.id));
 if(scope==='room'){const rm=rooms.find(x=>x.id===e.scopeId);return !!rm&&(rm.ownerId===user.id||Object.values(rm.users).some(u=>u.userId===user.id)||(user.visitedRooms||[]).includes(rm.id));}
 return true;}
app.get('/api/admin-events',auth,(q,r)=>{
 const now=Date.now();
 r.json({events:(db.adminEvents||[]).filter(e=>eventVisible(e,q.user)).map(e=>Object.assign({},e,{
  active:!e.paused&&e.startsAt<=now&&e.endsAt>=now,
  participants:(e.participants||[]).length,joined:(e.participants||[]).includes(q.user.id),
  points:(e.scores||{})[q.user.id]||0,
  ranking:Object.entries(e.scores||{}).map(([id,pts])=>({userId:+id,name:(byId(+id)||{}).name||'عضو',points:pts})).sort((a,b)=>b.points-a.points).slice(0,20),
  claimed:(e.claims||[]).includes(q.user.id)}))});});
app.post('/api/admin/event-save',auth,admin,(q,r)=>{if(idem(q,r))return;
 const id=clean(q.body.id,60)||('ev-'+Date.now().toString(36));
 const _prev=db.adminEvents.find(x=>x.id===id)||{};
 let _raIn=q.body.rewardAmount,_rcIn=q.body.rewardCurrency;
 if((_raIn===undefined||_raIn==='')&&q.body.reward){const _num=parseInt(String(q.body.reward).replace(/[^0-9]/g,''),10);
  _raIn=isNaN(_num)?0:_num;_rcIn=/ماس|diamond/i.test(String(q.body.reward))?'diamonds':'coins';}
 const _rc=['coins','diamonds'].includes(_rcIn)?_rcIn:(_prev.rewardCurrency||'coins');
 const _ra=(_raIn===undefined||_raIn==='')?(_prev.rewardAmount||0):Math.max(0,Math.min(100000,Math.floor(+_raIn||0)));
 if((_ra>0||(_prev.rewardAmount||0)>0||clean(q.body.rewardBadge,40)||_prev.rewardBadge)&&!isOwnerUser(q.user)) /* 4.69: شارة الفعالية منحٌ للمالك */
  return r.status(403).json({error:'الفعاليات ذات المكافأة المالية صلاحية المالك فقط 👑'});
 const ev=Object.assign({},_prev,{id,title:clean(q.body.title,80)||'فعالية',desc:clean(q.body.desc,300),
  period:['weekly','monthly','daily','seasonal'].includes(q.body.period)?q.body.period:'weekly',
  seasonal:!!q.body.seasonal||q.body.period==='seasonal',
  scope:['public','family','room'].includes(q.body.scope)?q.body.scope:'public',
  scopeId:clean(q.body.scopeId,60)||'',
  startsAt:+q.body.startsAt||Date.now(),endsAt:+q.body.endsAt||(Date.now()+7*86400000),
  rewardCurrency:_rc,rewardAmount:_ra,rewardBadge:clean(q.body.rewardBadge,40),
  reward:_ra?(_ra+(_rc==='diamonds'?' ماسة 💎':' كوينز 🪙')):'',
  requirePoints:Math.max(0,Math.floor(+q.body.requirePoints||0)),
  paused:q.body.paused!==undefined?!!q.body.paused:!!_prev.paused,
  participants:_prev.participants||[],scores:_prev.scores||{},claims:_prev.claims||[],deleted:false});
 const i=db.adminEvents.findIndex(x=>x.id===id);const _isNew=i<0;if(i>=0)db.adminEvents[i]=ev;else db.adminEvents.unshift(ev);
 logAdmin(q.user,'event-save',ev.title+' reward='+ev.rewardAmount+' '+ev.rewardCurrency); /* 4.64 */save();
 if(_isNew){for(const u of db.users)if(eventVisible(ev,u))notify(u.id,'🎉 فعالية جديدة: '+ev.title,'event');
  for(const sk of io.sockets.sockets.values()){const _u=sk.data.userId?byId(sk.data.userId):null;
   if(_u&&eventVisible(ev,_u))sk.emit('adminEvent',ev);}}
 r.json({ok:true,event:ev});});
app.post('/api/admin/event-delete',auth,admin,(q,r)=>{
 const ev=db.adminEvents.find(x=>x.id===clean(q.body.id,60));if(ev&&(ev.rewardAmount>0||ev.rewardBadge)&&!isOwnerUser(q.user))return r.status(403).json({error:'فعالية بمكافأة/شارة حذفها للمالك فقط'});if(ev)ev.deleted=true; /* 4.69 */
 logAdmin(q.user,'event-delete',clean(q.body.id,60));save();r.json({ok:true});});
// support tickets
app.post('/api/support/ticket',auth,(q,r)=>{
 if(db.tickets.filter(t=>t.userId===q.user.id&&Date.now()-t.at<3600000).length>=5)return r.status(429).json({error:'تذاكر كثيرة، انتظر ساعة'});
 const type=['حساب','روم','هدايا','دفع','بلاغ','أخرى'].includes(q.body.type)?q.body.type:'أخرى';
 const desc=clean(q.body.desc,1000);if(desc.length<5)return r.status(400).json({error:'اكتب وصف المشكلة'});
 const img=(typeof q.body.image==='string'&&validImg(q.body.image))?q.body.image:'';
 const t={id:'T-'+(++db.ticketSeq),userId:q.user.id,userName:q.user.name,type,desc,image:img,
  status:'مفتوحة',at:Date.now(),replies:[]};
 db.tickets.unshift(t);db.tickets=db.tickets.slice(0,1000);save();
 r.json({ok:true,ticket:t});});
app.get('/api/support/tickets',auth,(q,r)=>{
 const staff=q.user.isAdmin||db.staffRoles[q.user.id]==='support'||((db.staffPerms439&&db.staffPerms439[q.user.id])||[]).includes('support'); /* 4.48: صلاحية الدعم الدقيقة تعمل فعليًا */
 const list=staff?db.tickets:db.tickets.filter(t=>t.userId===q.user.id);
 r.json({tickets:list.slice(0,100),isStaff:!!staff});});
app.post('/api/support/ticket-reply',auth,(q,r)=>{
 const t=db.tickets.find(x=>x.id===clean(q.body.id,30));
 if(db.staffRoles&&db.staffRoles[q.user.id]==='viewer'&&!q.user.isAdmin)return r.status(403).json({error:'دورك للعرض فقط'});
 if(!t)return r.status(404).json({error:'التذكرة غير موجودة'});
 const staff=(q.user.isAdmin||db.staffRoles[q.user.id]==='support'||((db.staffPerms439&&db.staffPerms439[q.user.id])||[]).includes('support'))&&t.userId!==q.user.id; /* 4.69: لا رد إداري على تذكرتك */
 if(t.userId!==q.user.id&&!staff)return r.status(403).json({error:'غير مصرح'});
 const text=clean(q.body.text,1000);if(!text)return r.status(400).json({error:'اكتب الرد'});
 t.replies.push({from:q.user.name,staff:!!staff,text,at:Date.now()});
 if(staff)t.status='تم الرد';else if(t.status!=='مغلقة')t.status='بانتظار الإدارة';
 if(staff)logAdmin(q.user,'ticket-reply',t.id);save();if(staff&&t.userId!==q.user.id)notify(t.userId,'ردت الإدارة على تذكرتك '+t.id+' 🎧','info');
 r.json({ok:true,ticket:t});});
app.post('/api/support/ticket-status',auth,(q,r)=>{
 const t=db.tickets.find(x=>x.id===clean(q.body.id,30));
 if(!t)return r.status(404).json({error:'التذكرة غير موجودة'});
 const staff=(q.user.isAdmin||db.staffRoles[q.user.id]==='support'||((db.staffPerms439&&db.staffPerms439[q.user.id])||[]).includes('support'))&&t.userId!==q.user.id; /* 4.69 */
 if(t.userId!==q.user.id&&!staff)return r.status(403).json({error:'غير مصرح'});
 if(db.staffRoles&&db.staffRoles[q.user.id]==='viewer'&&!q.user.isAdmin)return r.status(403).json({error:'دورك للعرض فقط'});
 if(!staff&&q.body.status!=='مغلقة')return r.status(403).json({error:'صاحب التذكرة يقدر يغلقها فقط'});
 t.status=['مفتوحة','تم الرد','مغلقة'].includes(q.body.status)?q.body.status:t.status;
 if(staff)logAdmin(q.user,'ticket-status',t.id+' '+t.status);save();r.json({ok:true,ticket:t});});
app.get('/api/support/faq',(q,r)=>r.json({faq:[
 {q:'كيف أشحن كوينز؟',a:'من تبويب المتجر اختر باقة واضغط اشترِ الآن. الدفع يظهر «غير مفعّل» حتى يربط صاحب التطبيق بوابة الدفع.'},
 {q:'كيف أصعد على المايك؟',a:'ادخل الروم واضغط مقعدًا فاضيًا، أو زر اطلب المايك وانتظر قبول المشرف.'},
 {q:'نسيت كلمة السر؟',a:'استعادة البريد تحتاج خدمة بريد غير مفعّلة بعد؛ افتح تذكرة دعم وتساعدك الإدارة.'},
 {q:'كيف أبلغ عن مستخدم؟',a:'اضغط اسمه واختر إبلاغ، أو افتح تذكرة دعم من نوع بلاغ.'},
 {q:'ما الفرق بين الكوينز والماسات؟',a:'الكوينز للهدايا والدعم، والماسات عملة مميزة تتحول لكوينز (1 = 10) من المحفظة.'}],
 contact:'تواصل معنا عبر تذاكر الدعم داخل التطبيق، وترد الإدارة عليك بنفس التذكرة.',
 policies:{terms:LEGAL.terms,privacy:LEGAL.privacy,rules:LEGAL.rules,
  gifts:'الهدايا والمشتريات افتراضية داخل التطبيق. لا تُضاف أي أرصدة قبل تأكيد الدفع من الخادم. الهدايا المرسلة لا تُسترد بعد وصولها للمستلم. عند فشل دفع موثّق راجع الإدارة بتذكرة دعم.'}}));
// group DMs + conversations + read + mute + message search

/* 4.82 (1-6): دعوة مجموعة بموافقة العضو قبل الانضمام — لا عضوية ولا تاريخ ولا رسائل قبل القبول */
function groupInvites482(g){db.groupInvites482=Array.isArray(db.groupInvites482)?db.groupInvites482:[];const _n482=Date.now();
 for(const iv of db.groupInvites482)if(iv.status==='pending'&&iv.expiresAt&&iv.expiresAt<_n482)iv.status='expired';
 if(db.groupInvites482.length>5000)db.groupInvites482=db.groupInvites482.filter(iv=>iv.status==='pending').concat(db.groupInvites482.filter(iv=>iv.status!=='pending').slice(-1000));
 return g?db.groupInvites482.filter(iv=>iv.groupId===g.id):db.groupInvites482;} /* 4.82: الدعوات منفصلة عن كائن المجموعة فلا تتسرب في ردوده */
function inviteToGroup482(g,fromUser,t){
 const list=groupInvites482(g);
 const pend=list.find(iv=>iv.userId===t.id&&iv.status==='pending');
 if(pend)return{invite:pend,created:false};
 const declined=list.find(iv=>iv.userId===t.id&&iv.status==='declined'&&Date.now()-(iv.decidedAt||iv.at)<86400000);
 if(declined)return{error:'رفض دعوتك لهذه المجموعة، تقدر تدعوه بعد يوم'};
 const iv={id:'ginv'+Date.now().toString(36)+crypto.randomBytes(4).toString('hex'),groupId:g.id,userId:t.id,from:fromUser.id,fromName:fromUser.name,at:Date.now(),expiresAt:Date.now()+7*86400000,status:'pending'};
 db.groupInvites482.push(iv);
 notify(t.id,fromUser.name+' دعاك لمجموعة '+g.name+' 👥 اقبل أو ارفض من الرسائل','dm');
 return{invite:iv,created:true};}
function pendingGroupInvites482(userId){const out=[];
 for(const iv of groupInvites482(null)){if(iv.userId!==userId||iv.status!=='pending')continue;
  const g=(db.groupChats||[]).find(x=>x.id===iv.groupId);if(!g||(g.members||[]).includes(userId))continue;
  const f=byId(iv.from);out.push({id:iv.id,groupId:g.id,groupName:g.name,from:iv.from,fromName:f?f.name:(iv.fromName||''),membersCount:(g.members||[]).length,at:iv.at,expiresAt:iv.expiresAt});}
 return out.sort((a,b)=>b.at-a.at);}
app.post('/api/groups/create',auth,(q,r)=>{
 if(!acctRate468('groupcreate479:'+q.user.id,10,3600000))return r.status(429).json({error:'مجموعات كثيرة بسرعة، انتظر شوي'}); /* 4.79 (9): لا إغراق إشعارات بإنشاء مجموعات */
 const name=clean(q.body.name,40)||'مجموعة';
 const invitees=[...new Set((Array.isArray(q.body.memberIds)?q.body.memberIds:[]).map(Number).filter(id=>{const u=byId(id);return u&&!u.suspended&&id!==q.user.id&&dmAllowed(q.user,u);}))].slice(0,49); /* 4.82 (1): دعوة لا عضوية فورية */
 if(invitees.length<1)return r.status(400).json({error:'اختر عضوًا واحدًا على الأقل لدعوته'});
 const _now479=Date.now();const g={id:'grp-'+(++db.groupSeq)+'-'+Date.now().toString(36),name,members:[q.user.id],createdBy:q.user.id,at:_now479,joinedAt479:{[q.user.id]:_now479}}; /* 4.82 (1) */
 db.groupChats.unshift(g);
 const invited=[];for(const id of invitees){const _iv482=inviteToGroup482(g,q.user,byId(id));if(_iv482.invite)invited.push(id);}
 save();
 r.json({ok:true,group:g,invited});});
app.get('/api/groups',auth,(q,r)=>r.json({groups:db.groupChats.filter(g=>g.members.includes(q.user.id))
 .map(g=>Object.assign({},g,{memberNames:g.members.map(id=>{const u=byId(id);return u?u.name:id;})}))}));
app.get('/api/groups/:id/messages',auth,(q,r)=>{
 const g=db.groupChats.find(x=>x.id===q.params.id);
 if(!g||!g.members.includes(q.user.id))return r.status(403).json({error:'غير مصرح'});
 const list=db.dms.filter(m=>m.groupId===g.id&&!(m.deletedFor||[]).includes(q.user.id)&&groupMsgVisible479(m,q.user)).slice(-100) /* 4.79: مرشّح رؤية موحّد */
  .map(m=>({id:m.id,from:m.from,fromName:m.fromName,text:m.text,sticker:m.sticker||null,replyTo:sanitizeReply479(m,q.user),image:m.image,at:m.at,mine:m.from===q.user.id,readBy:m.readBy||[]}));
 r.json({group:g,messages:list});});
app.post('/api/groups/send',auth,(q,r)=>{
 const g=db.groupChats.find(x=>x.id===clean(q.body.groupId,60));
 if(!g||!g.members.includes(q.user.id))return r.status(403).json({error:'غير مصرح'});
 const text=clean(q.body.text,1000);const _gab=abuseCheck(q.user.id,text);if(_gab)return r.status(400).json({error:_gab});
 const _glb=linkBlock468(q.user,text);if(_glb)return r.status(400).json({error:_glb});
 if(!acctRate468('group:'+q.user.id,20,10000))return r.status(429).json({error:'رسائل كثيرة بسرعة، انتظر شوي'});
 const img=validImg(q.body.image)?q.body.image:null;if(q.body.image&&!img)return r.status(400).json({error:'صورة غير صالحة أو كبيرة'});if(img&&img.length>=400000)return r.status(400).json({error:'الصورة كبيرة، جرّب أصغر'});
 const stk=(typeof stickerAllowed==='function'&&stickerAllowed(q.user,clean(q.body.sticker,16)))?clean(q.body.sticker,16):null;
 if(!text&&!img&&!stk)return r.status(400).json({error:'اكتب رسالة'});
 const reply=(()=>{if(!q.body.replyTo||typeof q.body.replyTo!=='object')return null;
  const src=db.dms.find(m=>m.groupId===g.id&&String(m.id)===String(q.body.replyTo.id));
  if(!src||(src.deletedFor||[]).includes(q.user.id)||!groupMsgVisible479(src,q.user))return null; /* 4.79: لا اقتباس محذوف/محجوب */
  return{id:src.id,name:src.fromName||'',text:clean(src.text||src.sticker||'',120)};})();
 const m={id:'m'+Date.now()+Math.floor(Math.random()*1e6),groupId:g.id,from:q.user.id,fromName:q.user.name,to:null,
  text,sticker:stk,image:img,at:Date.now(),readBy:[q.user.id],replyTo:reply};
 db.dms.push(m);trimDms();taskBump(q.user,'dm');save();
 for(const s of io.sockets.sockets.values())if(g.members.includes(s.data.userId)){const _mu=byId(s.data.userId);
  if(s.data.userId!==q.user.id&&!(_mu&&dmAllowed(q.user,_mu)))continue; /* 4.69 (111): لا بث لمن أغلق الخاص/حظر */
  if(s.data.userId!==q.user.id&&_mu&&(_mu.mutedChats||[]).includes(g.id))continue;
  s.emit('groupDm',{groupId:g.id,groupName:g.name,id:m.id,fromUserId:q.user.id,name:q.user.name,text,sticker:stk,replyTo:_mu?sanitizeReply479(m,_mu):reply,image:img,at:m.at});} /* 4.79 */
 for(const id of g.members)if(id!==q.user.id){const _mu=byId(id);if(_mu&&dmAllowed(q.user,_mu)&&!(_mu.mutedChats||[]).includes(g.id))notify(id,'رسالة بمجموعة '+g.name+' من '+q.user.name,'dm');}
 r.json({ok:true,message:Object.assign({},m,{image:img,mine:true})});});
app.get('/api/conversations',auth,(q,r)=>{
 const _hide467=!(q.user.privacy&&q.user.privacy.hideMsgPreview===false); /* 4.67: معاينة القائمة مخفية افتراضيًا */
 const conv={};
 for(const m of db.dms){
  if(m.groupId)continue;
  if(m.from!==q.user.id&&m.to!==q.user.id)continue;
  if((m.deletedFor||[]).includes(q.user.id))continue;
  const other=m.from===q.user.id?m.to:m.from;if(!other)continue;
  if(!conv[other]||m.at>conv[other].at)conv[other]={userId:other,at:m.at,last:_hide467?'🔒 رسالة خاصة':(String(m.text||'').slice(0,80)||(m.sticker?m.sticker+' ملصق':'📷 صورة')),unread:conv[other]?conv[other].unread:0};
  if(m.to===q.user.id&&!(m.readBy||[]).includes(q.user.id))conv[other].unread++;
 }
 const list=Object.values(conv).sort((a,b)=>b.at-a.at).map(c=>{const u=byId(c.userId);
  return Object.assign(c,{name:u?u.name:'مستخدم',avatar:avatarOf465(u),color:u?u.color:'#341c63',muted:(q.user.mutedChats||[]).includes('u'+c.userId)});});
 const groups=db.groupChats.filter(g=>g.members.includes(q.user.id)).map(g=>{
  const msgs=db.dms.filter(m=>m.groupId===g.id&&!(m.deletedFor||[]).includes(q.user.id)&&groupMsgVisible479(m,q.user));const last=msgs[msgs.length-1]; /* 4.79 */
  return {groupId:g.id,name:g.name,at:last?last.at:g.at,last:last?(_hide467?'🔒 رسالة':(String(last.text||'').slice(0,80)||'📷 صورة')):'',muted:(q.user.mutedChats||[]).includes(g.id),
   unread:msgs.filter(m=>m.from!==q.user.id&&!(m.readBy||[]).includes(q.user.id)).length};});
 r.json({conversations:list,groups,groupInvites:pendingGroupInvites482(q.user.id)});}); /* 4.82 (3) */
app.post('/api/dms/read',auth,(q,r)=>{
 if(q.body.groupId){const _g=(db.groupChats||[]).find(g=>g.id===clean(q.body.groupId,60));if(!_g||!_g.members.includes(q.user.id))return r.status(403).json({error:'غير مصرح'});}
 let n=0;
 for(const m of db.dms){
  const match=q.body.groupId?(m.groupId===q.body.groupId&&groupMsgVisible479(m,q.user)):(m.from===+q.body.id&&m.to===q.user.id); /* 4.79 */
  if(match){m.readBy=m.readBy||[];if(!m.readBy.includes(q.user.id)){m.readBy.push(q.user.id);n++;}}
 }
 save();
 if(n>0&&!q.body.groupId)for(const s of io.sockets.sockets.values())if(s.data.userId===+q.body.id)s.emit('dmRead',{by:q.user.id,at:Date.now()}); /* 4.79: لا إشعار قراءة لشخص اعتباطي عبر مجموعة */
 r.json({ok:true,marked:n});});
app.post('/api/dms/mute',auth,(q,r)=>{
 const key=clean(q.body.key,60);if(!/^(u\d+|grp-[\w-]+)$/.test(key))return r.status(400).json({error:'محادثة غير صحيحة'});
 q.user.mutedChats=(q.user.mutedChats||[]).slice(0,200);const i=q.user.mutedChats.indexOf(key);
 if(i>=0)q.user.mutedChats.splice(i,1);else q.user.mutedChats.push(key);
 save();r.json({ok:true,mutedChats:q.user.mutedChats,muted:i<0});});
app.get('/api/messages/search',auth,(q,r)=>{
 const s=clean(q.query.q,60).toLowerCase();if(!s)return r.json({results:[]});
 const myGroups=db.groupChats.filter(g=>g.members.includes(q.user.id)).map(g=>g.id);
 const results=db.dms.filter(m=>((!m.groupId&&(m.from===q.user.id||m.to===q.user.id))||(m.groupId&&groupMsgVisible479(m,q.user)))
  &&!(m.deletedFor||[]).includes(q.user.id)&&!((q.user.blocked||[]).includes(m.from)||((byId(m.from)||{}).blocked||[]).includes(q.user.id))&&(m.text||'').toLowerCase().includes(s)) /* 4.79: البحث لا يتجاوز مرشّح المجموعة */
  .slice(-50).reverse().map(m=>({id:m.id,from:m.from,fromName:m.fromName||(byId(m.from)||{}).name||'',to:m.to,groupId:m.groupId||null,text:m.text,at:m.at}));
 r.json({results});});
// admin period reports + staff roles
app.get('/api/admin/reports-period',auth,ownerOnly,(q,r)=>{
 const period=['day','week','month'].includes(q.query.period)?q.query.period:'week';
 const since=Date.now()-(period==='day'?1:period==='week'?7:30)*86400000;
 const paid=db.orders.filter(o=>o.status==='paid'&&o.paidAt>=since);
 r.json({period,since,
  users:db.users.length,newUsers:db.users.filter(u=>(u.created||0)>=since).length,
  rooms:rooms.length,activeRooms:rooms.filter(x=>Object.keys(x.users).length).length,
  online:[...io.sockets.sockets.values()].filter(s=>s.data.userId).length,
  messages:db.dms.filter(m=>m.at>=since).length,
  gifts:db.gifts.filter(g=>g.type==='gift'&&g.at>=since).length,
  supportTotal:db.gifts.filter(g=>g.type==='support'&&g.at>=since).reduce((a,g)=>a+(g.cost||0),0),
  orders:db.orders.filter(o=>o.created>=since).length,paidOrders:paid.length,
  revenueHalalas:paid.reduce((a,o)=>a+(o.amount||0),0),
  reports:db.reports.filter(x=>x.at>=since).length,openReports:db.reports.filter(x=>!x.done).length,
  tickets:db.tickets.filter(t=>t.at>=since).length,openTickets:db.tickets.filter(t=>t.status!=='مغلقة').length,
  matches:db.matchResults.filter(m=>m.at>=since).length,
  errors:(db.errorLog||[]).filter(e=>e.at>=since).length});});
app.post('/api/admin/staff-role',auth,ownerOnly,(q,r)=>{if(idem(q,r))return;
 const t=byId(+q.body.id);if(!t)return r.status(400).json({error:'غير موجود'});
 if(t.id===db.firstAdminId||t.id===q.user.id)return r.status(403).json({error:'صلاحيات المالك لا تُعدَّل من لوحة الإدارة'}); /* 4.76 */
 if(t.isAdmin)return r.status(403).json({error:'المالك/المدير العام لا يُمنح دور موظف — اسحب الإدارة أولًا إن لزم'}); /* 4.69 (118-120) */
 const role=['support','moderator','viewer',''].includes(q.body.role)?q.body.role:'';
 if(role)db.staffRoles[t.id]=role;else delete db.staffRoles[t.id];
 logAdmin(q.user,'staff-role',t.username+' '+(role||'none'));if(typeof secLog417==='function')secLog417('perm-change',q.user.id,t.id,'دور موظف @'+t.username+': '+(role||'إزالة'),q.ip,'warn');save(); /* 4.70 (128) */
 notify(t.id,role?('عينتك الإدارة: '+role+' 🛡️'):'انشالت صلاحية الموظف عنك','security');
 r.json({ok:true,staffRoles:db.staffRoles});});
app.get('/api/admin/staff',auth,ownerOnly,(q,r)=>r.json({roleMatrix:ROLE_PERMS_469,staff:Object.entries(db.staffRoles)
 .map(([id,role])=>{const u=byId(+id);return u?{id:u.id,name:u.name,username:u.username,role,perms:(db.staffPerms439||{})[u.id]||[]}:null;}).filter(Boolean),
 admins:db.users.filter(u=>u.isAdmin).map(u=>({id:u.id,name:u.name,username:u.username,role:roleOf469(u),perms:rolePerms469(u)}))})); /* 4.69 */
ensureExt();

// ===== v5 audit extension (23 Dec 2026): gaps found re-reading the 31-section spec =====
app.get('/api/home-extra',auth,(q,r)=>{
 const list=roomList(q.user);const online=new Set();
 for(const sk of io.sockets.sockets.values())if(sk.data.userId)online.add(sk.data.userId);
 const _pin=db.pinnedRooms439||[];const featured=list.filter(x=>x.count>0||x.pinned).slice(0,6); /* 4.81 (12): list مرتبة أصلًا بالمثبتة ثم الدرجة */
 const privateRooms=list.filter(x=>x.private&&!x.ownerClosed&&(x.ownerId===q.user.id||q.user.isAdmin)).slice(0,10);
 const friendsOnline=(q.user.friends||[]).map(id=>byId(id)).filter(u=>u&&online.has(u.id)&&onlineVisible465(u)).map(u=>Object.assign(pub(u),{online:true}));
 const latestActivity=[];
 for(const rm of rooms){if(rm.passHash||rm.familyId||rm.suspended||rm.ownerClosed)continue;for(const a of (rm.activityLog||[]).slice(0,5)){if(/^(mod-add|mod-remove|mod-perms|transfer-owner|ban|kick)/.test(a.action||''))continue;latestActivity.push({roomId:rm.id,roomName:rm.name,action:a.action,by:a.by,detail:a.action==='chat-delete'?'':a.detail,at:a.at});}} /* 4.70 (128): نشاط الصلاحيات لا يظهر للعامة */
 latestActivity.sort((a,b)=>b.at-a.at);
 const events=(db.adminEvents||[]).filter(e=>!e.deleted&&e.startsAt<=Date.now()&&e.endsAt>=Date.now()&&eventVisible(e,q.user))
  .map(e=>Object.assign({},e,{participants:undefined,scores:undefined,claims:undefined,actLog:undefined,dailyScores:undefined,claimed:(e.claims||[]).includes(q.user.id),joined:(e.participants||[]).includes(q.user.id),
   points:(e.scores||{})[q.user.id]||0,participantsCount:(e.participants||[]).length,active:!e.paused}));
 r.json({featured,privateRooms,friendsOnline,latestActivity:latestActivity.slice(0,10),events,
  giftRanking:(()=>{const m={};for(const g of db.gifts)if(g.type==='gift'){m[g.fromId]=m[g.fromId]||{userId:g.fromId,name:g.fromName,total:0,count:0};m[g.fromId].total+=g.cost||0;m[g.fromId].count++;}
   return Object.values(m).sort((a,b)=>b.total-a.total).slice(0,10);})()});});
app.get('/api/rooms/search',auth,(q,r)=>{
 const t=clean(q.query.q,60).toLowerCase(),cat=clean(q.query.category,40);
 let list=roomList(q.user).filter(x=>(!x.ownerClosed&&!x.suspended)||x.ownerId===q.user.id||q.user.isAdmin);
 if(t)list=list.filter(x=>x.name.toLowerCase().includes(t)||(x.desc||'').toLowerCase().includes(t)||String(x.ownerId)===t||(x.interests||[]).some(i=>i.toLowerCase().includes(t)));
 if(cat&&cat!=='الكل')list=list.filter(x=>x.category===cat);
 if(q.query.language)list=list.filter(x=>(x.language||'ar')===clean(q.query.language,5));
 if(q.query.interest)list=list.filter(x=>(x.interests||[]).includes(clean(q.query.interest,30)));
 if(q.query.status)list=list.filter(x=>x.status===clean(q.query.status,20));
 if(q.query.active==='1')list=list.filter(x=>x.count>0);
 if(q.query.private==='1')list=list.filter(x=>x.private);
 list=list.slice().sort((a,b)=>((b.ownerVip||0)>=5?(b.ownerVip||0):0)-((a.ownerVip||0)>=5?(a.ownerVip||0):0)||b.count-a.count||(b.activity||0)-(a.activity||0));
 const off=Math.max(0,+q.query.offset||0),lim=Math.min(50,Math.max(1,+q.query.limit||20));
 r.json({rooms:list.slice(off,off+lim),total:list.length});});
app.post('/api/friends/cancel',auth,(q,r)=>{const t=byId(+q.body.id);
 q.user.friendReqOut=(q.user.friendReqOut||[]).filter(x=>x!==+q.body.id);
 if(t)t.friendReqIn=(t.friendReqIn||[]).filter(x=>x!==q.user.id);
 save();r.json({ok:true,requestsOut:q.user.friendReqOut});});
app.post('/api/rooms/owner-close',auth,(q,r)=>{
 const room=rooms.find(x=>x.id===clean(q.body.roomId,40));
 if(!room||room.fixed)return r.status(400).json({error:'الروم غير موجود أو ثابت'});
 if(!canOwner(room,q.user.id))return r.status(403).json({error:'إغلاق/فتح الروم لصاحب الغرفة فقط 🔐'}); /* 4.70 (121) */
 room.ownerClosed=!!q.body.closed;
 const meta=db.rooms.find(x=>x.id===room.id);if(meta)meta.ownerClosed=room.ownerClosed;
 if(room.ownerClosed){io.to(room.id).emit('kicked','أغلق إدارة الروم الروم');
  for(const sid of Object.keys(room.users)){if(room.users[sid]&&(room.users[sid].userId===room.ownerId||room.users[sid].userId===q.user.id))continue;
   const sk=io.sockets.sockets.get(sid);if(sk)leaveRoom(sk);}}
 roomLog(room,room.ownerClosed?'owner-close':'owner-open',q.user.name,'');save();broadcastRooms();
 r.json({ok:true,ownerClosed:room.ownerClosed});});
app.post('/api/rooms/owner-delete',auth,(q,r)=>{
 const i=rooms.findIndex(x=>x.id===clean(q.body.roomId,40)&&!x.fixed);
 if(i<0)return r.status(400).json({error:'الروم غير موجود'});
 const room=rooms[i];
 if(room.ownerId!==q.user.id&&!isOwnerUser(q.user))return r.status(403).json({error:'لصاحب الروم أو مالك التطبيق فقط'});
 io.to(room.id).emit('kicked','حذف صاحب الروم الروم');
 for(const sid of Object.keys(room.users)){const sk=io.sockets.sockets.get(sid);if(sk)leaveRoom(sk);}
 rooms.splice(i,1);db.rooms=db.rooms.filter(x=>x.id!==room.id);
 for(const u of db.users)u.favRooms=(u.favRooms||[]).filter(x=>x!==room.id);
 logAdmin(q.user,'owner-delete-room',room.name);save();broadcastRooms();
 r.json({ok:true});});
app.get('/api/gifts/ranking',auth,(q,r)=>{
 const m={};for(const g of db.gifts)if(g.type==='gift'){
  m[g.fromId]=m[g.fromId]||{userId:g.fromId,name:g.fromName,total:0,count:0};
  m[g.fromId].total+=g.cost||0;m[g.fromId].count++;}
 r.json({ranking:Object.values(m).sort((a,b)=>b.total-a.total).slice(0,20)});});
app.post('/api/admin/package-price',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;
 ensureExt();const id=clean(q.body.id,40);
 if(!PACKAGES.some(p=>p.id===id))return r.status(400).json({error:'باقة غير موجودة'});
 let amount;
 if(q.body.amountUsdCents!==undefined){const c=Number(q.body.amountUsdCents);
  if(!Number.isInteger(c)||c<100||c>2666667)return r.status(400).json({error:'السعر بالدولار: $1 على الأقل — ما انحفظ شي'});
  amount=sarHalalasFromUsdCents(c);}
 else amount=Math.max(100,Math.floor(+q.body.amount||0));
 db.packagePrices[id]=amount;logAdmin(q.user,'package-price',id+' $'+(usdCentsFromSarHalalas(amount)/100));save();
 r.json({ok:true,packages:packagesList()});});
app.post('/api/dms/delete-one',auth,(q,r)=>{
 const m=db.dms.find(x=>String(x.id)===String(q.body.id));
 if(!m||m.groupId)return r.status(404).json({error:'الرسالة غير موجودة'});
 if(m.from!==q.user.id)return r.status(403).json({error:'حذف رسالتك أنت فقط'});
 m.deletedFor=[...new Set([].concat(m.deletedFor||[],[m.from,m.to].filter(Boolean)))];
 m.text='';m.image=null;m.sticker=null;m.audio=null;m.replyTo=null;save();for(const s of io.sockets.sockets.values())if(s.data.userId===m.to)s.emit('dmDeleted',{id:m.id,by:q.user.id});r.json({ok:true});});

app.get('/api/group-invites',auth,(q,r)=>{r.json({invites:pendingGroupInvites482(q.user.id)});}); /* 4.82 (3) */
app.post('/api/group-invites/decide',auth,(q,r)=>{
 const id=clean(q.body.id,60);
 const iv=groupInvites482(null).find(v=>v.id===id&&v.userId===q.user.id&&v.status==='pending');
 const g=iv?(db.groupChats||[]).find(x=>x.id===iv.groupId):null;
 if(!g||!iv)return r.status(404).json({error:'الدعوة غير موجودة أو انتهت'});
 const inviter=byId(iv.from);
 if(q.body.block){iv.status='declined';iv.decidedAt=Date.now();q.user.blocked=q.user.blocked||[];
  if(inviter&&!q.user.blocked.includes(inviter.id))q.user.blocked.push(inviter.id);save();return r.json({ok:true,status:'declined',blocked:true});}
 if(!q.body.accept){iv.status='declined';iv.decidedAt=Date.now();save();return r.json({ok:true,status:'declined'});} /* 4.82 (5) */
 if((g.members||[]).includes(q.user.id)){iv.status='accepted';iv.decidedAt=Date.now();save();return r.json({ok:true,status:'accepted',group:{id:g.id,name:g.name}});}
 if((g.members||[]).length>=50)return r.status(400).json({error:'المجموعة مليانة'});
 if(!inviter||!(g.members||[]).includes(inviter.id)){iv.status='revoked';save();return r.status(403).json({error:'الدعوة لم تعد صالحة'});} /* 4.82 (4): إعادة فحص لحظة القبول */
 if(q.user.suspended)return r.status(403).json({error:'حسابك موقوف'});
 if((g.members||[]).some(mid=>{const m=byId(mid);return m&&((m.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(m.id));}))return r.status(403).json({error:'فيه حظر بينك وبين أحد أعضاء المجموعة'});
 if((g.members||[]).some(mid=>{const m=byId(mid);return m&&agePairBlock482(q.user,m);}))return r.status(403).json({error:'لا يمكن الانضمام: اختلاف الفئة العمرية مع أعضاء المجموعة'}); /* 4.82 (4/10) */
 g.members.push(q.user.id);g.joinedAt479=g.joinedAt479||{};g.joinedAt479[q.user.id]=Date.now(); /* 4.82 (4): لا تاريخ قبل القبول */
 iv.status='accepted';iv.decidedAt=Date.now();
 if(inviter)notify(inviter.id,q.user.name+' قبل دعوتك لمجموعة '+g.name+' ✅','dm');
 save();r.json({ok:true,status:'accepted',group:{id:g.id,name:g.name,members:g.members}});});
app.post('/api/groups/manage',auth,(q,r)=>{
 const g=db.groupChats.find(x=>x.id===clean(q.body.groupId,60));
 if(!g)return r.status(404).json({error:'المجموعة غير موجودة'});
 const action=clean(q.body.action,20);
 if(action==='members'){
  if(!g.members.includes(q.user.id))return r.status(403).json({error:'غير مصرح'});
  return r.json({ok:true,group:{id:g.id,name:g.name,createdBy:g.createdBy,
   members:g.members.map(id=>{const u=byId(id);return u?pub(u):{id,name:'محذوف'};}),
   pendingInvites:groupInvites482(g).filter(iv=>iv.status==='pending').map(iv=>{const u=byId(iv.userId);return{id:iv.id,userId:iv.userId,name:u?u.name:'',from:iv.from,at:iv.at,expiresAt:iv.expiresAt};})}});} /* 4.82 (7) */
 if(action==='leave'){
  g.members=g.members.filter(x=>x!==q.user.id);if(g.joinedAt479)delete g.joinedAt479[q.user.id];
  for(const iv of groupInvites482(g))if(iv.from===q.user.id&&iv.status==='pending')iv.status='revoked'; /* 4.82 (6) */
  if(!g.members.length)db.groupChats=db.groupChats.filter(x=>x.id!==g.id);
  else if(g.createdBy===q.user.id)g.createdBy=g.members[0];
  save();return r.json({ok:true});}
 if(action==='rename'){
  if(g.createdBy!==q.user.id||!g.members.includes(q.user.id))return r.status(403).json({error:'لمنشئ المجموعة العضو فيها فقط'}); /* 4.79: خروج المنشئ ينهي صلاحياته */
  g.name=clean(q.body.name,40)||g.name;save();return r.json({ok:true,group:g});}
 if(action==='add'){ /* 4.82 (2): دعوة بموافقة، لا إضافة فورية */
  if(!g.members.includes(q.user.id))return r.status(403).json({error:'غير مصرح'});
  const t=byId(+q.body.userId);
  if(!t||g.members.includes(t.id))return r.status(400).json({error:'عضو غير صالح'});
  if(t.suspended||!dmAllowed(q.user,t)||g.members.some(mid=>{const m=byId(mid);return m&&(agePairBlock482(t,m)||(m.blocked||[]).includes(t.id)||(t.blocked||[]).includes(m.id));}))
   return r.status(403).json({error:'لا يمكن دعوة هذا المستخدم حاليًا'}); /* 4.82: فحص ضد كل الأعضاء وخطأ موحد لا يكشف السبب */
  if(g.members.length+groupInvites482(g).filter(iv=>iv.status==='pending').length>=50)return r.status(400).json({error:'المجموعة مليانة'});
  if(!acctRate468('ginvite482:'+q.user.id,20,3600000))return r.status(429).json({error:'دعوات كثيرة بسرعة، انتظر شوي'});
  const _iv482=inviteToGroup482(g,q.user,t);
  if(_iv482.error)return r.status(403).json({error:_iv482.error});
  save();return r.json({ok:true,invited:true,alreadyPending:!_iv482.created,members:g.members,invite:{id:_iv482.invite.id,userId:t.id,status:'pending',expiresAt:_iv482.invite.expiresAt}});}
 if(action==='cancel-invite'){ /* 4.82 (6) */
  if(!g.members.includes(q.user.id))return r.status(403).json({error:'غير مصرح'});
  const iv=groupInvites482(g).find(v=>v.id===clean(q.body.inviteId,60)&&v.status==='pending');
  if(!iv)return r.status(404).json({error:'الدعوة غير موجودة'});
  if(iv.from!==q.user.id&&g.createdBy!==q.user.id)return r.status(403).json({error:'إلغاء الدعوة للداعي أو منشئ المجموعة'});
  iv.status='revoked';save();return r.json({ok:true,status:'revoked'});}
 if(action==='remove'){
  if(g.createdBy!==q.user.id||!g.members.includes(q.user.id))return r.status(403).json({error:'لمنشئ المجموعة العضو فيها فقط'}); /* 4.79 */
  const _rm479=+q.body.userId;g.members=g.members.filter(x=>x!==_rm479);if(g.joinedAt479)delete g.joinedAt479[_rm479];
  for(const iv of groupInvites482(g))if(iv.from===_rm479&&iv.status==='pending')iv.status='revoked'; /* 4.82 (6) */
  if(!g.members.length)db.groupChats=db.groupChats.filter(x=>x.id!==g.id);
  else if(g.createdBy===_rm479)g.createdBy=g.members[0]; /* 4.79: إزالة المنشئ لنفسه تنقل الإنشاء */
  save();return r.json({ok:true,members:g.members});}
 if(action==='delete-one'){
  const m=db.dms.find(x=>x.groupId===g.id&&String(x.id)===String(q.body.id));
  if(!m)return r.status(404).json({error:'الرسالة غير موجودة'});
  if(!g.members.includes(q.user.id))return r.status(403).json({error:'غير مصرح'}); /* 4.79: غير العضو لا يحذف ولو كان المنشئ/المؤلف */
  if(m.from!==q.user.id&&g.createdBy!==q.user.id)return r.status(403).json({error:'حذف رسالتك أو لمنشئ المجموعة'});
  m.text='';m.image=null;m.sticker=null;m.audio=null;m.replyTo=null;m.deletedFor=g.members.slice();save();return r.json({ok:true});}
 return r.status(400).json({error:'إجراء غير معروف'});});
app.post('/api/admin-events/claim',auth,(q,r)=>{if(idem(q,r))return;
 ensureExt();const ev=(db.adminEvents||[]).find(e=>e.id===clean(q.body.id,60)&&!e.deleted);
 if(!ev)return r.status(404).json({error:'الفعالية غير موجودة'});
 const now=Date.now();if(ev.paused||!(ev.startsAt<=now&&ev.endsAt>=now))return r.status(400).json({error:'الفعالية غير نشطة'});
 if(!eventVisible(ev,q.user))return r.status(403).json({error:'هذه الفعالية ليست لنطاقك'});
 ev.claims=ev.claims||[];ev.participants=ev.participants||[];ev.scores=ev.scores||{};
 if(ev.claims.includes(q.user.id))return r.status(400).json({error:'استلمت جائزة الفعالية'});
 if(!ev.participants.includes(q.user.id))return r.status(400).json({error:'شارك بالفعالية أول ثم استلم المكافأة'});
 if((ev.requirePoints||0)>0&&(ev.scores[q.user.id]||0)<ev.requirePoints)
  return r.status(400).json({error:'تحتاج '+ev.requirePoints+' نقطة بالفعالية للاستلام، عندك '+(ev.scores[q.user.id]||0)});
 const isDia=ev.rewardCurrency==='diamonds';
 const amount=Math.max(0,Math.min(100000,Math.floor(+ev.rewardAmount||0)));
 ev.claims.push(q.user.id);
 if(isDia)q.user.diamonds=(q.user.diamonds||0)+amount;else q.user.coins=(q.user.coins||0)+amount;
 if(ev.rewardBadge){q.user.badges=q.user.badges||[];if(!q.user.badges.includes(ev.rewardBadge))q.user.badges.push(ev.rewardBadge);
  q.user.badgeLog=q.user.badgeLog||[];q.user.badgeLog.unshift({id:ev.rewardBadge,name:ev.rewardBadge,icon:'🏅',at:now});}
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:q.user.id,kind:'event',title:ev.title,amount,coinsDelta:isDia?0:amount,diamondsDelta:isDia?amount:0,currency:isDia?'diamonds':'coins',coins:q.user.coins||0,diamonds:q.user.diamonds||0,at:now,by:'event'});
 notify(q.user.id,'استلمت جائزة فعالية '+ev.title+': '+amount+(isDia?' ماسة 💎':' كوينز 🪙'),'event');
 save();r.json({ok:true,amount,currency:isDia?'diamonds':'coins',coins:q.user.coins||0,diamonds:q.user.diamonds||0});});
app.post('/api/verify/request',auth,(q,r)=>{
 ensureExt();
 if(q.user.verified||q.user.isAdmin)return r.json({ok:true,already:true});
 if(db.verifyReqs.some(x=>x.userId===q.user.id&&x.status==='pending'))return r.status(400).json({error:'طلبك قيد المراجعة'});
 const req={id:'V-'+Date.now().toString(36),userId:q.user.id,userName:q.user.name,username:q.user.username,
  note:clean(q.body.note,200),status:'pending',at:Date.now()};
 db.verifyReqs.unshift(req);save();r.json({ok:true,request:req});});
app.get('/api/admin/verify-requests',auth,ownerOnly,(q,r)=>{ensureExt();r.json({requests:db.verifyReqs.slice(0,100)});});
app.post('/api/admin/verify-decide',auth,ownerOnly,(q,r)=>{
 ensureExt();const req=db.verifyReqs.find(x=>x.id===clean(q.body.id,40));
 if(!req)return r.status(404).json({error:'الطلب غير موجود'});
 const t=byId(req.userId);req.status=q.body.approve?'approved':'rejected';req.decidedAt=Date.now();
 if(t&&q.body.approve){t.verified=true;notify(t.id,'تم توثيق حسابك ☑️','info');}
 if(t&&!q.body.approve)notify(t.id,'طلب التوثيق ما انقبل هالمرة','info');
 logAdmin(q.user,'verify-'+req.status,req.username);save();r.json({ok:true,request:req});});
app.post('/api/sessions/revoke-one',auth,(q,r)=>{
 if((()=>{const _p=pwGate468(q,q.body.password||q.body.confirmPassword,'revoke-one');if(!_p.ok)return true;
 return q.user.totpEnabled&&!totpGate418(q.user,String(q.body.totp||''),q.ip,'revoke-one').ok;})())return r.status(403).json({error:'إنهاء جلسة يحتاج كلمة السر أو رمز التحقق 🔐',needStepUp:true,needTotp:!!q.user.totpEnabled&&(!!q.body.password||!!q.body.confirmPassword)});
 const prefix=clean(q.body.id,20);let n=0;const dead=[];
 for(const t in db.sessions)if(db.sessions[t]===q.user.id&&t.startsWith(prefix)&&t!==tokHash(q.token)){
  delete db.sessions[t];if(db.sessionMeta)delete db.sessionMeta[t];n++;dead.push(t);}
 if(typeof disconnectSessions417==='function')dead.forEach(h=>disconnectSessions417(q.user.id,null,h));
 if(n&&typeof secLog417==='function')secLog417('sessions-revoke-one',q.user.id,q.user.id,'إنهاء جلسة واحدة من الأمان والخصوصية',q.ip,'warn'); /* 4.69 (117) */
 save();r.json({ok:true,revoked:n});});
app.get('/api/admin/stats-extra',auth,moderatorOrAdmin,(q,r)=>r.json({dbBytes:JSON.stringify(db).length,recentErrors:isOwnerUser(q.user)?(db.errorLog||[]).slice(0,10):[], /* 4.67: تفاصيل الأخطاء للمالك فقط */
 uniqueOnline:new Set([...io.sockets.sockets.values()].map(x=>x.data.userId).filter(Boolean)).size,
 totalMessages:db.dms.length+rooms.reduce((a,x)=>a+(x.chatLog||[]).length,0),
 server:{uptimeSec:Math.floor(process.uptime()),memoryMB:Math.round(process.memoryUsage().rss/1048576),supabase:SUPA_ON?(supaLoaded?'متصل':'تعذر التحميل — الحفظ السحابي موقوف'):'غير مفعّل',version:APP_VERSION},
 messages:db.dms.length,inRooms:rooms.reduce((a,x)=>a+Object.keys(x.users).length,0),
 speakers:rooms.reduce((a,x)=>a+x.seats.filter(Boolean).length,0),
 tickets:(db.tickets||[]).length,openTickets:(db.tickets||[]).filter(t=>t.status!=='مغلقة').length,
 verifyPending:(db.verifyReqs||[]).filter(x=>x.status==='pending').length}));
app.get('/api/rooms/chat-search',auth,(q,r)=>{
 const room=rooms.find(x=>x.id===clean(q.query.roomId,40));
 const t=clean(q.query.q,60).toLowerCase();
 if(!room)return r.status(404).json({error:'الروم غير موجود'});
 if(!Object.values(room.users).some(u=>u.userId===q.user.id)&&room.ownerId!==q.user.id&&!isOwnerUser(q.user))
  return r.status(403).json({error:'ادخل الروم أول'});
 try{pruneRoomChat456(room);}catch(e){}const _hist=(canPerm432(room,q.user.id,'chat')?(room.chatLog||[]):(room.chatLog||[]).slice(-10));r.json({results:_hist.filter(m=>!t||(m.text||'').toLowerCase().includes(t)).slice(-50),scope:canPerm432(room,q.user.id,'chat')?'moderation':'latest10'});});

// ===== Stage 2 (v4.4.0): families, moments/posts, domino + games center =====
// Real server+db features. No gambling, no cash/random paid prizes; game
// points are achievement XP only. All permissions/inputs validated server-side.
function ensureS2(){
 if(!Array.isArray(db.families))db.families=[];
 if(!Array.isArray(db.moments))db.moments=[];
 db.familySeq=db.familySeq||0;db.momentSeq=db.momentSeq||0;
 for(const f of db.families){
  f.members=Array.isArray(f.members)?f.members:[];f.invites=Array.isArray(f.invites)?f.invites:[];
  f.requests=Array.isArray(f.requests)?f.requests:[];f.banned=Array.isArray(f.banned)?f.banned:[];
  f.chat=Array.isArray(f.chat)?f.chat:[];f.msgCount=f.msgCount||f.chat.length;
  f.emoji=f.emoji||'👨‍👩‍👧';f.logo=f.logo||'';f.desc=f.desc||'';f.roomId=f.roomId||null;
 }
 for(const m of db.moments){
  m.likes=Array.isArray(m.likes)?m.likes:[];m.comments=Array.isArray(m.comments)?m.comments:[];
  m.reports=Array.isArray(m.reports)?m.reports:[];m.shares=m.shares||0;
  if(!['public','followers','friends','private'].includes(m.privacy))m.privacy='public';
 }
}
app.use((q,r,n)=>{try{ensureS2();}catch(e){}n();});
const s2clean=(v,n)=>clean(v,n).replace(/[<>\u0000-\u001f\u007f]/g,'');
const s2Rate=new Map();
function s2RateOk(key,max,windowMs){
 const now=Date.now();const arr=(s2Rate.get(key)||[]).filter(x=>now-x<windowMs);
 if(arr.length>=max)return false;arr.push(now);s2Rate.set(key,arr);return true;
}
function s2EmitUser(userId,ev,data){for(const s of io.sockets.sockets.values())if(s.data.userId===userId)s.emit(ev,data);}

/* ---------- Families ---------- */
const FAM_ROLES={leader:'👑 القائد',deputy:'⭐ النائب',mod:'🛡️ مشرف',member:'👤 عضو'};
const famById=id=>db.families.find(f=>f.id===clean(id,40))||null;
const famOfUser=uid=>db.families.find(f=>f.members.some(m=>m.userId===uid))||null;
const famMember=(f,uid)=>f?f.members.find(m=>m.userId===uid)||null:null;
const famRole=(f,uid)=>{const m=famMember(f,uid);return m?m.role:null;};
const famRank=r=>({leader:4,deputy:3,mod:2,member:1}[r]||0);
function famGiftStats(f){
 const joined={};for(const m of f.members)joined[m.userId]=m.joinedAt||0;let count=0,value=0;
 for(const g of (db.gifts||[]))if(g.status!=='reversed'&&(g.type==='gift'||g.type==='support')&&(g.fromId in joined)&&(g.at||0)>=joined[g.fromId]){count++;value+=g.cost||0;}
 return {count,value};
}
function famScore(f){
 const g=famGiftStats(f);
 return Math.round(f.members.length*10+(f.msgCount||0)*2+g.count*5+g.value/10+(f.bonusPoints439||0));
}
function famAchievements(f){
 const g=famGiftStats(f);const n=f.members.length,msgs=f.msgCount||0;
 const defs=[
  ['🌱 بداية العائلة','إنشاء العائلة',true],
  ['👥 عائلة تكبر','5 أعضاء',n>=5],['🏠 بيت عامر','10 أعضاء',n>=10],
  ['🌳 عائلة كبيرة','25 عضو',n>=25],['💬 سوالف ما تخلص','50 رسالة بالدردشة',msgs>=50],
  ['🔥 نشاط ناري','200 رسالة بالدردشة',msgs>=200],
  ['🎁 أهل كرم','10 هدايا من الأعضاء',g.count>=10],['💎 كرم كبير','50 هدية من الأعضاء',g.count>=50],
  ['🎙️ لنا غرفتنا','ربط غرفة صوتية بالعائلة',!!f.roomId]];
 return defs.map(d=>({title:d[0],desc:d[1],unlocked:!!d[2]}));
}
function famPub(f,viewerId){
 const g=famGiftStats(f);const leader=byId(f.leaderId);
 const room=f.roomId?rooms.find(x=>x.id===f.roomId):null;
 return {id:f.id,name:f.name,emoji:f.emoji,logo:f.logo||'',desc:f.desc||'',
  leaderId:f.leaderId,leaderName:leader?leader.name:'',membersCount:f.members.length,cover:f.cover||'',
  myRole:viewerId?famRole(f,viewerId):null,score:famScore(f),level:Math.floor(Math.sqrt(Math.max(0,famScore(f))/500))+1,msgCount:f.msgCount||0,roomIds:f.roomIds||(f.roomId?[f.roomId]:[]),
  gifts:g.count,giftValue:g.value,roomId:f.roomId||null,roomName:room?room.name:null,
  roomCount:room?Object.keys(room.users).length:0,createdAt:f.createdAt,
  achievements:famAchievements(f)};
}
function famDetail(f,viewer){
 const d=famPub(f,viewer.id);const myRole=famRole(f,viewer.id);
 d.members=(f.privacy==='private'&&!myRole&&viewer.id!==db.firstAdminId)?[] /* 4.69 */:f.members.map(m=>{const u=byId(m.userId);return u?{userId:u.id,name:u.name,username:u.username,
  color:u.color,verified:!!u.verified||!!u.isAdmin,vip:vipLevel(u),avatar:avatarOf465(u),avatarEmoji:u.avatarEmoji||'',
  role:m.role,roleLabel:FAM_ROLES[m.role]||m.role,joinedAt:m.joinedAt}:null;}).filter(Boolean)
  .sort((a,b)=>famRank(b.role)-famRank(a.role)||a.joinedAt-b.joinedAt);
 d.invitedMe=f.invites.some(i=>i.userId===viewer.id);
 d.requestedMe=f.requests.some(i=>i.userId===viewer.id);
 d.bannedMe=f.banned.includes(viewer.id);
 if(famRank(myRole)>=2||viewer.isAdmin){
  d.requests=f.requests.map(x=>{const u=byId(x.userId);return u?{userId:u.id,name:u.name,username:u.username,note:x.note||'',at:x.at}:null;}).filter(Boolean);
  d.invites=f.invites.map(x=>{const u=byId(x.userId);return u?{userId:u.id,name:u.name,username:u.username,at:x.at}:null;}).filter(Boolean);
  d.banned=f.banned.map(id=>{const u=byId(id);return u?{userId:u.id,name:u.name}:null;}).filter(Boolean);
 }
 d.permissions={invite:famRank(myRole)>=2,decide:famRank(myRole)>=2,
  edit:famRank(myRole)>=3,room:famRank(myRole)>=3,dissolve:myRole==='leader'};
 return d;
}
function famJoin(f,user,role){
 f.members.push({userId:user.id,role:role||'member',joinedAt:Date.now()});
 if(typeof famAct439==='function')famAct439(f,user,'join','انضم للعائلة');
 f.invites=f.invites.filter(i=>i.userId!==user.id);
 f.requests=f.requests.filter(i=>i.userId!==user.id);
}
function famChatPush(f,user,text){
 const m={id:'fc'+Date.now()+Math.floor(Math.random()*1e6),userId:user.id,name:user.name,text,at:Date.now()};
 f.chat.push(m);f.chat=f.chat.slice(-300);f.msgCount=(f.msgCount||0)+1;
 for(const mem of f.members)s2EmitUser(mem.userId,'familyChat',{familyId:f.id,message:m});
 return m;
}
app.get('/api/families',auth,(q,r)=>{const _fq=clean(q.query.q,40).toLowerCase();
 const list=db.families.filter(f=>(f.privacy!=='private'||f.members.some(m=>m.userId===q.user.id)||isOwnerUser(q.user))&&(!_fq||f.name.toLowerCase().includes(_fq))).map(f=>famPub(f,q.user.id)).sort((a,b)=>b.score-a.score); /* 4.69: العائلة الخاصة للمالك فقط */
 const mine=famOfUser(q.user.id);
 const myInvites=db.families.filter(f=>f.invites.some(i=>i.userId===q.user.id)).map(f=>famPub(f,q.user.id));
 r.json({families:list,ranking:list.slice(0,20),mine:mine?famDetail(mine,q.user):null,myInvites,
  roles:FAM_ROLES});
});
app.post('/api/families/create',auth,(q,r)=>{
 if(famOfUser(q.user.id))return r.status(400).json({error:'أنت أصلًا بعائلة، غادرها أول إذا تبي تنشئ غيرها'});
 const name=s2clean(q.body.name,40);
 if(name.length<3)return r.status(400).json({error:'اكتب اسم عائلة 3 أحرف على الأقل'});
 if(db.families.some(f=>f.name.toLowerCase()===name.toLowerCase()))
  return r.status(400).json({error:'اسم العائلة مستخدم، اختر غيره'});
 const logo=String(q.body.logo||'');
 if(logo&&!(validImg(logo)&&logo.length<300000))
  return r.status(400).json({error:'شعار العائلة صورة غير صالحة أو كبيرة'});
 if(!s2RateOk('famcreate:'+q.user.id,3,3600000))return r.status(429).json({error:'محاولات إنشاء كثيرة، انتظر شوي'});
 const f={id:'fam'+(++db.familySeq)+'-'+Date.now().toString(36),name,
  emoji:s2clean(q.body.emoji,8)||'👨‍👩‍👧',logo,cover:(typeof q.body.cover==='string'&&validImg(q.body.cover))?q.body.cover:'',desc:s2clean(q.body.desc,200),
  privacy:['public','private','invite'].includes(q.body.privacy)?q.body.privacy:'public',leaderId:q.user.id,members:[{userId:q.user.id,role:'leader',joinedAt:Date.now()}],
  invites:[],requests:[],banned:[],chat:[],msgCount:0,roomId:null,createdAt:Date.now()};
 db.families.push(f);famAct439(f,q.user,'create','أنشأ العائلة');save();
 r.json({ok:true,family:famDetail(f,q.user)});
});
app.get('/api/families/:id',auth,(q,r)=>{
 const f=famById(q.params.id);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});if(f.privacy==='private'&&!f.members.some(m=>m.userId===q.user.id)&&!isOwnerUser(q.user))return r.status(403).json({error:'عائلة خاصة'}); /* 4.69 */
 r.json({family:famDetail(f,q.user)});
});
app.post('/api/families/edit',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(famRank(famRole(f,q.user.id))<3)return r.status(403).json({error:'تعديل العائلة للقائد والنائب فقط'});
 if(q.body.name!==undefined){const name=s2clean(q.body.name,40);
  if(name.length<3)return r.status(400).json({error:'الاسم قصير'});
  if(db.families.some(x=>x.id!==f.id&&x.name.toLowerCase()===name.toLowerCase()))
   return r.status(400).json({error:'اسم العائلة مستخدم'});f.name=name;}
 if(q.body.emoji!==undefined)f.emoji=s2clean(q.body.emoji,8)||f.emoji;
 if(q.body.desc!==undefined)f.desc=s2clean(q.body.desc,200);
 if(q.body.logo!==undefined){const logo=String(q.body.logo||'');
  if(logo&&!(validImg(logo)&&logo.length<300000))return r.status(400).json({error:'الشعار غير صالح أو كبير'});
   f.logo=logo;}
 if(q.body.cover!==undefined){const cover=String(q.body.cover||'');
   if(cover&&!validImg(cover))return r.status(400).json({error:'غلاف العائلة غير صالح أو كبير'});
   f.cover=cover;}
 if(q.body.privacy!==undefined){if(!['public','invite','private'].includes(q.body.privacy))return r.status(400).json({error:'خصوصية غير صحيحة'});f.privacy=q.body.privacy;}
 famAct439(f,q.user,'edit','عدّل بيانات/خصوصية العائلة');save();r.json({ok:true,family:famDetail(f,q.user)});
});
app.post('/api/families/invite',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(famRank(famRole(f,q.user.id))<2)return r.status(403).json({error:'الدعوة للقائد والنائب والمشرفين فقط'});
 const t=byId(+q.body.userId);if(!t||t.suspended)return r.status(400).json({error:'المستخدم غير موجود'});
 if(famMember(f,t.id))return r.status(400).json({error:'هو أصلًا عضو بالعائلة'});
 if(famOfUser(t.id))return r.status(400).json({error:'هذا الشخص بعائلة ثانية'});
 if(f.banned.includes(t.id))return r.status(403).json({error:'هذا الشخص محظور من العائلة'});
 if((t.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(t.id))
  return r.status(403).json({error:'لا يمكن الدعوة مع الحظر'});
 if(f.invites.some(i=>i.userId===t.id))return r.status(400).json({error:'الدعوة مرسلة له أصلًا'});
 if(f.members.length>=200)return r.status(400).json({error:'العائلة ممتلئة (200 عضو)'});
 f.invites.push({userId:t.id,by:q.user.id,at:Date.now()});famAct439(f,q.user,'invite','دعا '+t.name);save();
 notify(t.id,q.user.name+' دعاك لعائلة «'+f.name+'» 👨‍👩‍👧','invite');
 s2EmitUser(t.id,'familyInvite',{familyId:f.id,familyName:f.name,from:q.user.name});
 r.json({ok:true,family:famDetail(f,q.user)});
});
app.post('/api/families/invite-respond',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(!f.invites.some(i=>i.userId===q.user.id))return r.status(400).json({error:'ما عندك دعوة لهذه العائلة'});
 f.invites=f.invites.filter(i=>i.userId!==q.user.id);
 if(q.body.accept){
  if(famOfUser(q.user.id))return r.status(400).json({error:'أنت أصلًا بعائلة ثانية'});
  if(f.banned.includes(q.user.id))return r.status(403).json({error:'أنت محظور من هذه العائلة'});
  if(f.members.length>=200)return r.status(400).json({error:'العائلة ممتلئة'});
  famJoin(f,q.user,'member');
  famChatPush(f,q.user,'انضممت للعائلة 👨‍👩‍👧');
  notify(f.leaderId,q.user.name+' قبل دعوة العائلة «'+f.name+'»','info');
 }
 save();r.json({ok:true,joined:!!q.body.accept,family:famDetail(f,q.user)});
});
app.post('/api/families/request',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if((f.privacy==='invite'||f.privacy==='private')&&!f.invites.some(i=>i.userId===q.user.id))return r.status(403).json({error:'هذه العائلة بالدعوة فقط'});
 if(famMember(f,q.user.id))return r.status(400).json({error:'أنت أصلًا عضو بالعائلة'});
 if(famOfUser(q.user.id))return r.status(400).json({error:'أنت أصلًا بعائلة ثانية، غادرها أول'});
 if(f.banned.includes(q.user.id))return r.status(403).json({error:'أنت محظور من هذه العائلة'});
 if(f.requests.some(i=>i.userId===q.user.id))return r.status(400).json({error:'طلبك مرسل أصلًا، انتظر الرد'});
 if(f.invites.some(i=>i.userId===q.user.id))return r.status(400).json({error:'عندك دعوة أصلًا، اقبلها من دعواتك'});
 if(!s2RateOk('famreq:'+q.user.id,10,3600000))return r.status(429).json({error:'طلبات كثيرة، انتظر شوي'});
 f.requests.push({userId:q.user.id,note:s2clean(q.body.note,120),at:Date.now()});save();
 for(const m of f.members)if(famRank(m.role)>=2)
  notify(m.userId,q.user.name+' طلب الانضمام لعائلة «'+f.name+'»','info');
 r.json({ok:true,family:famDetail(f,q.user)});
});
app.post('/api/families/request-decide',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(famRank(famRole(f,q.user.id))<2)return r.status(403).json({error:'قبول الطلبات للقائد والنائب والمشرفين فقط'});
 const t=byId(+q.body.userId);
 if(!f.requests.some(i=>i.userId===+q.body.userId))return r.status(400).json({error:'الطلب غير موجود'});
 f.requests=f.requests.filter(i=>i.userId!==+q.body.userId);
 if(q.body.accept){
  if(!t)return r.status(400).json({error:'المستخدم غير موجود'});
  if(famOfUser(t.id))return r.status(400).json({error:'هذا الشخص صار بعائلة ثانية'});
  if(f.banned.includes(t.id))return r.status(403).json({error:'هذا الشخص محظور من العائلة'});
  if(f.members.length>=200)return r.status(400).json({error:'العائلة ممتلئة'});
  famJoin(f,t,'member');famChatPush(f,t,'انضممت للعائلة 👨‍👩‍👧');
  notify(t.id,'انقبل طلبك بعائلة «'+f.name+'» 🎉','info');
 }else if(t)notify(t.id,'طلبك لعائلة «'+f.name+'» ما انقبل هالمرة','info');
 save();r.json({ok:true,family:famDetail(f,q.user)});
});
app.post('/api/families/role',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 const myRole=famRole(f,q.user.id);const target=famMember(f,+q.body.userId);
 const role=clean(q.body.role,20);
 if(!target)return r.status(400).json({error:'العضو غير موجود بالعائلة'});
 if(target.userId===q.user.id)return r.status(400).json({error:'ما تقدر تغيّر رتبة نفسك'});
 if(!['leader','deputy','mod','member'].includes(role))return r.status(400).json({error:'رتبة غير صحيحة'});
 if(role==='leader'||role==='deputy'){
  if(myRole!=='leader')return r.status(403).json({error:'تعيين القائد/النائب للقائد فقط'});
 }else if(famRank(myRole)<3)return r.status(403).json({error:'الترقية والتخفيض للقائد والنائب فقط'});
 if(famRank(target.role)>=famRank(myRole)&&myRole!=='leader')
  return r.status(403).json({error:'ما تقدر تغيّر رتبة من هو برتبتك أو أعلى'});
 if(role==='leader'){ // leadership transfer
  const me=famMember(f,q.user.id);me.role='deputy';target.role='leader';f.leaderId=target.userId;
  const t=byId(target.userId);if(t)notify(t.id,'صرت قائد عائلة «'+f.name+'» 👑','info');
 }else{target.role=role;famAct439(f,q.user,'role','غيّر رتبة عضو إلى '+role);const t=byId(target.userId);
  if(t)notify(t.id,'صارت رتبتك بعائلة «'+f.name+'»: '+FAM_ROLES[role],'info');}
 save();r.json({ok:true,family:famDetail(f,q.user)});
});
app.post('/api/families/remove',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 const myRole=famRole(f,q.user.id);const target=famMember(f,+q.body.userId);
 if(!target)return r.status(400).json({error:'العضو غير موجود بالعائلة'});
 if(target.userId===q.user.id)return r.status(400).json({error:'استخدم زر المغادرة لنفسك'});
 if(target.role==='leader')return r.status(403).json({error:'ما ينزال القائد'});
 if(famRank(myRole)<2||famRank(target.role)>=famRank(myRole))
  return r.status(403).json({error:'ما عندك صلاحية إزالة هذا العضو'});
 f.members=f.members.filter(m=>m.userId!==target.userId);famAct439(f,q.user,'remove','أزال عضوًا');kickFromFamily462(target.userId,f.id);
 if(q.body.ban&&!f.banned.includes(target.userId))f.banned.push(target.userId);
 const t=byId(target.userId);
 if(t)notify(t.id,'انشلت من عائلة «'+f.name+'»'+(q.body.ban?' وانحظرت منها':''),'info');
 save();r.json({ok:true,family:famDetail(f,q.user)});
});
app.post('/api/families/unban',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(famRank(famRole(f,q.user.id))<3)return r.status(403).json({error:'فك الحظر للقائد والنائب فقط'});
 f.banned=f.banned.filter(id=>id!==+q.body.userId);save();
 r.json({ok:true,family:famDetail(f,q.user)});
});
app.post('/api/families/leave',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 const me=famMember(f,q.user.id);if(!me)return r.status(400).json({error:'أنت مو عضو بهذه العائلة'});
 if(me.role==='leader'&&f.members.length>1)
  return r.status(400).json({error:'أنت القائد: انقل القيادة لعضو أو حلّ العائلة قبل المغادرة'});
 if(me.role==='leader'&&f.members.length===1){famDissolve(f);save();return r.json({ok:true,dissolved:true});}
 f.members=f.members.filter(m=>m.userId!==q.user.id);famAct439(f,q.user,'leave','غادر العائلة');kickFromFamily462(q.user.id,f.id);save();
 notify(f.leaderId,q.user.name+' غادر عائلة «'+f.name+'»','info');
 r.json({ok:true});
});
function kickFromFamily462(userId,familyId){for(const room of rooms){if(room.familyId!==familyId)continue;for(const sid of Object.keys(room.users||{})){if(room.users[sid].userId===userId&&room.ownerId!==userId){const sk=io.sockets.sockets.get(sid);if(sk){sk.emit('kicked','طلعت من غرفة العائلة لأن عضويتك انتهت');leaveRoom(sk);}}}}}
function famDissolve(f){
 for(const rid of (f.roomIds||(f.roomId?[f.roomId]:[]))){const room=rooms.find(x=>x.id===rid);if(room&&room.familyId===f.id){room.familyId=null;room.locked=true;}
  const meta=db.rooms.find(x=>x.id===rid);if(meta&&meta.familyId===f.id){delete meta.familyId;meta.locked=true;}}
 for(const m of f.members)notify(m.userId,'انحلت عائلة «'+f.name+'»','info');
 db.families=db.families.filter(x=>x.id!==f.id);
}
app.post('/api/families/dissolve',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(famRole(f,q.user.id)!=='leader')return r.status(403).json({error:'حل العائلة للقائد فقط'});
 famDissolve(f);save();r.json({ok:true});
});
app.get('/api/families/:id/chat',auth,(q,r)=>{
 const f=famById(q.params.id);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(!famMember(f,q.user.id))return r.status(403).json({error:'دردشة العائلة للأعضاء فقط'});
 r.json({messages:f.chat.slice(-100)});
});
app.post('/api/families/chat',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(!famMember(f,q.user.id))return r.status(403).json({error:'دردشة العائلة للأعضاء فقط'});
 const text=s2clean(q.body.text,500);const _fab=abuseCheck(q.user.id,text);if(_fab)return r.status(400).json({error:_fab});
 const _flb=linkBlock468(q.user,text);if(_flb)return r.status(400).json({error:_flb});
 if(!text)return r.status(400).json({error:'اكتب رسالة'});
 if(!s2RateOk('famchat:'+q.user.id,30,60000))return r.status(429).json({error:'رسائل كثيرة بسرعة، انتظر شوي'});
 const m=famChatPush(f,q.user,text);save();r.json({ok:true,message:m});
});
app.post('/api/families/chat-report',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(!famMember(f,q.user.id))return r.status(403).json({error:'دردشة العائلة للأعضاء فقط'});
 const m=(f.chat||[]).find(x=>x.id===clean(q.body.messageId,60));
 if(!m)return r.status(404).json({error:'الرسالة غير موجودة'});
 if(m.userId===q.user.id)return r.status(400).json({error:'ما تقدر تبلّغ عن رسالتك'});
 if((db.reports||[]).some(x=>!x.done&&x.from===q.user.id&&x.familyMessageId===m.id))
  return r.status(400).json({error:'بلّغت عنها أصلًا، الإدارة بتراجعها'});
 if(!reportRate468(q.user))return r.status(429).json({error:'بلاغات كثيرة، انتظر شوي'});
 db.reports.unshift({id:Date.now()+Math.random(),from:q.user.id,fromName:q.user.name,about:m.userId,
  familyId:f.id,familyMessageId:m.id,roomText:clean(m.text||'',200),category:'إساءة',
  reason:clean(q.body.reason,200)||'رسالة عائلة مسيئة',status:'جديد',done:false,at:Date.now()});
 trimReports468();notifyModerators468('بلاغ جديد عن رسالة عائلة 🚩');save();r.json({ok:true});});
app.post('/api/families/chat-delete',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 const m=f.chat.find(x=>x.id===clean(q.body.messageId,60));
 if(!m)return r.status(404).json({error:'الرسالة غير موجودة'});
 if(m.userId!==q.user.id&&famRank(famRole(f,q.user.id))<2&&!isOwnerUser(q.user)) /* 4.69 */
  return r.status(403).json({error:'حذف الرسالة لصاحبها أو مشرفي العائلة'});
 f.chat=f.chat.filter(x=>x.id!==m.id);if(m.userId!==q.user.id)logAdmin(q.user,'family-chat-delete',f.name);save();
 for(const mem of f.members)s2EmitUser(mem.userId,'familyChatDelete',{familyId:f.id,messageId:m.id});
 r.json({ok:true});
});
app.post('/api/families/room',auth,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(famRank(famRole(f,q.user.id))<3)return r.status(403).json({error:'غرفة العائلة للقائد والنائب فقط'});
 if(q.body.mode==='unlink'){
  if(f.roomId){const room=rooms.find(x=>x.id===f.roomId);if(room){room.familyId=null;room.locked=true;}
   const meta=db.rooms.find(x=>x.id===f.roomId);if(meta){delete meta.familyId;meta.locked=true;}}
  f.roomId=null;save();return r.json({ok:true,family:famDetail(f,q.user)});}
 if(q.body.mode==='link'){
  const room=rooms.find(x=>x.id===clean(q.body.roomId,60));
  if(!room||room.fixed)return r.status(400).json({error:'اختر غرفة موجودة غير ثابتة'});
  if(room.ownerId!==f.leaderId&&room.ownerId!==q.user.id)
   return r.status(403).json({error:'تقدر تربط غرفة يملكها قائد العائلة أو أنت فقط'});
  if(db.families.some(x=>x.id!==f.id&&x.roomId===room.id))
   return r.status(400).json({error:'هذه الغرفة مرتبطة بعائلة ثانية'});
  if(f.roomId&&f.roomId!==room.id){const old=rooms.find(x=>x.id===f.roomId);if(old)old.familyId=null;
   const om=db.rooms.find(x=>x.id===f.roomId);if(om)delete om.familyId;}
  room.familyId=f.id;const meta=db.rooms.find(x=>x.id===room.id);if(meta)meta.familyId=f.id;
  f.roomId=room.id;save();broadcastRooms();
  return r.json({ok:true,family:famDetail(f,q.user)});}
 // create a dedicated family voice room (members only, enforced at join)
 if(f.roomId)return r.status(400).json({error:'عندكم غرفة مرتبطة أصلًا، فك الربط أول'});
 const id='room-'+(++db.roomSeq)+'-'+Date.now().toString(36);
 const meta={id,name:(f.emoji+' عائلة '+f.name).slice(0,40),ownerId:f.leaderId,
  ownerName:(byId(f.leaderId)||{}).name||'',passHash:null,desc:'غرفة عائلة '+f.name,
  category:'عائلي',cover:'',bg:'',seatsCount:12,speakMode:'open',entryMode:'public',
  locked:false,suspended:false,mods:{},lockedSeats:[],visits:0,activity:0,
  createdAt:Date.now(),totalDuration:0,familyId:f.id};
 db.rooms.push(meta);
 rooms.push(Object.assign({},meta,{fixed:false,gameScores:{},seats:Array(12).fill(null),
  users:{},muted:{},requests:[],quiz:null,wordGame:null,ludo:null,chatLog:[],bannedUsers:[],activityLog:[]}));
 f.roomId=id;save();broadcastRooms();
 r.json({ok:true,roomId:id,family:famDetail(f,q.user)});
});
/* admin family management */
app.get('/api/admin/families',auth,admin,(q,r)=>{
 r.json({families:db.families.map(f=>Object.assign(famPub(f,q.user.id),
  {requests:f.requests.length,invites:f.invites.length,banned:f.banned.length,chatCount:f.chat.length}))
  .sort((a,b)=>b.score-a.score)});
});
app.post('/api/admin/families/dissolve',auth,admin,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 logAdmin(q.user,'family-dissolve',f.name);famDissolve(f);save();r.json({ok:true});
});
app.post('/api/admin/families/clear-content',auth,admin,(q,r)=>{
 const f=famById(q.body.familyId);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 f.chat=[];f.logo='';f.desc='';logAdmin(q.user,'family-clear-content',f.name);save();
 r.json({ok:true,family:famPub(f,q.user.id)});
});

/* ---------- Moments / posts ---------- */
const MOMENT_PRIVACY={public:'🌍 الكل',followers:'👥 المتابعون',friends:'🤝 الأصدقاء',private:'🔒 أنا فقط'};
function momentVisible(m,viewer){
 if(!m||!viewer)return false;
 const author=byId(m.userId);if(!author)return false;
 const _isMod=viewer.isAdmin||(db.staffRoles&&db.staffRoles[viewer.id]==='moderator');
 if(m.hidden&&viewer.id!==m.userId&&!_isMod)return false;
 if(m.status==='pending'&&viewer.id!==m.userId&&!_isMod)return false;
 if(m.status==='rejected'&&viewer.id!==m.userId&&!_isMod)return false;
 if(viewer.id===m.userId)return true;
 if(m.privacy==='private')return _isMod&&(m.reports||[]).length>0; /* 4.69: لا قراءة خاصة/أصدقاء بالإدارة */
 if((author.blocked||[]).includes(viewer.id)||(viewer.blocked||[]).includes(author.id))return false;
 if(author.privacy&&(author.privacy.accountPrivate||author.privacy.showProfile===false)
   &&!(author.friends||[]).includes(viewer.id)
   &&!((db.followReqs||[]).some(x=>x.from===viewer.id&&x.to===author.id&&x.status==='accepted')))return false; /* 4.69 (112): إخفاء الملف يخفي اللحظات عن غير الأصدقاء */
 if(m.privacy==='public')return true;
 if(m.privacy==='private')return false;
 if(m.privacy==='followers')return (viewer.following||[]).includes(author.id);
 if(m.privacy==='friends')return (author.friends||[]).includes(viewer.id);
 return false;
}
function momentPub(m,viewer){
 const a=byId(m.userId);const fam=a?famOfUser(a.id):null;
 let orig=null;
 if(m.repostOf){const o=db.moments.find(x=>x.id===m.repostOf);
  if(o&&momentVisible(o,viewer))orig=momentPub(o,viewer);}
 return {id:m.id,userId:m.userId,author:a?{id:a.id,name:a.name,username:a.username,color:a.color,
   verified:!!a.verified||!!a.isAdmin,vip:vipLevel(a),avatar:avatarOf465(a),avatarEmoji:a.avatarEmoji||'',
   family:fam?{id:fam.id,name:fam.name,emoji:fam.emoji}:null}:null,
  text:m.text||'',image:m.image||'',audio:m.audio||'',audioDur:m.audioDur||0,video:m.video||'',videoDur:m.videoDur||0,editedAt:m.editedAt||null,
  privacy:m.privacy,privacyLabel:MOMENT_PRIVACY[m.privacy],hidden:!!m.hidden,status:m.status||'approved',
  likes:m.likes.length,likedByMe:m.likes.includes(viewer.id),
  comments:m.comments.filter(c=>{const cu=byId(c.userId);if(!cu)return false;if(c.userId===viewer.id||viewer.id===db.firstAdminId)return true;
   if((cu.blocked||[]).includes(viewer.id)||(viewer.blocked||[]).includes(cu.id))return false;
   if(cu.privacy&&(cu.privacy.accountPrivate||cu.privacy.showProfile===false)&&!(cu.friends||[]).includes(viewer.id))return false;return true;})
   .map(c=>({id:c.id,userId:c.userId,name:c.name,text:c.text,at:c.at})), /* 4.69 (112): تعليقات المحظور/الخاص لا تظهر */
  shares:m.shares||0,repostOf:m.repostOf||null,original:orig,
  followingAuthor:(viewer.following||[]).includes(m.userId),
  reportedByMe:m.reports.some(x=>x.userId===viewer.id),
  reports:(viewer.id===db.firstAdminId)?m.reports.length:undefined,createdAt:m.createdAt};
}
const momentById=id=>db.moments.find(m=>m.id===clean(id,60))||null;
app.get('/api/moments',auth,(q,r)=>{
 const scope=clean(q.query.scope,20)||'all';
 const limit=Math.min(50,Math.max(1,+q.query.limit||20));
 const offset=Math.max(0,+q.query.offset||0);
 let list=db.moments.filter(m=>momentVisible(m,q.user));
 if(scope==='following')list=list.filter(m=>(q.user.following||[]).includes(m.userId)||m.userId===q.user.id);
 else if(scope==='mine')list=list.filter(m=>m.userId===q.user.id);
 else if(scope==='user')list=list.filter(m=>m.userId===+q.query.userId);
 list=list.slice().sort((a,b)=>b.createdAt-a.createdAt);
 r.json({moments:list.slice(offset,offset+limit).map(m=>momentPub(m,q.user)),
  total:list.length,privacyOptions:MOMENT_PRIVACY});
});
app.get('/api/moments/:id',auth,(q,r)=>{
 const m=momentById(q.params.id);
 if(!m||!momentVisible(m,q.user))return r.status(404).json({error:'المنشور غير موجود أو خاص'});
 r.json({moment:momentPub(m,q.user)});
});
app.post('/api/moments/create',auth,(q,r)=>{
 const text=s2clean(q.body.text,1000);const _mab=abuseCheck(q.user.id,text);if(_mab)return r.status(400).json({error:_mab});
 const image=String(q.body.image||''),audio=String(q.body.audio||''),video=String(q.body.video||'');const videoDur=Math.floor(+q.body.videoDur||0);if(video&&!(validVideo(video)&&video.length<2500000))return r.status(400).json({error:'الفيديو غير صالح أو كبير (حد ~1.8MB)'});if(video&&!(videoDur>=1&&videoDur<=60))return r.status(400).json({error:'مقطع اللحظة حدّه 60 ثانية'});
 const audioDur=Math.floor(+q.body.audioDur||0);
 if(image&&!(validImg(image)&&image.length<700000))
  return r.status(400).json({error:'الصورة غير صالحة أو كبيرة، جرّب أصغر'});
 if(audio&&!(validAudio(audio)&&audio.length<900000))
  return r.status(400).json({error:'اللحظة الصوتية غير صالحة أو كبيرة'});
 if(audio&&!(audioDur>=1&&audioDur<=60))
  return r.status(400).json({error:'اللحظة الصوتية حدها 60 ثانية'});
 if([image,audio,video].filter(Boolean).length>1)return r.status(400).json({error:'اختر صورة أو صوت أو فيديو، واحد فقط'});
 if(!text&&!image&&!audio&&!video)return r.status(400).json({error:'اكتب شي أو أضف صورة/صوت/فيديو'});
 if(!s2RateOk('moment:'+q.user.id,6,600000))
  return r.status(429).json({error:'منشورات كثيرة بسرعة (حد 6 كل 10 دقائق)، انتظر شوي'});
 const privacy=['public','followers','friends','private'].includes(q.body.privacy)?q.body.privacy:'public';
 const m={id:'mom'+(++db.momentSeq)+'-'+Date.now().toString(36),userId:q.user.id,text,
  image,audio,audioDur:audio?audioDur:0,video,videoDur:video?videoDur:0,privacy,likes:[],comments:[],shares:0,
  repostOf:null,hidden:false,reports:[],createdAt:Date.now(),status:(db.appSettings&&db.appSettings.momentsReview)?'pending':'approved'};
 db.moments.unshift(m);db.moments=db.moments.slice(0,2000);save();
 r.json({ok:true,moment:momentPub(m,q.user)});
});
app.post('/api/moments/like',auth,(q,r)=>{
 const m=momentById(q.body.id);
 if(!m||!momentVisible(m,q.user))return r.status(404).json({error:'المنشور غير موجود أو خاص'});
 const i=m.likes.indexOf(q.user.id);
 if(i>=0)m.likes.splice(i,1);
 else{m.likes.push(q.user.id);
  if(m.userId!==q.user.id)notify(m.userId,q.user.name+' أعجب بمنشورك ❤️','info');}
 save();r.json({ok:true,likes:m.likes.length,likedByMe:i<0});
});
app.post('/api/moments/comment',auth,(q,r)=>{
 const m=momentById(q.body.id);
 if(!m||!momentVisible(m,q.user))return r.status(404).json({error:'المنشور غير موجود أو خاص'});
 const _author=byId(m.userId);
 if(_author&&m.userId!==q.user.id&&typeof privacyModeAllowed418==='function'
  &&!privacyModeAllowed418(q.user,_author,(_author.privacy&&_author.privacy.commentFrom)||'all'))
  return r.status(403).json({error:'هذا الشخص ما يستقبل تعليقات منك'});
 const text=s2clean(q.body.text,300);const _cab=abuseCheck(q.user.id,text);if(_cab)return r.status(400).json({error:_cab});
 if(!text)return r.status(400).json({error:'اكتب تعليق'});
 if(!s2RateOk('momcomment:'+q.user.id,20,60000))return r.status(429).json({error:'تعليقات كثيرة بسرعة، انتظر شوي'});
 const c={id:'mc'+Date.now()+Math.floor(Math.random()*1e6),userId:q.user.id,name:q.user.name,text,at:Date.now()};
 m.comments.push(c);m.comments=m.comments.slice(-200);save();
 if(m.userId!==q.user.id)notify(m.userId,q.user.name+' علّق على منشورك 💬','info');
 if(typeof mentionNotify418==='function')mentionNotify418(q.user,text,'تعليق لحظة');
 r.json({ok:true,comment:c,comments:m.comments.length});
});
app.post('/api/moments/comment-delete',auth,(q,r)=>{
 const m=momentById(q.body.id);if(!m)return r.status(404).json({error:'المنشور غير موجود'});
 const c=m.comments.find(x=>x.id===clean(q.body.commentId,60));
 if(!c)return r.status(404).json({error:'التعليق غير موجود'});
 if(c.userId===db.firstAdminId&&c.userId!==q.user.id)return r.status(403).json({error:'تعليق مالك التطبيق محمي'});
 if(c.userId!==q.user.id&&m.userId!==q.user.id&&!q.user.isAdmin&&!(db.staffRoles&&db.staffRoles[q.user.id]==='moderator'))
  return r.status(403).json({error:'حذف التعليق لصاحبه أو صاحب المنشور أو الإدارة'});
 m.comments=m.comments.filter(x=>x.id!==c.id);if(c.userId!==q.user.id&&(q.user.isAdmin||(db.staffRoles&&db.staffRoles[q.user.id]==='moderator')))logAdmin(q.user,'moment-comment-delete',String(m.id)); /* 4.76 (6) */save();r.json({ok:true});
});
app.post('/api/moments/share',auth,(q,r)=>{
 const m=momentById(q.body.id);
 if(!m||!momentVisible(m,q.user))return r.status(404).json({error:'المنشور غير موجود أو خاص'});
 const mode=clean(q.body.mode,20);
 if(mode==='repost'){
  if(m.privacy==='private')return r.status(403).json({error:'منشور خاص ما ينشارك'});
  if(db.moments.some(x=>x.userId===q.user.id&&x.repostOf===m.id))
   return r.status(400).json({error:'شاركته أصلًا'});
  if(!s2RateOk('moment:'+q.user.id,6,600000))return r.status(429).json({error:'منشورات كثيرة بسرعة، انتظر شوي'});
  const rp={id:'mom'+(++db.momentSeq)+'-'+Date.now().toString(36),userId:q.user.id,
   text:s2clean(q.body.text,300),image:'',audio:'',audioDur:0,privacy:m.privacy,
   likes:[],comments:[],shares:0,repostOf:m.id,hidden:false,reports:[],createdAt:Date.now(),status:(db.appSettings&&db.appSettings.momentsReview)?'pending':'approved'};
  db.moments.unshift(rp);m.shares=(m.shares||0)+1;save();
  if(m.userId!==q.user.id)notify(m.userId,q.user.name+' شارك منشورك 🔁','info');
  return r.json({ok:true,moment:momentPub(rp,q.user),shares:m.shares});
 }
 if(mode==='friend'){
  const t=byId(+q.body.toUserId);
  if(!t||t.id===q.user.id)return r.status(400).json({error:'اختر صديق'});
  if(!momentVisible(m,t))return r.status(403).json({error:'هذا الصديق ما يقدر يشوف المنشور حسب خصوصيته'});
  if(!acctRate468('share:'+q.user.id,10,60000))return r.status(429).json({error:'مشاركات كثيرة بسرعة، انتظر شوي'});
  const deny=typeof dmDenyReason==='function'?dmDenyReason(q.user,t):null;
  if(deny)return r.status(403).json({error:(typeof DM_DENY_TEXT!=='undefined'&&DM_DENY_TEXT[deny])||'ما تقدر تراسل هذا الشخص'});
  const a=byId(m.userId);
  const text='🌟 منشور من '+(a?a.name:'')+': '+(m.text||(m.image?'📷 صورة':'🎤 لحظة صوتية')).slice(0,200)
   +' — افتحه من اللحظات (/?moment='+m.id+')';
  const rec={id:'m'+Date.now()+Math.floor(Math.random()*1e6),from:q.user.id,fromName:q.user.name,
   to:t.id,text,sticker:null,replyTo:null,image:null,at:Date.now(),readBy:[q.user.id],deliveredAt:null};
  db.dms.push(rec);trimDms();m.shares=(m.shares||0)+1;save();
  s2EmitUser(t.id,'dm',{from:'',fromUserId:q.user.id,name:q.user.name,vip:vipLevel(q.user),
   text,image:null,sticker:null,replyTo:null,id:rec.id,at:rec.at});
  notify(t.id,q.user.name+' أرسل لك منشور 🌟','dm');
  return r.json({ok:true,shares:m.shares});
 }
 return r.status(400).json({error:'طريقة مشاركة غير صحيحة'});
});
app.post('/api/moments/report',auth,(q,r)=>{
 const m=momentById(q.body.id);
 if(!m||!momentVisible(m,q.user))return r.status(404).json({error:'المنشور غير موجود أو خاص'});
 if(m.userId===q.user.id)return r.status(400).json({error:'ما تقدر تبلّغ عن منشورك، احذفه إذا تبي'});
 if(m.reports.some(x=>x.userId===q.user.id))return r.status(400).json({error:'بلّغت عنه أصلًا، الإدارة بتراجعه'});
 if(!reportRate468(q.user))return r.status(429).json({error:'بلاغات كثيرة، انتظر شوي'});
 const reason=s2clean(q.body.reason,200)||'محتوى مخالف';
 m.reports.push({userId:q.user.id,reason,at:Date.now()});
 db.reports.unshift({id:Date.now()+Math.random(),from:q.user.id,fromName:q.user.name,
  about:m.userId,momentId:m.id,reason:'منشور لحظات: '+reason,at:Date.now(),done:false});
 trimReports468();
 notifyModerators468('بلاغ جديد عن منشور 🚩');
 if(m.reports.length>=3&&!m.hidden){m.hidden=true;notify(m.userId,'أُخفي منشورك مؤقتًا بعد بلاغات متعددة ⚠️ الإدارة بتراجعه','info');}
 save();
 r.json({ok:true});
});
app.post('/api/moments/delete',auth,(q,r)=>{
 const m=momentById(q.body.id);if(!m)return r.status(404).json({error:'المنشور غير موجود'});
 if(m.userId===db.firstAdminId&&m.userId!==q.user.id)return r.status(403).json({error:'منشور مالك التطبيق محمي'});
 if(m.userId!==q.user.id&&!isOwnerUser(q.user))
  return r.status(403).json({error:'حذف المنشور لصاحبه أو مالك التطبيق — الإدارة تخفيه من الإشراف'}); /* 4.69 */
 db.moments=db.moments.filter(x=>x.id!==m.id&&x.repostOf!==m.id);if(m.userId!==q.user.id)logAdmin(q.user,'moment-delete','منشور '+m.userId);save();
 r.json({ok:true});
});
app.get('/api/admin/moments',auth,moderationOnly441,(q,r)=>{
 const list=db.moments.filter(m=>isOwnerUser(q.user)||m.status==='pending'||m.hidden||(m.reports||[]).length>0).slice().sort((a,b)=>((b.status==='pending')-(a.status==='pending'))||(b.reports.length-a.reports.length)||(b.createdAt-a.createdAt)); /* 4.69: قائمة إشراف لا تصفح خاص */
 r.json({moments:list.slice(0,100).map(m=>Object.assign(momentPub(m,q.user),
  {reportList:m.reports.map(x=>{const u=byId(x.userId);return {by:u?u.name:x.userId,reason:x.reason,at:x.at};})}))});
});
app.post('/api/admin/moments/moderate',auth,moderationOnly441,(q,r)=>{
 const m=momentById(q.body.id);if(!m)return r.status(404).json({error:'المنشور غير موجود'});
 if(m.userId===db.firstAdminId&&m.userId!==q.user.id)return r.status(403).json({error:'منشور مالك التطبيق محمي'});
 if(m.userId===q.user.id&&!isOwnerUser(q.user))return r.status(403).json({error:'ما تقدر تشرف على منشورك بنفسك'}); /* 4.69 */
 const _ma469=byId(m.userId);if(_ma469&&_ma469.isAdmin&&!isOwnerUser(q.user))return r.status(403).json({error:'منشور إدارة لا يشرف عليه إلا مالك التطبيق'});
 const action=clean(q.body.action,20);
 if(action==='delete'&&!isOwnerUser(q.user))return r.status(403).json({error:'الحذف النهائي للمالك — اخفِ المنشور بدلًا منه'});
 if(action==='hide')m.hidden=true;
 else if(action==='approve'){m.status='approved';m.hidden=false;}
 else if(action==='reject'){m.status='rejected';m.hidden=true;}
 else if(action==='show'){m.hidden=false;m.reports=[];m.status='approved';}
 else if(action==='delete')db.moments=db.moments.filter(x=>x.id!==m.id&&x.repostOf!==m.id);
 else return r.status(400).json({error:'إجراء غير صحيح'});
 logAdmin(q.user,'moment-'+action,m.id);save();
 if(action!=='delete'&&m.userId!==q.user.id)
  notify(m.userId,action==='hide'?'أخفت الإدارة منشورك باللحظات ⚠️ راجع قواعد النشر':action==='reject'?'رُفض منشورك باللحظات بعد المراجعة ⚠️':action==='approve'?'تم اعتماد منشورك باللحظات ✅':'رجع منشورك يظهر باللحظات','info');
 r.json({ok:true});
});

/* ---------- Domino (in-room, server-authoritative) + games center ---------- */
function dominoTiles(){const t=[];for(let a=0;a<=6;a++)for(let b=a;b<=6;b++)t.push([a,b]);return t;}
function dominoPlayable(hand,ends){
 if(!ends)return hand.slice();
 return hand.filter(t=>t[0]===ends[0]||t[1]===ends[0]||t[0]===ends[1]||t[1]===ends[1]);
}
function dominoPubFor(room,socket){
 const g=room.domino;if(!g)return null;
 const meIdx=g.players.findIndex(pl=>pl.socketId===socket.id||(socket.data.userId&&pl.userId===socket.data.userId));
 return {phase:g.phase,creatorSocketId:g.creatorSocketId,creatorUserId:g.creatorUserId,
  turn:g.turn,ends:g.ends,board:g.board,boneyard:g.boneyard.length,
  winner:g.winner||null,lastEvent:g.lastEvent||'',myIdx:meIdx,
  myHand:meIdx>=0?g.players[meIdx].hand:[],
  playable:(meIdx>=0&&g.phase==='playing'&&g.turn===meIdx)?dominoPlayable(g.players[meIdx].hand,g.ends):[],
  players:g.players.map((pl,i)=>({idx:i,userId:pl.userId,name:pl.name,
   tiles:pl.hand.length,pips:pl.hand.reduce((a,t)=>a+t[0]+t[1],0),
   connected:pl.connected!==false,out:!!pl.out}))};
}
function dominoEmit(room){
 for(const s of io.sockets.sockets.values())
  if(s.data.roomId===room.id)s.emit('domino',dominoPubFor(room,s));
}
function dominoChat(room,text){io.to(room.id).emit('chat',{name:'🁢 دومينو',text});}
function dominoNext(room){
 const g=room.domino;const n=g.players.length;
 for(let k=0;k<n;k++){g.turn=(g.turn+1)%n;if(!g.players[g.turn].out)return;}
}
function dominoFinish(room,winner,reason){
 const g=room.domino;g.phase='finished';
 const pips=g.players.map(pl=>pl.hand.reduce((a,t)=>a+t[0]+t[1],0));
 g.winner={idx:g.players.indexOf(winner),name:winner.name,reason:reason||''};
 g.lastEvent='🏆 فاز '+winner.name+' بالدومينو'+(reason?' ('+reason+')':'');
 const _wd463=String(reason||'').includes('انسحاب');
 if(winner.userId&&!_wd463){const u=byId(winner.userId);
  if(u){u.points=(u.points||0)+40;addXp(u,40);}}
 for(const pl of g.players)if(!_wd463&&pl!==winner&&pl.userId&&!pl.out){
  const u=byId(pl.userId);if(u)addXp(u,5);}
 room.gameScores=room.gameScores||{};
 room.gameScores[winner.userId||winner.name]=(room.gameScores[winner.userId||winner.name]||0)+40;
 room.activity=(room.activity||0)+5;
 db.matchResults=db.matchResults||[];
 db.matchResults.unshift({id:'match'+Date.now(),game:'domino',roomId:room.id,roomName:room.name,
  winner:winner.name,winnerId:winner.userId||null,players:g.players.map(x=>x.name),
  pips,at:Date.now()});
 db.matchResults=db.matchResults.slice(0,500);save();
 dominoChat(room,g.lastEvent+(_wd463?' (بدون مكافأة انسحاب)':' +40 نقطة إنجاز 🎉'));dominoEmit(room);sync(room);
}
function dominoLeaveScan(socket){
 for(const room of rooms){
  const g=room.domino;if(!g)continue;
  const i=g.players.findIndex(pl=>pl.socketId===socket.id);
  if(i<0)continue;
  if(g.phase==='lobby'){
   g.players.splice(i,1);
   if(!g.players.length)room.domino=null;
   else if(g.creatorSocketId===socket.id){g.creatorSocketId=g.players[0].socketId;g.creatorUserId=g.players[0].userId;}
   dominoEmit(room);continue;
  }
  if(g.phase==='finished')continue;
  const pl=g.players[i];pl.out=true;pl.connected=false;
  g.lastEvent=pl.name+' انسحب من الدومينو';
  const alive=g.players.filter(x=>!x.out);
  if(alive.length===1){dominoFinish(room,alive[0],'انسحاب الباقين');continue;}
  if(g.turn===i){g.passStreak=0;dominoNext(room);}
  dominoChat(room,g.lastEvent);dominoEmit(room);
 }
}
io.on('connection',s=>{
 s.on('dominoCreate',()=>{
  const room=findRoom(s);if(!room||!room.users[s.id])return;
  if(!gameEnabled('domino'))return s.emit('roomError','الدومينو موقوف من الإدارة مؤقتًا');
  if(!s.data.userId)return s.emit('roomError','سجل دخولك عشان تلعب دومينو 🁢');
  if(room.domino&&room.domino.phase!=='finished')
   return s.emit('roomError','في لعبة دومينو شغالة بالغرفة 🁢');
  room.domino={phase:'lobby',creatorSocketId:s.id,creatorUserId:s.data.userId,turn:0,
   board:[],ends:null,boneyard:[],winner:null,passStreak:0,lastEvent:s.data.name+' فتح طاولة دومينو',
   players:[{socketId:s.id,userId:s.data.userId,name:s.data.name,hand:[],connected:true,out:false}]};
  dominoChat(room,'🁢 '+s.data.name+' فتح طاولة دومينو — اضغط «العب دومينو» للانضمام');
  dominoEmit(room);
 });
 s.on('dominoJoin',()=>{
  const room=findRoom(s);if(!room||!room.users[s.id]||!room.domino)return;
  if(!gameEnabled('domino'))return s.emit('roomError','الدومينو موقوف من الإدارة مؤقتًا');
  const g=room.domino;
  if(!s.data.userId)return s.emit('roomError','سجل دخولك عشان تلعب دومينو 🁢');
  if(g.phase!=='lobby')return s.emit('roomError','اللعبة بدت أصلًا، تفرج أو انتظر الجولة الجاية');
  if(g.players.some(pl=>pl.socketId===s.id||pl.userId===s.data.userId))
   return s.emit('roomError','أنت أصلًا باللعبة 🁢');
  if(g.players.length>=4)return s.emit('roomError','الطاولة مليانة (4 لاعبين)');
  g.players.push({socketId:s.id,userId:s.data.userId,name:s.data.name,hand:[],connected:true,out:false});
  g.lastEvent=s.data.name+' انضم للدومينو ('+g.players.length+'/4)';
  dominoEmit(room);
 });
 s.on('dominoStart',()=>{
  const room=findRoom(s);if(!room||!room.domino)return;
  const g=room.domino;
  const isCreator=g.creatorSocketId===s.id||(s.data.userId&&g.creatorUserId===s.data.userId);
  if(!isCreator&&!canPerm432(room,s.data.userId,'seats')) /* 4.70 (122) */
   return s.emit('roomError','بدء اللعبة لصاحب الطاولة أو إدارة الروم');
  if(g.phase==='playing')return s.emit('roomError','اللعبة شغالة أصلًا');
  if(g.players.length<2)return s.emit('roomError','الدومينو يحتاج لاعبين على الأقل 🁢');
  const deck=dominoTiles();
  for(let i=deck.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[deck[i],deck[j]]=[deck[j],deck[i]];}
  g.players.forEach(pl=>{pl.hand=deck.splice(0,7);pl.out=false;pl.connected=true;});
  g.boneyard=deck;g.board=[];g.ends=null;g.winner=null;g.passStreak=0;g.phase='playing';
  // highest double starts (else highest tile)
  let start=0,best=-1;
  g.players.forEach((pl,i)=>{for(const t of pl.hand){
   const v=t[0]===t[1]?100+t[0]:t[0]+t[1];
   if(v>best){best=v;start=i;}}});
  g.turn=start;
  g.lastEvent='بدأت لعبة الدومينو 🁢 دور '+g.players[start].name;
  room.activity=(room.activity||0)+3;
  dominoChat(room,g.lastEvent+' — اللاعبون: '+g.players.map(pl=>pl.name).join('، '));
  dominoEmit(room);
 });
 s.on('dominoPlay',(p)=>{
  const room=findRoom(s);if(!room||!room.domino)return;
  const g=room.domino;
  if(g.phase!=='playing')return s.emit('roomError','اللعبة ما بدت بعد 🁢');
  const pl=g.players[g.turn];
  if(!pl||pl.socketId!==s.id)return s.emit('roomError','مو دورك الحين 🁢');
  const tile=p&&Array.isArray(p.tile)?p.tile:null;
  const side=p&&p.side==='right'?'right':'left';
  if(!tile||tile.length!==2||!tile.every(x=>Number.isInteger(x)&&x>=0&&x<=6))
   return s.emit('roomError','قطعة غير صحيحة');
  const hi=pl.hand.findIndex(t=>(t[0]===tile[0]&&t[1]===tile[1])||(t[0]===tile[1]&&t[1]===tile[0]));
  if(hi<0)return s.emit('roomError','هذه القطعة مو بيدك');
  const t=pl.hand[hi];
  if(!g.ends){g.board.push(t);g.ends=[t[0],t[1]];}
  else if(side==='left'){
   if(t[1]===g.ends[0]){g.board.unshift(t);g.ends[0]=t[0];}
   else if(t[0]===g.ends[0]){g.board.unshift([t[1],t[0]]);g.ends[0]=t[1];}
   else return s.emit('roomError','هذه القطعة ما تركب على الطرف الأيسر ('+g.ends[0]+')');
  }else{
   if(t[0]===g.ends[1]){g.board.push(t);g.ends[1]=t[1];}
   else if(t[1]===g.ends[1]){g.board.push([t[1],t[0]]);g.ends[1]=t[0];}
   else return s.emit('roomError','هذه القطعة ما تركب على الطرف الأيمن ('+g.ends[1]+')');
  }
  pl.hand.splice(hi,1);g.passStreak=0;
  g.lastEvent=pl.name+' لعب ['+t[0]+'|'+t[1]+'] وبقي عنده '+pl.hand.length+' قطعة';
  if(pl.hand.length===0){dominoFinish(room,pl,'خلّص قطعه كلها');return;}
  dominoNext(room);
  g.lastEvent+=' — الدور على '+g.players[g.turn].name;
  dominoEmit(room);
 });
 s.on('dominoDraw',()=>{
  const room=findRoom(s);if(!room||!room.domino)return;
  const g=room.domino;
  if(g.phase!=='playing')return s.emit('roomError','اللعبة ما بدت بعد 🁢');
  const pl=g.players[g.turn];
  if(!pl||pl.socketId!==s.id)return s.emit('roomError','مو دورك الحين 🁢');
  if(dominoPlayable(pl.hand,g.ends).length)
   return s.emit('roomError','عندك قطعة تركب، العبها بدل السحب');
  if(!g.boneyard.length)return s.emit('roomError','ما بقي قطع للسحب، مرّر دورك');
  pl.hand.push(g.boneyard.pop());
  g.lastEvent=pl.name+' سحب قطعة من الأرض ('+g.boneyard.length+' باقي)';
  dominoEmit(room);
 });
 s.on('dominoPass',()=>{
  const room=findRoom(s);if(!room||!room.domino)return;
  const g=room.domino;
  if(g.phase!=='playing')return s.emit('roomError','اللعبة ما بدت بعد 🁢');
  const pl=g.players[g.turn];
  if(!pl||pl.socketId!==s.id)return s.emit('roomError','مو دورك الحين 🁢');
  if(dominoPlayable(pl.hand,g.ends).length)
   return s.emit('roomError','عندك قطعة تركب، ما تقدر تمرر');
  if(g.boneyard.length)return s.emit('roomError','اسحب من الأرض أول قبل التمرير');
  g.passStreak=(g.passStreak||0)+1;
  g.lastEvent=pl.name+' مرّر دوره';
  const alive=g.players.filter(x=>!x.out);
  if(g.passStreak>=alive.length){
   const sorted=alive.slice().sort((a,b)=>{
    const pa=a.hand.reduce((x,t)=>x+t[0]+t[1],0),pb=b.hand.reduce((x,t)=>x+t[0]+t[1],0);
    return pa-pb||a.hand.length-b.hand.length;});
   dominoFinish(room,sorted[0],'انقفلت اللعبة وأقل نقاط عنده');
   return;
  }
  dominoNext(room);
  g.lastEvent+=' — الدور على '+g.players[g.turn].name;
  dominoEmit(room);
 });
 s.on('dominoEnd',()=>{
  const room=findRoom(s);if(!room||!room.domino)return;
  const g=room.domino;
  const isPlayer=g.players.some(pl=>pl.socketId===s.id);
  const isCreator=g.creatorSocketId===s.id||(s.data.userId&&g.creatorUserId===s.data.userId);
  if(!isCreator&&!canPerm432(room,s.data.userId,'seats')&&!(isPlayer&&g.phase==='finished')) /* 4.70 (122) */
   return s.emit('roomError','إنهاء الطاولة لصاحبها أو إدارة الروم');
  room.domino=null;dominoChat(room,'انتهت طاولة الدومينو 🁢');
  for(const x of io.sockets.sockets.values())if(x.data.roomId===room.id)x.emit('domino',null);
 });
 s.on('dominoState',(ack)=>{
  const room=findRoom(s);const _in462=!!(room&&room.users[s.id]);
  if(typeof ack==='function')ack({ok:_in462,domino:_in462?dominoPubFor(room,s):null});
 });
 s.on('dominoInvite',({userId}={})=>{
  const room=findRoom(s);if(!room||!room.users[s.id]||!s.data.userId||!userId)return;
  const t=byId(+userId);if(!t)return;
  if((t.blocked||[]).includes(s.data.userId)||((byId(s.data.userId)||{}).blocked||[]).includes(t.id))return;
  if(typeof privacyModeAllowed418==='function'&&!privacyModeAllowed418(byId(s.data.userId),t,(t.privacy&&t.privacy.roomInviteFrom)||'all'))return;
  if(!acctRate468('invite:'+s.data.userId,10,60000))return;notify(t.id,s.data.name+' دعاك تلعب دومينو بغرفة '+room.name+' 🁢','invite');
  s2EmitUser(t.id,'dominoInvite',{from:s.data.name,roomId:room.id,roomName:room.name});
 });
 s.on('leave',()=>dominoLeaveScan(s));
 s.on('disconnect',()=>dominoLeaveScan(s));
});
app.get('/api/games/center',auth,(q,r)=>{
 const results=(db.matchResults||[]).slice();
 const wins={};
 for(const m of results){
  const key=m.winnerId||('name:'+(m.winner||m.winnerName||''));
  if(!key||key==='name:')continue;
  if(!wins[key])wins[key]={userId:m.winnerId||null,name:m.winner||m.winnerName||'',wins:0,byGame:{}};
  wins[key].wins++;wins[key].byGame[m.game]=(wins[key].byGame[m.game]||0)+1;
 }
 const leaderboard=Object.values(wins).sort((a,b)=>b.wins-a.wins).slice(0,20);
 const mine=results.filter(m=>m.winnerId===q.user.id);
 r.json({
  games:[
   {id:'ludo',icon:'🎲',name:'لودو',desc:'اللودو الأصلي داخل الغرفة، 2-4 لاعبين',where:'room'},
   {id:'domino',icon:'🁢',name:'دومينو',desc:'دومينو حقيقي داخل الغرفة، 2-4 لاعبين، سحب وتمرير',where:'room'},
   {id:'quiz',icon:'🎮',name:'لعبة أسئلة',desc:'سؤال سريع بالغرفة، الصح +10 نقاط',where:'room'},
   {id:'word',icon:'🔤',name:'تخمين كلمة',desc:'خمّن الكلمة من التلميح، الصح +15 نقطة',where:'room'}].map(g=>Object.assign(g,{enabled:gameEnabled(g.id)})),
  leaderboard,
  recent:results.filter(m=>{const rm=rooms.find(x=>x.id===m.roomId);return (rm&&!rm.passHash&&!rm.familyId)||(rm&&rm.ownerId===q.user.id)||(m.playerIds||[]).includes(q.user.id);}).slice(0,30).map(m=>({game:m.game,roomName:m.roomName||'',
   winner:m.winner||m.winnerName||'',players:m.players||[],at:m.at})),
  myWins:mine.length,myMatches:results.filter(m=>m.winnerId===q.user.id||(m.players||[]).includes(q.user.name)).slice(0,30),
  myByGame:mine.reduce((a,m)=>{a[m.game]=(a[m.game]||0)+1;return a;},{}),
  points:q.user.points||0,xp:q.user.xp||0});
});


// ===== Stage 3 (v4.5.0): pinned messages, mic queue, seat invites, room presence,
// quick reactions + DM effects, unified notification types =====
const NOTIF_TYPES_V45=['roomJoin','roomLeave','friendRoom','dm','follow','friend','invite','gift','vip','grant','event','announce','security','payment','support','badge','level','info'];
const QUICK_REACTS_V45=['❤️','⭐','😂','👏','🔥','😍','🥳','👍','🌹','💎','🎉','😎'];
function ensureV45(){
 if(!db.roomPinned||typeof db.roomPinned!=='object'||Array.isArray(db.roomPinned))db.roomPinned={};
 for(const u of db.users){
  if(!u.notifPrefs||typeof u.notifPrefs!=='object')u.notifPrefs={};
  for(const k of NOTIF_TYPES_V45)if(u.notifPrefs[k]===undefined)u.notifPrefs[k]=true;
  if(!u.privacy||typeof u.privacy!=='object')u.privacy={};
  if(u.privacy.showRoomPresence===undefined)u.privacy.showRoomPresence=true;
 }
 for(const r of rooms){
  if(r.pinned===undefined){
   const meta=db.rooms.find(x=>x.id===r.id);
   r.pinned=db.roomPinned[r.id]||(meta&&meta.pinned)||null;
   if(r.pinned&&roomChatExpired456(r.pinned)){r.pinned=null;delete db.roomPinned[r.id];if(meta)meta.pinned=null;}
  }
  if(!Array.isArray(r.requests))r.requests=[];
 }
}
const _ensureExtV45=ensureExt;
ensureExt=function(force){_ensureExtV45(force);try{ensureV45();}catch(e){console.error('ensureV45',e&&e.message);}};
ensureV45();
function pinnedPub(r){return r&&r.pinned?Object.assign({},r.pinned):null;}
function savePinned(r){
 ensureV45();
 if(r.pinned)db.roomPinned[r.id]=r.pinned;else delete db.roomPinned[r.id];
 const meta=db.rooms.find(x=>x.id===r.id);if(meta)meta.pinned=r.pinned||null;
 save();
}
function emitPinned(r){io.to(r.id).emit('pinnedMsg',{roomId:r.id,pinned:pinnedPub(r)});}
function queuePub(r){
 return (r.requests||[]).map((x,i)=>{
  const u=x.userId?byId(x.userId):null;
  return {socketId:x.socketId,userId:x.userId||null,name:x.name,vip:x.vip||0,
   avatar:avatarOf465(u),avatarEmoji:u?(u.avatarEmoji||''):'' ,
   position:i+1,at:x.at||null};
 });
}
function emitMicQueue(r){
 const q=queuePub(r);
 for(const sid of Object.keys(r.users||{})){
  const sk=io.sockets.sockets.get(sid);if(!sk)continue;
  const mgr=canPerm432(r,sk.data.userId,'mic');
  const mine=q.findIndex(x=>x.socketId===sid);
   sk.emit('micQueue',{roomId:r.id,queue:q,myPosition:mine>=0?mine+1:0,isManager:!!mgr});
 }
}
function enrichQueue(r){
 const seen=new Set();let changed=false;
 r.requests=(r.requests||[]).filter(x=>{
  if(!x||!r.users[x.socketId]||r.users[x.socketId].seat!==null){changed=true;return false;}
  const key=x.userId?('u'+x.userId):('s'+x.socketId);
  if(seen.has(key)){changed=true;return false;}
  seen.add(key);
  if(!x.at){x.at=Date.now();changed=true;}
  return true;
 });
 return changed;
}
// --- room presence (join/leave), reconnect grace, friend distinction, privacy ---
const _presenceGrace=new Map(); // userKey+roomId -> {timer, at}
const _lastPresence=new Map();
function presenceActor(s,r){
 const u=s.data.userId?byId(s.data.userId):null;
 const ru=r.users[s.id]||{};
 return {userId:s.data.userId||null,name:s.data.name,color:s.data.color,vip:s.data.vip||0,
  avatar:u?avatarOf465(u):'',avatarEmoji:u?(u.avatarEmoji||''):(ru.avatarEmoji||''),
  verified:u?!!u.verified:false,hostBadge:u?!!u.hostBadge:false,
  frame:u?(u.frame||'none'):(ru.frame||'none'),frameCss:u&&typeof frameCssOf==='function'?frameCssOf(u):(ru.frameCss||''),
  entrance:(u&&typeof entranceOf==='function')?entranceOf(u):null,
  entranceOff:u?!!u.entranceOff:false,
  effect:(u&&typeof roomEffectOf==='function')?roomEffectOf(u):null,
  isNew:!!(u&&u.created&&Date.now()-u.created<7*86400000)};
}
function emitPresence(r,actor,kind){
 if(!r||!actor)return;
 const au=actor.userId?byId(actor.userId):null;
 if(au&&au.privacy&&au.privacy.showRoomPresence===false)return; // actor privacy
 const now=Date.now();
 for(const sid of Object.keys(r.users||{})){
  const sk=io.sockets.sockets.get(sid);if(!sk)continue;
  if(actor.userId&&sk.data.userId===actor.userId)continue;
  const ru=sk.data.userId?byId(sk.data.userId):null;
  const isFriend=!!(au&&ru&&(((ru.friends||[]).includes(au.id))||((au.friends||[]).includes(ru.id))));
  if(ru&&ru.notifPrefs){
   if(kind==='join'&&ru.notifPrefs.roomJoin===false)continue;
   if(kind==='leave'&&ru.notifPrefs.roomLeave===false)continue;
   if(isFriend&&ru.notifPrefs.friendRoom===false)continue;
  }
  if(ru&&au&&((ru.blocked||[]).includes(au.id)||(au.blocked||[]).includes(ru.id)))continue;
  sk.emit('roomPresence',Object.assign({},actor,{kind,roomId:r.id,roomName:r.name,isFriend,at:now,
   text:(kind==='join'?'👋 ':'👋 ')+actor.name+(kind==='join'?' دخل الغرفة':' غادر الغرفة')}));
 }
 // persistent friend notification (join/leave of a friend's room), deduped 60s — public rooms only (4.60)
 if(au&&!r.passHash&&!r.familyId&&!r.locked&&!r.ownerClosed&&!r.suspended&&(!r.entryMode||r.entryMode==='public')){
  for(const fid of (au.friends||[])){
   const key=fid+':'+actor.userId+':'+r.id+':'+kind;
   if(now-(_lastPresence.get(key)||0)<60000)continue;
   _lastPresence.set(key,now);
   notify(fid,(kind==='join'?'👋 صديقك ':'👋 صديقك ')+actor.name+(kind==='join'?' دخل غرفة ':' غادر غرفة ')+r.name,'friendRoom');
  }
 }
}
io.on('connection',s=>{
 const _on=s.on.bind(s);
 s.on=(ev,fn)=>_on(ev,(...a)=>{try{const r=fn(...a);if(r&&r.catch)r.catch(e=>console.error('socket',ev,e&&e.message));}catch(e){console.error('socket',ev,e&&e.message);}});
 // join: pinned + queue snapshot; presence unless duplicate/reconnect-grace
 s.on('join',(p,ack)=>{
  const r=rooms.find(x=>x.id===(p&&p.roomId));
  if(!r||!r.users[s.id])return;
  s.emit('pinnedMsg',{roomId:r.id,pinned:pinnedPub(r)});
  enrichQueue(r);emitMicQueue(r);
  const key=(s.data.userId?('u'+s.data.userId):('s'+s.id))+':'+r.id;
  const grace=_presenceGrace.get(key);
  const reconnect=!!grace;
  if(grace){clearTimeout(grace.timer);_presenceGrace.delete(key);}
  const dup=s.data._v45Room===r.id&&s.data._v45Present;
  s.data._v45Room=r.id;s.data._v45Present=true;s.data._v45Actor=presenceActor(s,r);
  if(!dup&&!reconnect)emitPresence(r,s.data._v45Actor,'join');
 });
 function handleLeave(explicit){
  const roomId=s.data._v45Room;if(!roomId||!s.data._v45Present)return;
  const r=rooms.find(x=>x.id===roomId);
  const actor=s.data._v45Actor||presenceActor(s,r||{users:{}});
  s.data._v45Present=false;s.data._v45Room=null;
  if(!r)return;
  enrichQueue(r);emitMicQueue(r);
  const key=(actor.userId?('u'+actor.userId):('s'+s.id))+':'+r.id;
  if(explicit){emitPresence(r,actor,'leave');return;}
  // disconnect: wait 4s for reconnect before announcing leave
  const old=_presenceGrace.get(key);if(old)clearTimeout(old.timer);
  const timer=setTimeout(()=>{_presenceGrace.delete(key);emitPresence(r,actor,'leave');},4000);
  if(timer.unref)timer.unref();
  _presenceGrace.set(key,{timer,at:Date.now()});
 }
 s.on('leave',()=>handleLeave(true));
 s.on('disconnect',()=>handleLeave(false));
 // --- pinned message ---
 s.on('pinMessage',({id}={},ack)=>{
  const r=findRoom(s);
  const done=o=>{if(typeof ack==='function')ack(o);};
  if(!r||!r.users[s.id])return done({ok:false,error:'مو بالغرفة'});
  if(!canPerm432(r,s.data.userId,'chat')){s.emit('roomError','تثبيت الرسائل لصاحب الروم أو مشرف منحه صاحب الروم صلاحية الشات 📌');return done({ok:false,error:'ما عندك صلاحية الشات'});}
  try{pruneRoomChat456(r);}catch(e){}const m=(r.chatLog||[]).find(x=>x.id===clean(id,60));
  if(!m)return done({ok:false,error:'الرسالة غير موجودة'});
  r.pinned={id:m.id,name:m.name,userId:m.userId||null,text:clean(m.text,500),sticker:m.sticker||null,
   at:m.at||Date.now(),pinnedBy:s.data.name,pinnedById:s.data.userId||null,pinnedAt:Date.now()};
  savePinned(r);emitPinned(r);
  if(typeof roomLog==='function')roomLog(r,'pin',s.data.name,'رسالة مثبّتة');
  done({ok:true,pinned:pinnedPub(r)});
 });
 s.on('unpinMessage',(p,ack)=>{
  const cb=typeof p==='function'?p:ack;
  const r=findRoom(s);
  const done=o=>{if(typeof cb==='function')cb(o);};
  if(!r||!r.users[s.id])return done({ok:false,error:'مو بالغرفة'});
  if(!canPerm432(r,s.data.userId,'chat')){s.emit('roomError','إلغاء التثبيت لصاحب الروم أو مشرف منحه صاحب الروم صلاحية الشات 📌');return done({ok:false,error:'ما عندك صلاحية الشات'});}
  r.pinned=null;savePinned(r);emitPinned(r);
  if(typeof roomLog==='function')roomLog(r,'unpin',s.data.name,'');
  done({ok:true,pinned:null});
 });
 s.on('chatDelete',p=>{
  const id=(p&&typeof p==='object')?p.id:p;
  const r=findRoom(s);if(!r||!r.users[s.id])return;
  if(r.pinned&&r.pinned.id===id&&!(r.chatLog||[]).some(x=>x.id===id)){
   if(!canPerm432(r,s.data.userId,'chat')&&r.pinned.userId!==s.data.userId)return; /* 4.70 (124) */
   r.pinned=null;savePinned(r);emitPinned(r);
  }
 });
 // --- mic queue: enrich existing request/raise/decision + cancel/move ---
 function afterQueue(ack){
  const r=findRoom(s);if(!r)return;
  enrichQueue(r);emitMicQueue(r);
  if(typeof ack==='function'){
   const q=queuePub(r);const mine=q.findIndex(x=>x.socketId===s.id);
   ack({ok:true,queue:q,myPosition:mine>=0?mine+1:0});
  }
 }
 s.on('micRequest',(p,ack)=>afterQueue(typeof p==='function'?p:ack));
 s.on('raiseHand',()=>{const r=findRoom(s);if(r){enrichQueue(r);emitMicQueue(r);}});
 s.on('micCancel',(p,ack)=>{
  const cb=typeof p==='function'?p:ack;
  const r=findRoom(s);if(!r)return cb&&cb({ok:false,error:'مو بالغرفة'});
  const before=r.requests.length;
  r.requests=r.requests.filter(x=>x.socketId!==s.id);
  if(r.users[s.id])r.users[s.id].hand=false;
  sync(r);emitMicQueue(r);
  if(cb)cb({ok:true,removed:before!==r.requests.length,queue:queuePub(r),myPosition:0});
 });
 s.on('micMove',({socketId,dir,toIndex}={},ack)=>{
  const r=findRoom(s);
  const done=o=>{if(typeof ack==='function')ack(o);};
  if(!r||!canPerm432(r,s.data.userId,'micReq')){s.emit('roomError','ترتيب قائمة المايك لصاحب الروم أو مشرف منحه صاحب الروم صلاحية المايك');return done({ok:false,error:'ما عندك صلاحية المايك'});}
  enrichQueue(r);
  const i=r.requests.findIndex(x=>x.socketId===socketId);
  if(i<0)return done({ok:false,error:'الطلب غير موجود'});
  let j=i;
  if(Number.isInteger(toIndex))j=Math.max(0,Math.min(r.requests.length-1,toIndex));
  else if(dir==='up'||dir===-1)j=Math.max(0,i-1);
  else if(dir==='down'||dir===1)j=Math.min(r.requests.length-1,i+1);
  else if(dir==='top')j=0;
  const [it]=r.requests.splice(i,1);r.requests.splice(j,0,it);
  sync(r);emitMicQueue(r);
  done({ok:true,queue:queuePub(r)});
 });
 s.on('micDecision',({socketId,accept}={})=>{
  const r=findRoom(s);if(!r)return;
  // existing handler already ran: if accepted but no free seat, restore to queue front
  if(accept&&canPerm432(r,s.data.userId,'micReq')&&r.users[socketId]&&r.users[socketId].seat===null
     &&!r.requests.some(x=>x.socketId===socketId)){
   const tu=r.users[socketId];
   r.requests.unshift({socketId,name:tu.name,userId:tu.userId,vip:tu.vip||0,at:Date.now()});
   s.emit('roomError','ما فيه مقعد فارغ الحين — رجع الطلب لأول القائمة ✋');
   sync(r);
  }
  enrichQueue(r);emitMicQueue(r);
 });
 // --- seat invite / raise / lower ---
 s.on('seatInvite',({socketId,userId,seat}={},ack)=>{
  const r=findRoom(s);
  const done=o=>{if(typeof ack==='function')ack(o);};
  if(!r||!canPerm432(r,s.data.userId,'seatMove')){s.emit('roomError','دعوة عضو لمقعد لصاحب الروم أو مشرف منحه صاحب الروم صلاحية المقاعد');return done({ok:false,error:'ما عندك صلاحية المقاعد'});}
  let tid=socketId;
  if(!tid&&userId){const e=Object.entries(r.users).find(([,u])=>u.userId===+userId);tid=e&&e[0];}
  const tu=tid&&r.users[tid];
  if(!tu)return done({ok:false,error:'العضو مو بالغرفة'});if(!tu.userId)return done({ok:false,error:'الضيف ما يصعد على مقعد، يسجل دخوله أول'});
  if(tu.seat!==null)return done({ok:false,error:'العضو على مقعد أصلًا'});
  const now=Date.now();
  s.data._seatInviteAt=s.data._seatInviteAt||{};
  if(now-(s.data._seatInviteAt[tid]||0)<15000)return done({ok:false,error:'دعوته قبل شوي، انتظر'});
  s.data._seatInviteAt[tid]=now;
  const inv={roomId:r.id,roomName:r.name,fromSocketId:s.id,fromUserId:s.data.userId||null,
   fromName:s.data.name,seat:Number.isInteger(seat)?seat:null,at:now,expiresAt:now+60000};
  const tsk=io.sockets.sockets.get(tid);
  if(tsk){tsk.data._seatInvite=inv;tsk.emit('seatInvite',inv);}
  if(tu.userId)notify(tu.userId,s.data.name+' دعاك تصعد على مقعد بغرفة '+r.name+' 🎙️','invite');
  done({ok:true});
 });
 s.on('seatInviteRespond',({accept}={},ack)=>{
  const r=findRoom(s);
  const done=o=>{if(typeof ack==='function')ack(o);};
  const inv=s.data._seatInvite;
  if(!r||!inv||inv.roomId!==r.id)return done({ok:false,error:'لا دعوة مقعد حالية'});
  if(Date.now()>inv.expiresAt){s.data._seatInvite=null;return done({ok:false,error:'انتهت دعوة المقعد'});}
  s.data._seatInvite=null;
  const from=io.sockets.sockets.get(inv.fromSocketId);
  if(!accept){
   if(from)from.emit('seatInviteDeclined',{name:s.data.name,roomId:r.id});
   return done({ok:true,accepted:false});
  }
  const u=r.users[s.id];if(!u||!u.userId)return done({ok:false,error:'سجل دخولك عشان تصعد على مقعد'});if(inv.fromUserId&&inv.fromUserId!==r.ownerId&&inv.fromUserId!==db.firstAdminId&&!canPerm432(r,inv.fromUserId,'seatMove'))return done({ok:false,error:'انتهت صلاحية الداعي'});
  if(u.seat!==null)return done({ok:true,accepted:true,seat:u.seat});
  let seat=(Number.isInteger(inv.seat)&&r.seats[inv.seat]===null&&!(r.lockedSeats||[]).includes(inv.seat))?inv.seat:-1;
  if(seat<0)seat=r.seats.findIndex((x,i)=>x===null&&!(r.lockedSeats||[]).includes(i));
  if(seat<0){s.emit('roomError','ما فيه مقعد فارغ الحين 🎙️');return done({ok:false,error:'لا مقعد فارغ'});}
  r.seats[seat]=s.id;u.seat=seat;u.approved=true;u.hand=false;u.selfMuted=true;u.speaking=false;if(typeof applyMicState418==='function')applyMicState418(r,s);
  r.requests=r.requests.filter(x=>x.socketId!==s.id);
  io.to(r.id).emit('seatSound',{kind:'up',name:s.data.name});
  s.emit('micGranted',seat);sync(r);emitMicQueue(r);
  done({ok:true,accepted:true,seat});
 });
 s.on('seatRaise',({socketId,seat}={},ack)=>{
  const r=findRoom(s);
  const done=o=>{if(typeof ack==='function')ack(o);};
  if(!r||!canPerm432(r,s.data.userId,'seatMove')){s.emit('roomError','رفع الأعضاء للمقاعد لصاحب الروم أو مشرف منحه صاحب الروم صلاحية المقاعد');return done({ok:false,error:'ما عندك صلاحية المقاعد'});}
  const u=r.users[socketId];if(!u)return done({ok:false,error:'العضو مو بالغرفة'});
  if(socketId!==s.id&&typeof micRank418==='function'&&micRank418(r,u.userId)>=micRank418(r,s.data.userId))return done({ok:false,error:'ما ترفع صاحب صلاحية أعلى أو مساوية غصبًا'});
   if(!u.userId)return done({ok:false,error:'الضيف ما يصعد على مقعد، يسجل دخوله أول'});
  if(u.seat!==null)return done({ok:false,error:'العضو على مقعد أصلًا'});
  if(r.speakMode==='request'&&!u.approved&&!canPerm432(r,s.data.userId,'micReq'))return done({ok:false,error:'الروم بوضع طلب المايك — رفع عضو يحتاج صلاحية قبول طلبات المايك من صاحب الروم 🎙️'}); /* 4.78 */
   if(Number.isInteger(seat)&&(r.lockedSeats||[]).includes(seat))return done({ok:false,error:'هذا المقعد مقفل 🔒'});
  let to=(Number.isInteger(seat)&&r.seats[seat]===null&&!(r.lockedSeats||[]).includes(seat))?seat:-1;
  if(to<0)to=r.seats.findIndex((x,i)=>x===null&&!(r.lockedSeats||[]).includes(i));
  if(to<0)return done({ok:false,error:'لا مقعد فارغ'});
  r.seats[to]=socketId;u.seat=to;u.approved=true;u.hand=false;u.selfMuted=true;u.speaking=false;{const _ts=io.sockets.sockets.get(socketId);if(_ts&&typeof applyMicState418==='function')applyMicState418(r,_ts);}
  r.requests=r.requests.filter(x=>x.socketId!==socketId);
  io.to(socketId).emit('micGranted',to);
  io.to(r.id).emit('seatSound',{kind:'up',name:u.name});
  sync(r);emitMicQueue(r);
  done({ok:true,seat:to});
 });
 s.on('seatLower',(socketId,ack)=>{
  const cb=typeof ack==='function'?ack:null;
  const r=findRoom(s);
  const done=o=>{if(cb)cb(o);};
  if(!r||!canPerm432(r,s.data.userId,'seats')){s.emit('roomError','إنزال الأعضاء من المقاعد لصاحب الروم أو مشرف منحه صاحب الروم صلاحية المقاعد');return done({ok:false,error:'ما عندك صلاحية المقاعد'});}
  const u=r.users[socketId];if(!u||u.seat===null)return done({ok:false,error:'العضو مو على مقعد'});
  const trole=roomRole(r,u.userId);
  if(trole==='owner')return done({ok:false,error:'لا يمكن إنزال مالك الغرفة'});
  if(['manager','admin'].includes(trole)&&!canOwner(r,s.data.userId))return done({ok:false,error:'إنزال المدير لمالك الغرفة'});
  if(typeof micRank418==='function'&&micRank418(r,u.userId)>=micRank418(r,s.data.userId)&&socketId!==s.id)
   return done({ok:false,error:'ما تقدر تنزّل صاحب صلاحية أعلى أو مساوية'});
  r.seats[u.seat]=null;u.seat=null;u.approved=false;u.speaking=false;u.selfMuted=true;if(u.cameraOn){u.cameraOn=false;io.to(socketId).emit('cameraForceOff',{byName:s.data.name,reason:'seat-lower'});}
  io.to(socketId).emit('micDenied');
  io.to(r.id).emit('seatSound',{kind:'down',name:u.name});
  sync(r);emitMicQueue(r);
  done({ok:true});
 });
const EMOJI452=["😀", "😂", "😍", "🥳", "😎", "🤩", "😘", "🥰", "😋", "🤪", "😜", "🙃", "😇", "🤠", "🥸", "😴", "🤔", "🫡", "🤗", "🫣", "😅", "🤣", "😊", "😌", "😏", "😬", "🙄", "😭", "🥺", "😱", "😁", "😆", "😄", "😃", "🙂", "😉", "😙", "😚", "☺️", "😛", "😝", "🤑", "🤨", "🧐", "😑", "😐", "😶", "🫥", "😮", "😯", "😲", "🥱", "😪", "🤤", "😷", "🤒", "🤕", "🥵", "🥶", "🤯", "🥴", "😵", "🤢", "🤮", "🥹", "😈", "👻", "💀", "👽", "🤖", "🎃", "😺", "😸", "😻", "🙀", "😿", "🙈", "🙉", "🙊", "❤️", "🧡", "💛", "💚", "💙", "💜", "🖤", "🤍", "🤎", "💔", "❣️", "💕", "💞", "💓", "💗", "💖", "💘", "💝", "💟", "♥️", "🫶", "💋", "💌", "💐", "🌹", "🌸", "🌺", "🌻", "🌼", "🌷", "👋", "🤚", "🖐️", "✋", "🖖", "👌", "🤌", "🤏", "✌️", "🤞", "🤟", "🤘", "🤙", "👈", "👉", "👆", "👇", "👍", "👎", "✊", "👊", "👏", "🙌", "👐", "🤲", "🙏", "💪", "🫰", "🤝", "✍️", "🦊", "🐰", "🐱", "🐶", "🦁", "🐯", "🐼", "🐨", "🐸", "🐵", "🦄", "🐴", "🦋", "🐝", "🐢", "🐠", "🦉", "🐧", "🦩", "🐺", "🦝", "🐷", "🐮", "🐥", "🦆", "🐙", "🦀", "🐳", "🦒", "🦓", "🎉", "🎊", "🎁", "🏆", "👑", "💎", "🪙", "🔥", "⭐", "🌟", "✨", "💯", "💢", "💥", "💫", "🎙️", "🎤", "🎧", "☕", "🍰", "🍫", "🍓", "🍎", "🍀", "🎈", "🪩", "🎂", "🍾", "🥂", "🎆"];
 // --- quick reactions + DM effect ---
 // --- 4.55.0: إيموجيات اللوح الجديد — تظهر فوق مقعد المرسل عند الجميع ---
 s.on('emoji452',(e,ack)=>{
  const cb=typeof ack==='function'?ack:null;
  const r=findRoom(s);const x=clean(e&&typeof e==='object'?e.emoji:e,8);
  if(!r||!r.users[s.id])return cb&&cb({ok:false,error:'مو بالغرفة'});
  if(!EMOJI452.includes(x))return cb&&cb({ok:false,error:'إيموجي غير معروف'});
  const now=Date.now();
  s.data.reactTimes=(s.data.reactTimes||[]).filter(t=>now-t<10000);
  if(s.data.reactTimes.length>=8){s.emit('roomError','هدّي الإيموجيات شوي 😅');return cb&&cb({ok:false,error:'rate'});}
  s.data.reactTimes.push(now);
  io.to(r.id).emit('react',{name:s.data.name,userId:s.data.userId,socketId:s.id,emoji:x,seat:(r.users[s.id].seat==null?null:r.users[s.id].seat),at:now});
  if(cb)cb({ok:true});
 });
 s.on('quickReact',(e,ack)=>{
  const cb=typeof ack==='function'?ack:null;
  const r=findRoom(s);const x=clean(e&&typeof e==='object'?e.emoji:e,8);
  if(!r||!r.users[s.id])return cb&&cb({ok:false,error:'مو بالغرفة'});
  if(!QUICK_REACTS_V45.includes(x))return cb&&cb({ok:false,error:'تفاعل غير معروف'});
  const now=Date.now();
  s.data.reactTimes=(s.data.reactTimes||[]).filter(t=>now-t<10000);
  if(s.data.reactTimes.length>=5){s.emit('roomError','هدّي التفاعلات شوي 😅');return cb&&cb({ok:false,error:'rate'});}
  s.data.reactTimes.push(now);
  io.to(r.id).emit('react',{name:s.data.name,userId:s.data.userId,socketId:s.id,emoji:x,seat:(r.users[s.id]&&r.users[s.id].seat!=null?r.users[s.id].seat:null),at:now});
  if(cb)cb({ok:true});
 });
 s.on('dmEffect',({toUserId,emoji}={},ack)=>{
  const cb=typeof ack==='function'?ack:null;
  const done=o=>{if(cb)cb(o);};
  if(!s.data.userId)return done({ok:false,error:'سجل دخولك أول'});
  const x=clean(emoji,8);
  if(!QUICK_REACTS_V45.includes(x))return done({ok:false,error:'مؤثر غير معروف'});
  const target=byId(+toUserId);if(!target)return done({ok:false,error:'مستخدم غير موجود'});
  const senderU=byId(s.data.userId);
  const deny=typeof dmDenyReason==='function'?dmDenyReason(senderU,target):null;
  if(deny)return done({ok:false,reason:deny,error:(typeof DM_DENY_TEXT!=='undefined'&&DM_DENY_TEXT[deny])||'ما تقدر تراسل هذا الشخص'});
  const now=Date.now();
  s.data.dmEffectTimes=(s.data.dmEffectTimes||[]).filter(t=>now-t<10000);
  if(s.data.dmEffectTimes.length>=5)return done({ok:false,error:'rate'});
  s.data.dmEffectTimes.push(now);
  let online=false;if((target.mutedChats||[]).includes('u'+s.data.userId))return done({ok:true,delivered:false,muted:true}); /* 4.79: الكتم يوقف المؤثرات */
  for(const sk of io.sockets.sockets.values())if(sk.data.userId===target.id){
   sk.emit('dmEffect',{fromUserId:s.data.userId,name:s.data.name,emoji:x,at:now});online=true;}
  done({ok:true,delivered:online});
 });
});
app.get('/api/notif-types',auth,(q,r)=>{
 ensureV45();
 r.json({types:NOTIF_TYPES_V45,prefs:q.user.notifPrefs||{},
  unread:(q.user.notifs||[]).filter(n=>!n.read).length});
});
app.post('/api/notif-prefs',auth,(q,r)=>{
 ensureV45();
 const prefs=(q.body&&q.body.notifPrefs)||{};
 for(const k of NOTIF_TYPES_V45)if(prefs[k]!==undefined)q.user.notifPrefs[k]=!!prefs[k];
 if(q.body&&q.body.hideMsgPreview!==undefined){q.user.privacy=q.user.privacy||{};q.user.privacy.hideMsgPreview=!!q.body.hideMsgPreview;} /* 4.67 */
 if(q.body&&q.body.showRoomPresence!==undefined){
  q.user.privacy=q.user.privacy||{};
  q.user.privacy.showRoomPresence=!!q.body.showRoomPresence;
 }
 save();
 r.json({ok:true,prefs:q.user.notifPrefs,privacy:q.user.privacy,user:pub(q.user,true)});
});


// ===== Stage 4.6.0 audit fixes (23 Dec 2026) =====
function ensureV46(){
 ensureExt();ensureS2();
 db.gameSettings=(db.gameSettings&&typeof db.gameSettings==='object')?db.gameSettings:{};
 for(const g of ['ludo','domino','quiz','word'])if(db.gameSettings[g]===undefined)db.gameSettings[g]=true;
 db.appSettings=db.appSettings||{};
 if(db.appSettings.momentsReview===undefined)db.appSettings.momentsReview=false;
 if(!Array.isArray(db.appSettings.bannedWords))db.appSettings.bannedWords=[];
 db.fixedRooms=(db.fixedRooms&&typeof db.fixedRooms==='object')?db.fixedRooms:{};
 db.loginFails=(db.loginFails&&typeof db.loginFails==='object')?db.loginFails:{};
 for(const ev of (db.adminEvents||[])){ // one-time legacy reward migration to structured fields
  if(ev.rewardAmount===undefined){const num=parseInt(String(ev.reward||'').replace(/[^0-9]/g,''),10);
   ev.rewardCurrency=/ماس|diamond/i.test(ev.reward||'')?'diamonds':'coins';
   ev.rewardAmount=isNaN(num)?0:Math.min(100000,num);}
  ev.scope=ev.scope||'public';ev.participants=ev.participants||[];ev.scores=ev.scores||{};}
 for(const u of db.users){u.privacy=u.privacy||{};if(u.privacy.showOnline===undefined)u.privacy.showOnline=true;
  u.interests=Array.isArray(u.interests)?u.interests:[];u.notifPrefs=u.notifPrefs||{};
  if(u.notifPrefs.info===undefined)u.notifPrefs.info=true;}
}
app.use((q,r,n)=>{try{ensureV46();}catch(e){}n();});
ensureV46();
app.get('/api/blocked',auth,(q,r)=>{
 const online=new Set();for(const sk of io.sockets.sockets.values())if(sk.data.userId)online.add(sk.data.userId);
 r.json({blocked:(q.user.blocked||[]).map(id=>byId(id)).filter(Boolean)
  .map(u=>({id:u.id,name:u.name,username:u.username,color:u.color,avatar:'',vip:vipLevel(u),online:false}))});}); /* 4.69 (112/114): قائمة المحظورين بلا نبذة/اتصال */
app.get('/api/my-grants',auth,(q,r)=>r.json({grants:(db.grantLog||[]).filter(g=>g.toId===q.user.id).slice(0,100)}));
app.get('/api/matches/mine',auth,(q,r)=>r.json({matches:(db.matchResults||[])
 .filter(m=>m.winnerId===q.user.id||(m.playerIds||[]).includes(q.user.id)||(m.players||[]).includes(q.user.name)).slice(0,50)}));
/* --- Moyasar webhook / refund / settle / expire --- */
function revokeOrderVip(o,u){
 if(!o||!u||!(o.vip>0)||u.isAdmin)return false;
 const g=o.vipGranted;
 if(g){
  if(vipLevel(u)<=g.level){u.vip=g.prevVip||0;u.vipExpiresAt=g.prevExpiresAt||null;u.vipWarnedFor=null;syncVipItems(u);return true;}
  return false;}
 // legacy order without grant record: revoke only if no other paid order covers this VIP
 const other=(db.orders||[]).some(x=>x.id!==o.id&&x.userId===u.id&&x.status==='paid'&&(x.vip||0)>=o.vip);
 if(!other&&vipLevel(u)===o.vip){u.vip=0;u.vipExpiresAt=null;u.vipWarnedFor=null;syncVipItems(u);return true;}
 return false;}

function finClawEarnings441(buyer,shortCoins,byName){
 if(!(shortCoins>0))return 0;let budget=shortCoins,clawed=0;
 for(const e of (db.earnLog438||[])){
  if(budget<=0)break;
  if(e.fromId!==buyer.id||!['pending','approved'].includes(e.status))continue;
  const base=e.earnBase441!==undefined?e.earnBase441:e.value;if(!(base>0))continue;
  const portion=Math.min(base,budget);budget-=portion;
  const earnClaw=Math.min(e.earn,Math.floor(e.earn*portion/base));if(!(earnClaw>0))continue;
  const recip=byId(e.userId);const w=recip?finWallet438(recip):null;let left=earnClaw;
  if(w&&e.status==='pending'){const d=Math.min(w.earnPending,left);w.earnPending-=d;left-=d;}
  if(w&&left>0){const d=Math.min(w.earnApproved,left);w.earnApproved-=d;left-=d;}
  if(w&&left>0)w.earnDebt440=(w.earnDebt440||0)+left;
  const _commClaw447=Math.floor((e.commission||0)*portion/base); /* 4.47: احسب قبل التعديل */
  e.earn-=earnClaw;e.commission=Math.max(0,(e.commission||0)-_commClaw447);
  if(db.platform438)db.platform438.commissionCoins=Math.max(0,db.platform438.commissionCoins-_commClaw447);
  e.refundClawed441=(e.refundClawed441||0)+earnClaw;
  if(e.earn<=0)e.status='reversed';
  clawed+=earnClaw;
  if(recip){try{balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:recip.id,kind:'earn-clawback',coinsDelta:0,earnDelta:-earnClaw,diamondsDelta:0,coins:recip.coins||0,diamonds:recip.diamonds||0,at:Date.now(),by:byName||'system',ref:e.id});}catch(_e){}
   notify(recip.id,'↩️ خُصمت أرباح هدية '+earnClaw+' كوينز بسبب استرداد عملية شراء المرسل','payment');}}
 return clawed;}
function applyRefundClawback(o,byName){
 if(!o||o.refundClawed)return false;o.refundClawed=true;
 const u=byId(o.userId);if(!u)return false;
 const remC=Math.max(0,(o.coins||0)-(o.partialClawedCoins||0)),remD=Math.max(0,(o.diamonds||0)-(o.partialClawedDiamonds||0));
 const dc=Math.min(u.coins||0,remC),dd=Math.min(u.diamonds||0,remD);
 const shortCoins=remC-dc,shortDiamonds=remD-dd;
 o.refundShortfall=(shortCoins||shortDiamonds)?{coins:shortCoins,diamonds:shortDiamonds}:null;
 finReconcile438(u);finDiaWallet440(u);u.coins-=dc;u.diamonds-=dd;
 {const w=finWallet438(u);const p=Math.min(w.purchased,dc);w.purchased-=p;let rest=dc-p;
  const g=Math.min(w.granted441||0,rest);w.granted441-=g;w.free-=g;rest-=g;w.free=Math.max(0,w.free-rest);
  const dp=Math.min(w.diaPurchased,dd);w.diaPurchased-=dp;let drest=dd-dp;
  const dg=Math.min(w.diaGranted441||0,drest);w.diaGranted441-=dg;w.diaFree-=dg;drest-=dg;w.diaFree=Math.max(0,w.diaFree-drest);}
 o.balanceAfterCoins=u.coins;o.balanceAfterDiamonds=u.diamonds;
 if(shortCoins>0){o.earnClawed441=finClawEarnings441(u,shortCoins,byName);
  const w2=finWallet438(u);w2.earnDebt440=(w2.earnDebt440||0)+Math.max(0,shortCoins-(o.earnClawed441||0));}
 const vipRevoked=revokeOrderVip(o,u);
 db.balanceLog=db.balanceLog||[];
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:u.id,kind:'refund',orderId:o.id,title:o.title,
  coinsDelta:-dc,diamondsDelta:-dd,amount:o.amount,currency:o.currency,coins:u.coins,diamonds:u.diamonds,vipRevoked,reason:(o.refundReason||'')+((shortCoins||shortDiamonds)?' • فرق غير مسترد عملات (انصرف قبل الاسترداد): '+shortCoins+' كوينز '+shortDiamonds+' ماسة':''),at:Date.now(),by:byName||'moyasar'});
 if(shortCoins||shortDiamonds){const _own=byId(db.firstAdminId);if(_own)notify(_own.id,'⚠️ استرداد '+o.id+' بفرق عملات منصرفة: '+shortCoins+' كوينز '+shortDiamonds+' ماسة','payment');}
 for(const sk of io.sockets.sockets.values())if(sk.data.userId===u.id){sk.data.vip=vipLevel(u);sk.emit('vipUpdated',{vip:vipLevel(u)});}
 return true;}
function applyPartialRefund(o,refundedHalalas,pay){
 // proportional clawback, cumulative & idempotent by refundedAmount
 if(!o||(o.status!=='paid'&&!o.grantedAt)||o.status==='refunded'||!(refundedHalalas>0)||refundedHalalas>=o.amount)return false;
 if((o.refundedAmount||0)>=refundedHalalas)return false;
 const u=byId(o.userId);if(!u)return false;
 const frac=refundedHalalas/o.amount;
 const targetC=Math.round((o.coins||0)*frac),targetD=Math.round((o.diamonds||0)*frac);
 const wantC=Math.max(0,targetC-(o.partialClawedCoins||0)),wantD=Math.max(0,targetD-(o.partialClawedDiamonds||0));
 const dc=Math.min(u.coins||0,wantC),dd=Math.min(u.diamonds||0,wantD);
 finReconcile438(u);finDiaWallet440(u);u.coins-=dc;u.diamonds-=dd;
 {const w=finWallet438(u);const p=Math.min(w.purchased,dc);w.purchased-=p;let rest=dc-p;
  const g=Math.min(w.granted441||0,rest);w.granted441-=g;w.free-=g;rest-=g;w.free=Math.max(0,w.free-rest);
  const dp=Math.min(w.diaPurchased,dd);w.diaPurchased-=dp;let drest=dd-dp;
  const dg=Math.min(w.diaGranted441||0,drest);w.diaGranted441-=dg;w.diaFree-=dg;drest-=dg;w.diaFree=Math.max(0,w.diaFree-drest);}
 if(wantC-dc>0)finClawEarnings441(u,wantC-dc,'moyasar-partial');
 o.partialClawedCoins=(o.partialClawedCoins||0)+dc;o.partialClawedDiamonds=(o.partialClawedDiamonds||0)+dd;
 o.refundedAmount=refundedHalalas;o.partialRefundNoted=refundedHalalas;
 o.refundId=(pay&&pay.refund_reference)||o.refundId||null;
 if(pay&&pay.description&&!o.refundReason)o.refundReason=clean(pay.description,200);
 o.balanceAfterCoins=u.coins;o.balanceAfterDiamonds=u.diamonds;
 db.balanceLog=db.balanceLog||[];
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:u.id,kind:'refund',partial:true,orderId:o.id,title:o.title,
  coinsDelta:-dc,diamondsDelta:-dd,amount:refundedHalalas,currency:o.currency,coins:u.coins,diamonds:u.diamonds,
  reason:'استرداد جزئي '+(refundedHalalas/100)+' '+(o.currency||'SAR')+((wantC-dc||wantD-dd)?' • فرق منصرف: '+(wantC-dc)+' كوينز '+(wantD-dd)+' ماسة':''),at:Date.now(),by:'moyasar'});
 const owner=byId(db.firstAdminId);
 if(owner&&owner.id!==u.id)notify(owner.id,'⚠️ استرداد جزئي على الطلب '+o.id+' بمبلغ '+(refundedHalalas/100)+' ر.س — استُرجع من العملات بقدر النسبة المتاح','payment');
 notify(u.id,'استرداد جزئي لعملية '+o.title+': '+(refundedHalalas/100)+' ر.س ↩️ رصيدك 🪙 '+u.coins+' 💎 '+u.diamonds,'payment');
 save();return true;}
function grantPaidOrder(o,paymentId,pay){
 if(!o||o.status==='paid'||o.status==='refunded'||o.grantedAt)return false;
 const u=byId(o.userId);if(!u)return false;
 u.coins=(u.coins||0)+(o.coins||0);u.diamonds=(u.diamonds||0)+(o.diamonds||0);finCredit438(u,Math.max(0,(o.coins||0)-(o.bonusCoins||0)),'purchased');finCredit438(u,o.bonusCoins||0,'free');finDiaCredit440(u,Math.max(0,(o.diamonds||0)-(o.bonusDiamonds||0)),'purchased');finDiaCredit440(u,o.bonusDiamonds||0,'free');
 if(o.vip>0&&!u.isAdmin){o.vipGranted={level:Math.min(10,o.vip),prevVip:u.vip||0,prevExpiresAt:u.vipExpiresAt||null,at:Date.now()};
  u.vip=Math.max(vipLevel(u),Math.min(10,o.vip));
  u.vipExpiresAt=Math.max(Date.now(),u.vipExpiresAt||0)+(o.durationDays||30)*86400000;u.vipWarnedFor=null;syncVipItems(u);}
 o.status='paid';o.paidAt=Date.now();o.grantedAt=o.paidAt;if(paymentId)o.paymentId=paymentId;o.balanceAfterCoins=u.coins;o.balanceAfterDiamonds=u.diamonds;
 if(pay&&pay.source&&pay.source.type)o.payMethod=String(pay.source.type);
 db.balanceLog=db.balanceLog||[];
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:u.id,kind:'purchase',orderId:o.id,title:o.title,
  coinsDelta:o.coins||0,diamondsDelta:o.diamonds||0,amount:o.amount,currency:o.currency,
  coins:u.coins,diamonds:u.diamonds,at:Date.now(),by:'moyasar'});
 for(const sk of io.sockets.sockets.values())if(sk.data.userId===u.id&&o.vip>0){sk.data.vip=vipLevel(u);sk.emit('vipUpdated',{vip:vipLevel(u)});}
 notify(u.id,'تم الشراء بنجاح: '+o.title+' ✅','payment');save();return true;}
async function settleOrderFromMoyasar(o){
 if(!MOY_ON||!o||!o.paymentId)return 'skipped';
 o.lastCheckedAt=Date.now();
 const pay=await moyFetchPayment(o.paymentId);
 const md=pay.metadata||{};
 if((md.order_id&&String(md.order_id)!==o.id)||(md.user_id&&String(md.user_id)!==String(o.userId))||(md.package_id&&String(md.package_id)!==String(o.packageId)))return 'mismatch';
 const paidLike=pay.status==='paid'||pay.status==='captured';
 if((paidLike||pay.status==='refunded')&&(pay.amount!==o.amount||pay.currency!==o.currency)){
  recordWrongPayment(o,o.paymentId,pay,null);save();return 'amount-mismatch';}
 if(pay.status==='refunded'||pay.status==='voided'||(pay.refunded&&pay.refunded>=o.amount&&o.status==='paid')){
  const wasPaid=o.status==='paid'||!!o.grantedAt;o.status='refunded';o.refundedAt=o.refundedAt||Date.now();o.refundedAmount=o.amount;
  o.refundId=pay.refund_reference||o.refundId||null;
  if(!o.refundReason&&pay.description)o.refundReason=clean(pay.description,200);
  if(wasPaid)applyRefundClawback(o,'moyasar-settle');
  const owner=byId(db.firstAdminId);if(owner&&wasPaid)notify(owner.id,'↩️ استرداد كامل/إلغاء على الطلب '+o.id+' — استُرجعت العملات بقدر المتاح','payment');
  save();return 'refunded';}
 if(paidLike){
  if(o.status==='paid'){if(pay.refunded&&pay.refunded>0){applyPartialRefund(o,pay.refunded,pay);save();return 'partial-refund';}save();return 'already';}
  if(o.status==='refunded'){recordDuplicatePayment(o,o.paymentId,pay,null);save();return 'duplicate';}
  const g=grantPaidOrder(o,o.paymentId,pay);
  if(g&&pay.refunded&&pay.refunded>0&&pay.refunded<o.amount)applyPartialRefund(o,pay.refunded,pay);
  save();return g?'paid':'already';}
 if(PAY_TERMINAL.includes(pay.status)){
  o.lastFailedPaymentId=o.paymentId;o.lastFailedStatus=pay.status;
  if(o.status==='pending'||o.status==='expired'||o.status==='failed'){o.status='pending';o.paymentId=null;}
  save();return 'failed-replaceable';}
 save();return 'pending';}
app.post('/api/moyasar/webhook',async(q,r)=>{
 try{
  if(!MOY_ON)return r.status(503).json({error:'payment not enabled'});
  /* 4.65 (71): سر الويبهوك إلزامي عند تفعيل الدفع — بدونه لا تسوية من إشعار خارجي
     (التحقق اليدوي /api/store/verify يبقى للمستخدم صاحب الطلب). السر لا يُسجَّل. */
  const secret=(process.env.MOYASAR_WEBHOOK_SECRET||'').trim();
  if(!secret)return r.status(503).json({error:'webhook secret not configured'});
  const given=String(q.headers['x-moyasar-secret']||q.headers['x-webhook-secret']||(q.body&&(q.body.secret_token||q.body.secret))||'');
  const okSecret=given.length===secret.length&&crypto.timingSafeEqual(Buffer.from(given),Buffer.from(secret));
  if(!okSecret){try{if(typeof secLogThrottle470==='function')secLogThrottle470('wh|'+(q.ip||''),'moyasar-webhook-rejected',null,null,'ويبهوك دفع بسر غير صحيح',q.ip,'high');}catch(e){}
   return r.status(401).json({error:'unauthorized'});}
  const pid=clean((q.body&&((q.body.data&&q.body.data.id)||q.body.payment_id||q.body.id))||'',80);
  if(!/^[A-Za-z0-9_-]{6,80}$/.test(pid))return r.status(400).json({error:'bad payment id'});
  if(verifyingPids.has(pid))return r.json({ok:true,result:'in-progress'}); /* 4.65: لا تسوية مكررة متزامنة */
  verifyingPids.add(pid);
  try{return await _moyWebhook465(q,r,pid);}finally{verifyingPids.delete(pid);}
 }catch(e){console.error('moyasar webhook',e&&e.message);r.status(502).json({error:'verify failed'});}});
async function _moyWebhook465(q,r,pid){
  // never trust the body: fetch the payment from Moyasar with the secret key
  const pay=await moyFetchPayment(pid);
  const md=pay.metadata||{};
  const o=db.orders.find(x=>x.id===String(md.order_id||''))||db.orders.find(x=>x.paymentId===pid);
  if(!o)return r.status(404).json({error:'order not found'});
  if((md.user_id&&String(md.user_id)!==String(o.userId))||(md.package_id&&String(md.package_id)!==String(o.packageId)))
   return r.status(409).json({error:'metadata mismatch'});
  const paidLike=pay.status==='paid'||pay.status==='captured';
  if((paidLike||pay.status==='refunded')&&(pay.amount!==o.amount||pay.currency!==o.currency)){
   recordWrongPayment(o,pid,pay,null); // recorded + owner notified, NOT bound
   return r.json({ok:true,result:'amount-mismatch-recorded'});}
  if(o.paymentId&&o.paymentId!==pid&&!(await oldBindingReplaceable(o,pid))){
   if(paidLike)recordDuplicatePayment(o,pid,pay,null);
   return r.json({ok:true,result:paidLike?'duplicate-recorded':'binding-in-progress'});}
  if(PAY_TERMINAL.includes(pay.status)&&o.status!=='paid'){
   o.lastFailedPaymentId=pid;o.lastFailedStatus=pay.status;if(o.paymentId===pid)o.paymentId=null;save();
   return r.json({ok:true,result:'terminal-not-bound'});}
  o.paymentId=pid;
  const result=await settleOrderFromMoyasar(o);
  return r.json({ok:true,result});}
const _refundingOrders=new Set();
async function moyRefundPayment(pid,amountHalalas,desc){
 const ctl=new AbortController();const t=setTimeout(()=>ctl.abort(),12000);
 try{const res=await fetch(MOY_BASE+'/v1/payments/'+encodeURIComponent(pid)+'/refund',
  {method:'POST',headers:{Authorization:'Basic '+Buffer.from(MOY_SK+':').toString('base64'),'Content-Type':'application/json'},
   body:JSON.stringify({amount:amountHalalas,description:desc}),signal:ctl.signal});
  const j=await res.json().catch(()=>null);return{res,j};
 }finally{clearTimeout(t);}}
app.post('/api/admin/store/refund',auth,ownerOnly,async(q,r)=>{
 if(idem(q,r))return;
 if(!MOY_ON)return r.status(503).json({error:'الدفع غير مفعّل بعد'});
 const reason=clean(q.body.reason,200);
 if(reason.length<2||q.body.confirm!==true)return r.status(400).json({error:'الاسترداد الإداري يحتاج سببًا وتأكيدًا'});
 const o=db.orders.find(x=>x.id===clean(q.body.orderId,60));
 if(!o||!o.paymentId)return r.status(404).json({error:'الطلب غير موجود أو بلا رقم عملية'});
 if(o.status==='refunded')return r.status(409).json({error:'الطلب مسترد أصلًا'});
 if(o.status!=='paid')return r.status(409).json({error:'الاسترداد لطلب مدفوع فقط'});
 if(_refundingOrders.has(o.id))return r.status(409).json({error:'الاسترداد جارٍ، انتظر لحظة'});
 _refundingOrders.add(o.id);
 try{
  const remain=o.amount-(o.refundedAmount||0);
  const{res,j}=await moyRefundPayment(o.paymentId,remain,reason);
  if(!res.ok||!j||!['refunded','paid','captured'].includes(j.status))throw new Error('moyasar refund http '+res.status+' '+((j&&j.status)||''));
  const refundedTotal=(j.refunded!==undefined&&j.refunded!==null)?j.refunded:(j.status==='refunded'?o.amount:0);
  o.refundReason=reason;o.refundId=j.refund_reference||o.refundId||null;
  const u=byId(o.userId);
  if(refundedTotal>=o.amount){o.status='refunded';o.refundedAt=Date.now();o.refundedAmount=o.amount;applyRefundClawback(o,q.user.name);}
  else if(refundedTotal>0){applyPartialRefund(o,refundedTotal,j);}
  else throw new Error('moyasar refund not confirmed');
  if(u)notify(u.id,'تم استرداد عملية '+o.title+' — السبب: '+reason+' ↩️','payment');
  legacyGrantLog(q,u||{id:0,username:'',name:''},'refund','استرداد طلب '+o.id+' '+(refundedTotal/100)+' ر.س | '+reason);
  save();r.json({ok:true,order:orderPub(o),refund:{id:j.id||null,status:j.status,refunded:refundedTotal}});
 }catch(e){
  // reconcile: response may have failed after Moyasar processed it
  try{const pay=await moyFetchPayment(o.paymentId);
   if(pay.status==='refunded'||(pay.refunded&&pay.refunded>=o.amount)){
    o.status='refunded';o.refundedAt=Date.now();o.refundedAmount=o.amount;o.refundReason=reason;
    o.refundId=pay.refund_reference||o.refundId||null;applyRefundClawback(o,q.user.name);save();
    return r.json({ok:true,reconciled:true,order:orderPub(o)});}
   if(pay.refunded&&pay.refunded>0){o.refundReason=reason;applyPartialRefund(o,pay.refunded,pay);save();
    return r.json({ok:true,reconciled:true,partialRefund:true,order:orderPub(o)});}
  }catch(e2){}
  console.error('refund failed',e&&e.message);r.status(502).json({error:'تعذر الاسترداد من Moyasar، حاول مرة ثانية'});}
 finally{_refundingOrders.delete(o.id);}});
/* owner: duplicate / wrong-amount payments, refundable by payment id */
app.get('/api/owner/payment-issues',auth,ownerOnly,(q,r)=>{
 const issues=[];
 for(const o of db.orders){
  for(const x of (o.duplicatePayments||[]))issues.push({kind:'duplicate',kindAr:'دفعة مكررة',orderId:o.id,orderStatus:o.status,title:o.title,userId:o.userId,userName:(byId(o.userId)||{}).name||'',paymentId:x.paymentId,amount:x.amount,currency:x.currency||o.currency,at:x.at,refundedAt:x.refundedAt||null,refundId:x.refundId||null});
  for(const x of (o.wrongPayments||[]))issues.push({kind:'wrong-amount',kindAr:'مبلغ خاطئ',orderId:o.id,orderStatus:o.status,title:o.title,userId:o.userId,userName:(byId(o.userId)||{}).name||'',paymentId:x.paymentId,amount:x.amount,currency:x.currency||o.currency,expectedAmount:o.amount,at:x.at,refundedAt:x.refundedAt||null,refundId:x.refundId||null});}
 issues.sort((a,b)=>(b.at||0)-(a.at||0));
 r.json({issues:issues.slice(0,200),paymentEnabled:MOY_ON,testMode:MOY_TEST});});
app.post('/api/owner/payment-refund',auth,ownerOnly,async(q,r)=>{
 if(idem(q,r))return;
 if(!MOY_ON)return r.status(503).json({error:'الدفع غير مفعّل بعد'});
 const pid=clean(q.body.paymentId,80),reason=clean(q.body.reason,200);
 if(!/^[A-Za-z0-9_-]{6,80}$/.test(pid))return r.status(400).json({error:'رقم عملية غير صحيح'});
 if(reason.length<2||q.body.confirm!==true)return r.status(400).json({error:'الاسترداد يحتاج سببًا وتأكيدًا'});
 let o=null,entry=null,kind='';
 for(const x of db.orders){for(const k of['duplicatePayments','wrongPayments']){
  const e=(x[k]||[]).find(y=>y.paymentId===pid);if(e){o=x;entry=e;kind=k;break;}}if(o)break;}
 if(!o)return r.status(404).json({error:'هذه العملية غير مسجلة كمكررة/خاطئة المبلغ'});
 if(entry.refundedAt)return r.status(409).json({error:'استُردت هذه العملية أصلًا'});
 if(_refundingOrders.has('pay:'+pid))return r.status(409).json({error:'الاسترداد جارٍ'});
 _refundingOrders.add('pay:'+pid);
 try{
  const pay=await moyFetchPayment(pid);
  const remain=(pay.amount||0)-(pay.refunded||0);
  if(pay.status==='refunded'||remain<=0){entry.refundedAt=Date.now();entry.refundId=pay.refund_reference||null;save();
   return r.json({ok:true,already:true});}
  if(!['paid','captured'].includes(pay.status))return r.status(409).json({error:'العملية غير مدفوعة ('+pay.status+') — لا استرداد'});
  const{res,j}=await moyRefundPayment(pid,remain,reason);
  if(!res.ok||!j)throw new Error('moyasar refund http '+res.status);
  entry.refundedAt=Date.now();entry.refundId=j.refund_reference||null;entry.refundReason=reason;
  const u=byId(o.userId);
  if(u)notify(u.id,'تم استرداد دفعة '+(kind==='duplicatePayments'?'مكررة':'بمبلغ خاطئ')+' بقيمة '+(remain/100)+' ر.س — السبب: '+reason+' ↩️','payment');
  legacyGrantLog(q,u||{id:0,username:'',name:''},'refund','استرداد عملية '+pid+' ('+kind+') '+(remain/100)+' ر.س | '+reason);
  save();r.json({ok:true,paymentId:pid,refunded:remain});
 }catch(e){
  try{const pay=await moyFetchPayment(pid);
   if(pay.status==='refunded'||(pay.refunded&&pay.refunded>=(pay.amount||0))){
    entry.refundedAt=Date.now();entry.refundId=pay.refund_reference||null;entry.refundReason=reason;save();
    return r.json({ok:true,reconciled:true,paymentId:pid});}}catch(e2){}
  console.error('payment refund failed',e&&e.message);r.status(502).json({error:'تعذر الاسترداد من Moyasar، حاول مرة ثانية'});}
 finally{_refundingOrders.delete('pay:'+pid);}});
app.post('/api/admin/store/settle-pending',auth,ownerOnly,async(q,r)=>{if(idem(q,r))return;
 if(!MOY_ON)return r.status(503).json({error:'الدفع غير مفعّل بعد'});
 const pending=settleCandidates(20);
 const results=[];
 for(const o of pending){try{results.push({orderId:o.id,result:await settleOrderFromMoyasar(o)});}
  catch(e){results.push({orderId:o.id,result:'error'});}}
 expirePendingOrders();logAdmin(q.user,'settle-pending','checked='+pending.length+' '+results.map(x=>x.orderId+':'+x.result).join(',').slice(0,160)); /* 4.64 */save();
 r.json({ok:true,checked:pending.length,results});});
function expirePendingOrders(){
 const cut=Date.now()-24*3600000,cut7=Date.now()-7*24*3600000;let n=0;
 for(const o of db.orders)if(o.status==='pending'&&((!o.paymentId&&o.created<cut)||o.created<cut7)){o.status='expired';n++;}
 if(n)save();return n;}
/* --- restore snapshot rollback --- */
app.get('/api/admin/restore-snapshot',auth,ownerOnly,async(q,r)=>{
 const snap=await preRestoreLoad488(); /* 4.88 (8): اللقطة الدائمة تنجو إعادة التشغيل */
 r.json({available:!!snap,at:snap?snap.at:null,users:snap&&snap.data?snap.data.users.length:0,durable:!!(snap&&snap.durable)});});
app.post('/api/admin/restore-rollback',auth,ownerOnly,async(q,r)=>{
 if(q.body.confirm!==true||clean(q.body.reason,200).length<2)return r.status(400).json({error:'التراجع عن الاستعادة يحتاج سببًا وتأكيدًا'});
 if(SUPA_ON&&supaCasConflict484)return r.status(409).json({error:'الحفظ السحابي متوقف بتعارض CAS — أُلغي التراجع حتى لا تختلف البيانات المحلية عن السحابة',casConflict:true}); /* 4.88 (7/9) */
 const snap=await preRestoreLoad488();
 if(!snap||!snap.data)return r.status(404).json({error:'لا توجد لقطة قبل الاستعادة'});
 const keepSessions=db.sessions,keepMeta=db.sessionMeta,keepFirst=db.firstAdminId,keepStaffPerms=db.staffPerms439,keepStaffRoles=db.staffRoles,keepProc=db.processedReqs,keepSec=db.securityLog,keepAnchor471=db.secAnchor471,keepKill=db.killSwitches;const keepBal470=db.balanceLog,keepAdm470=db.adminLog,keepGrant470=db.grantLog,keepArc481=db.ledgerArchive481; /* 4.70 (130): الاستعادة لا تمحو سجلات المال/الصلاحيات */
 const _beforeRb463={};for(const u of db.users)_beforeRb463[u.id]={coins:u.coins||0,diamonds:u.diamonds||0};
 const _prevRb488=db; /* 4.88 (9): تراجع ذري أيضًا */
 try{
 db=JSON.parse(JSON.stringify(snap.data));db.sessions=keepSessions;db.sessionMeta=keepMeta;db.staffPerms439=keepStaffPerms;db.staffRoles=keepStaffRoles;db.processedReqs=keepProc;db.securityLog=keepSec;db.secAnchor471=keepAnchor471;db.killSwitches=keepKill;db.balanceLog=keepBal470;db.adminLog=keepAdm470;db.grantLog=keepGrant470;db.ledgerArchive481=keepArc481;
 if(keepFirst)db.firstAdminId=keepFirst;
 normalizeDb();rebuildRooms();ensureExt(true);ensureV46();_writeDb465();
 }catch(e){db=_prevRb488;try{normalizeDb();rebuildRooms();ensureExt(true);}catch(_){}
  return r.status(500).json({error:'فشل التراجع وبقيت البيانات الحالية كاملة',rolledBack:true});}
 for(const k in db.sessions)if(k!==tokHash(q.token)){delete db.sessions[k];if(db.sessionMeta)delete db.sessionMeta[k];}for(const sk of io.sockets.sockets.values())if(sk.data.tokenHash&&sk.data.tokenHash!==tokHash(q.token)){try{sk.emit('forceLogout',{reason:'استُعيدت نسخة احتياطية — سجل دخولك من جديد 🔐'});}catch(e){}sk.disconnect(true);}
  restoreLedger463(_beforeRb463,q.user.name,q.body.reason);logAdmin(q.user,'restore-rollback','users='+db.users.length+' | '+clean(q.body.reason,200));save();broadcastRooms();
 r.json({ok:true,users:db.users.length});});
/* --- reports / games / moderation settings --- */
app.post('/api/admin/report-update',auth,moderatorOrAdmin,(q,r)=>{
 const x=db.reports.find(v=>String(v.id)===String(q.body.id));
 if(!x)return r.status(404).json({error:'البلاغ غير موجود'});
 if((x.about===q.user.id||x.from===q.user.id)&&!isOwnerUser(q.user))return r.status(403).json({error:'ما تقدر تراجع بلاغًا يخصك'});
 if(q.body.status&&['جديد','قيد المراجعة','تم الإجراء','مغلق'].includes(q.body.status))x.status=q.body.status;
 if(q.body.category&&['إساءة','تحرش','سبام','محتوى مخالف','غرفة','أخرى'].includes(q.body.category))x.category=q.body.category;
 if(q.body.assignee!==undefined){const _as=q.body.assignee?byId(+q.body.assignee):null;
  if(q.body.assignee&&!(_as&&(_as.isAdmin||(db.staffRoles||{})[_as.id]==='moderator'||((db.staffPerms439||{})[_as.id]||[]).some(p=>['reports','moderation'].includes(p)))))
   return r.status(400).json({error:'المُسند إليه لازم يكون مشرف بلاغات'});
  x.assignee=_as?_as.id:null;}
 if(q.body.action!==undefined)x.action=clean(q.body.action,200);
 x.done=x.status==='مغلق'||x.status==='تم الإجراء';
 logAdmin(q.user,'report-update',String(x.id)+' '+x.status);save();
 r.json({ok:true,report:isOwnerUser(q.user)?x:Object.assign({},x,{dmText:x.dmText?'[مخفي — للمالك]':x.dmText,dmMessageId:undefined,roomText:x.roomText?'[مخفي — للمالك]':x.roomText,roomMessageId:undefined})});});
app.get('/api/admin/games',auth,admin,(q,r)=>{ensureV46();r.json({games:db.gameSettings});});
app.post('/api/admin/games',auth,admin,(q,r)=>{ensureV46();
 const id=clean(q.body.id,20);
 if(!['ludo','domino','quiz','word'].includes(id))return r.status(400).json({error:'لعبة غير معروفة'});
 db.gameSettings[id]=!!q.body.enabled;
 logAdmin(q.user,'game-toggle',id+' '+(db.gameSettings[id]?'on':'off'));save();
 io.emit('gamesSettings',db.gameSettings);
 r.json({ok:true,games:db.gameSettings});});
app.post('/api/admin/moderation-settings',auth,admin, /* 4.69 (120): سياسة الإشراف العامة للمالك/المدير العام لا مشرف الإدارة */(q,r)=>{ensureV46();
 if(q.body.momentsReview!==undefined)db.appSettings.momentsReview=!!q.body.momentsReview;
 if(Array.isArray(q.body.bannedWords))db.appSettings.bannedWords=q.body.bannedWords.map(w=>clean(w,40)).filter(Boolean).slice(0,100);
 logAdmin(q.user,'moderation-settings','momentsReview='+db.appSettings.momentsReview);save();
 r.json({ok:true,momentsReview:db.appSettings.momentsReview,bannedWords:db.appSettings.bannedWords});});
app.get('/api/admin/moderation-settings',auth,moderationOnly441,(q,r)=>{ensureV46();
 r.json({momentsReview:!!db.appSettings.momentsReview,bannedWords:db.appSettings.bannedWords||[],
  pendingMoments:(db.moments||[]).filter(m=>m.status==='pending').length});});
/* --- events join / act / detail / pause --- */
app.get('/api/admin-events/:id',auth,(q,r)=>{
 const ev=(db.adminEvents||[]).find(e=>e.id===clean(q.params.id,60)&&!e.deleted);
 if(!ev||!eventVisible(ev,q.user))return r.status(404).json({error:'الفعالية غير موجودة'});
 const now=Date.now();
 r.json({event:Object.assign({},ev,{active:!ev.paused&&ev.startsAt<=now&&ev.endsAt>=now,
  participants:(ev.participants||[]).length,joined:(ev.participants||[]).includes(q.user.id),
  points:(ev.scores||{})[q.user.id]||0,claimed:(ev.claims||[]).includes(q.user.id),
  ranking:Object.entries(ev.scores||{}).map(([id,pts])=>({userId:+id,name:(byId(+id)||{}).name||'عضو',points:pts}))
   .sort((a,b)=>b.points-a.points).slice(0,20)})});});
app.post('/api/admin-events/join',auth,(q,r)=>{
 const ev=(db.adminEvents||[]).find(e=>e.id===clean(q.body.id,60)&&!e.deleted);
 if(!ev||!eventVisible(ev,q.user))return r.status(404).json({error:'الفعالية غير موجودة'});
 const now=Date.now();
 if(ev.paused||!(ev.startsAt<=now&&ev.endsAt>=now))return r.status(400).json({error:'الفعالية غير نشطة'});
 ev.participants=ev.participants||[];ev.scores=ev.scores||{};
 if(!ev.participants.includes(q.user.id)){ev.participants.push(q.user.id);
  q.user.badges=q.user.badges||[];
  if(!q.user.badges.includes('event-participant')){q.user.badges.push('event-participant');
   q.user.badgeLog=q.user.badgeLog||[];q.user.badgeLog.unshift({id:'event-participant',name:'مشارك فعاليات 🏅',icon:'🏅',at:now});}
  notify(q.user.id,'انضممت لفعالية '+ev.title+' 🎉 وحصلت على شارة مشارك','event');}
 save();r.json({ok:true,joined:true,participants:ev.participants.length,points:ev.scores[q.user.id]||0});});
app.post('/api/admin-events/act',auth,(q,r)=>{
 const ev=(db.adminEvents||[]).find(e=>e.id===clean(q.body.id,60)&&!e.deleted);
 if(!ev||!eventVisible(ev,q.user))return r.status(404).json({error:'الفعالية غير موجودة'});
 const now=Date.now();
 if(ev.paused||!(ev.startsAt<=now&&ev.endsAt>=now))return r.status(400).json({error:'الفعالية غير نشطة'});
 ev.participants=ev.participants||[];ev.scores=ev.scores||{};ev.actLog=ev.actLog||{};
 if(!ev.participants.includes(q.user.id))return r.status(400).json({error:'انضم للفعالية أول'});
 if(now-(ev.actLog[q.user.id]||0)<3600000)return r.status(429).json({error:'أخذت نقاط مشاركة قبل ساعة، تعال بعد شوي'});
 ev.actLog[q.user.id]=now;ev.scores[q.user.id]=(ev.scores[q.user.id]||0)+10;
 save();r.json({ok:true,points:ev.scores[q.user.id]});});
app.post('/api/admin/event-pause',auth,admin,(q,r)=>{
 const ev=(db.adminEvents||[]).find(e=>e.id===clean(q.body.id,60)&&!e.deleted);
 if(!ev)return r.status(404).json({error:'الفعالية غير موجودة'});
 if((ev.rewardAmount>0||ev.rewardBadge)&&!isOwnerUser(q.user))return r.status(403).json({error:'فعالية بمكافأة/شارة إيقافها للمالك فقط'}); /* 4.69 */
 ev.paused=q.body.paused!==undefined?!!q.body.paused:!ev.paused;
 logAdmin(q.user,ev.paused?'event-pause':'event-resume',ev.title);save();
 io.emit('adminEvent',ev);r.json({ok:true,event:ev});});
/* --- socket extras: ludo invite, slow mode, chat mute --- */
io.on('connection',s=>{
 s.on('ludoInvite',({userId}={})=>{
  const room=findRoom(s);if(!room||!room.users[s.id]||!s.data.userId||!userId)return;
  const t=byId(+userId);if(!t)return;
  if((t.blocked||[]).includes(s.data.userId)||((byId(s.data.userId)||{}).blocked||[]).includes(t.id))return;
  if(typeof privacyModeAllowed418==='function'&&!privacyModeAllowed418(byId(s.data.userId),t,(t.privacy&&t.privacy.roomInviteFrom)||'all'))return;
  if(!acctRate468('invite:'+s.data.userId,10,60000))return;notify(t.id,s.data.name+' دعاك تلعب لودو بغرفة '+room.name+' 🎲','invite');
  for(const x of io.sockets.sockets.values())if(x.data.userId===t.id)
   x.emit('ludoInvite',{from:s.data.name,roomId:room.id,roomName:room.name});});
 s.on('setSlowMode',({seconds}={},ack)=>{
  const r=findRoom(s);const done=o=>{if(typeof ack==='function')ack(o);};
  if(!r||!canPerm432(r,s.data.userId,'chat'))return done({ok:false,error:'ما عندك صلاحية الشات من صاحب الروم'});
  const _wantSlow470=Math.max(0,Math.min(120,Math.floor(+seconds||0)));
  if(_wantSlow470<(r.slowSec||0)&&!canUndoDecision470(r,s.data.userId,r.slowBy470))return done({ok:false,error:'الوضع البطيء فرضه صاحب صلاحية أعلى 🔒'}); /* 4.70 (121) */
  r.slowSec=_wantSlow470;r.slowBy470=_wantSlow470?s.data.userId:null;
  persistRoomMeta(r);sync(r);
  io.to(r.id).emit('chat',{name:'🐢 الغرفة',text:r.slowSec?('فعّل المشرف الوضع البطيء: رسالة كل '+r.slowSec+' ثواني'):'أوقف المشرف الوضع البطيء'});
  done({ok:true,slowSec:r.slowSec});});
 s.on('setChatMute',({minutes}={},ack)=>{
  const r=findRoom(s);const done=o=>{if(typeof ack==='function')ack(o);};
  if(!r||!canPerm432(r,s.data.userId,'chat'))return done({ok:false,error:'ما عندك صلاحية الشات من صاحب الروم'});
  const mins=Math.max(0,Math.min(canOwner(r,s.data.userId)?1440:60,Math.floor(+minutes||0))); /* 4.69 */
  if((r.chatMutedUntil||0)>Date.now()&&(!mins||Date.now()+mins*60000<r.chatMutedUntil)&&!canUndoDecision470(r,s.data.userId,r.chatMutedBy470))
   return done({ok:false,error:'كتم الشات فرضه صاحب صلاحية أعلى 🔒'}); /* 4.70 (121) */
  r.chatMutedUntil=mins?Date.now()+mins*60000:0;r.chatMutedBy470=mins?s.data.userId:null;persistRoomMeta(r);sync(r); /* 4.80: كتم الشات يُحفظ لحظة ضبطه */
  io.to(r.id).emit('chat',{name:'🔇 الغرفة',text:mins?('كتم المشرف الشات '+mins+' دقيقة'):'فك المشرف كتم الشات'});
  done({ok:true,chatMutedUntil:r.chatMutedUntil});});
 /* 4.58.0: قفل محادثة التكست (دائم حتى يفتحه صاحب الصلاحية، محفوظ)
    + قفل الروم برمز دخول (تعيين/تغيير/إلغاء، تحقق خادمي عند الدخول) */
 s.on('setChatLock457',({locked}={},ack)=>{
  const r=findRoom(s);const done=o=>{if(typeof ack==='function')ack(o);};
  if(!r||!canChatLock457(r,s.data.userId))return done({ok:false,error:'قفل/فتح محادثة التكست للمشرف أو صاحب الغرفة فقط 🔒'});
  if(!locked&&r.chatLocked&&!canUndoDecision470(r,s.data.userId,r.chatLockedBy470))return done({ok:false,error:'محادثة التكست قفلها صاحب صلاحية أعلى 🔒'}); /* 4.70 (121) */
  r.chatLocked=!!locked;r.chatLockedBy470=locked?s.data.userId:null;persistRoomMeta(r);sync(r);
  if(typeof roomLog==='function')roomLog(r,r.chatLocked?'chat-lock':'chat-unlock',s.data.name,'');
  io.to(r.id).emit('chat',{name:'🔒 الغرفة',text:r.chatLocked?'قفل صاحب الروم محادثة التكست 🔒':'فتح صاحب الروم محادثة التكست 🔓'});
  done({ok:true,chatLocked:r.chatLocked});});
 s.on('setRoomCode457',({code,clear}={},ack)=>{
  const r=findRoom(s);const done=o=>{if(typeof ack==='function')ack(o);};
  if(!r||!canPerm432(r,s.data.userId,'roomPass'))return done({ok:false,error:'رمز الروم لصاحب الغرفة، أو مشرف منحه صاحب الروم صلاحية كلمة مرور الروم 🔐'}); /* 4.78 */
  const _n457=Date.now();s.data.code457=(s.data.code457||[]).filter(t=>_n457-t<60000);
  if(s.data.code457.length>=10)return done({ok:false,error:'تغييرات رمز كثيرة بسرعة، انتظر شوي'});
  s.data.code457.push(_n457);
  if(clear===true){r.passHash=null;}
  else{const c=String(code||'').trim();
   if(c.length<6||c.length>50)return done({ok:false,error:'رمز الروم من 6 إلى 50 رقم/حرف 🔐'});
   r.passHash=hash(c);}
  persistRoomMeta(r);sync(r);broadcastRooms();
  if(typeof roomLog==='function')roomLog(r,r.passHash?'room-code-set':'room-code-clear',s.data.name,'');
  io.to(r.id).emit('chat',{name:'🔐 الغرفة',text:r.passHash?'انقفل الروم برمز دخول 🔐 اللي يدخل جديد يحتاج الرمز':'انلغى رمز دخول الروم 🔓 صار الدخول مفتوح'});
  done({ok:true,private:!!r.passHash});});
});
/* --- periodic: VIP/item expiry warnings, event start/end, pending orders --- */
let _v46TickBusy=false;
function v46Tick(){
 if(_v46TickBusy)return;_v46TickBusy=true;
 try{
  ensureV46();const now=Date.now();let changed=false;
  for(const u of db.users){
   if(u.vipExpiresAt&&u.vipExpiresAt<now&&vipLevel(u)===0&&(u.vip||0)>0&&!u.isAdmin){
    if(!u.vipExpiredNotifiedFor||u.vipExpiredNotifiedFor!==u.vipExpiresAt){
     u.vipExpiredNotifiedFor=u.vipExpiresAt;syncVipItems(u);
     notify(u.id,'انتهى اشتراك VIP وانشالت تجهيزاته 👑 جدّد من المتجر','vip');changed=true;}}
   else if(u.vipExpiresAt&&u.vipExpiresAt-now>0&&u.vipExpiresAt-now<3*86400000&&vipLevel(u)>=1){
    if(u.vipWarnedFor!==u.vipExpiresAt){u.vipWarnedFor=u.vipExpiresAt;
     notify(u.id,'اشتراك VIP ينتهي قريبًا (أقل من 3 أيام) 👑 جدّد من المتجر','vip');changed=true;}}
   pruneExpired(u);
  }
  for(const ev of (db.adminEvents||[])){
   if(ev.deleted||ev.paused)continue;
   if(!ev.startedNotified&&ev.startsAt<=now&&ev.endsAt>=now){
    ev.startedNotified=true;changed=true;
    if(now-ev.startsAt<10*60000)for(const u of db.users)if(eventVisible(ev,u))notify(u.id,'🎉 بدأت فعالية: '+ev.title,'event');}
   if(!ev.endedNotified&&ev.endsAt<now){
    ev.endedNotified=true;changed=true;
    if(now-ev.endsAt<10*60000)for(const uid of (ev.participants||[]))notify(uid,'انتهت فعالية '+ev.title+' 🎉 شكرًا لمشاركتك','event');}
  }
  expirePendingOrders();
  if(changed)save();
 }catch(e){console.error('v46 tick',e&&e.message);}
 _v46TickBusy=false;}
const _v46Timer=setInterval(v46Tick,60000);if(_v46Timer.unref)_v46Timer.unref();

// ===== Stage 4.7.0 audit fixes (23 Dec 2026) =====
function ensureV47(){
 ensureExt();if(typeof ensureV46==='function')ensureV46();
 for(const u of db.users){
  u.gender=u.gender||'';u.country=u.country||'';u.city=u.city||'';u.birthdate=u.birthdate||'';
  u.favPeople=Array.isArray(u.favPeople)?u.favPeople:[];
  u.profileViews=u.profileViews||0;
  u.profileViewLog=(u.profileViewLog&&typeof u.profileViewLog==='object')?u.profileViewLog:{};
  u.privacy=u.privacy||{};if(u.privacy.showDetails===undefined)u.privacy.showDetails=false;
 }
}
app.use((q,r,n)=>{try{ensureV47();}catch(e){}n();});
ensureV47();
/* 4) grant/revoke isAdmin: owner only, first admin protected */
app.post('/api/admin/set-admin',auth,ownerOnly,(q,r)=>{
 const t=byId(+q.body.id);if(!t)return r.status(404).json({error:'مستخدم غير موجود'});
 const make=!!q.body.isAdmin;
 if(t.id===db.firstAdminId)return r.status(403).json({error:'المدير الأول (المالك) محمي ولا تُسحب إدارته'});
 if(make===!!t.isAdmin)return r.json({ok:true,already:true,user:pub(t)});
 t.isAdmin=make;
 if(make){t.verified=true;t.suspended=false;if(db.staffRoles)delete db.staffRoles[t.id];if(db.staffPerms439)delete db.staffPerms439[t.id];} /* 4.69: ترقية لمدير عام تلغي منح الموظف */
 else{if(db.staffRoles)delete db.staffRoles[t.id];if(db.staffPerms439)delete db.staffPerms439[t.id];for(const rm of rooms){if(rm.mods)delete rm.mods[t.id];if(rm.modPerms)delete rm.modPerms[t.id];if(rm.micManage)delete rm.micManage[t.id];}for(const k in db.sessions)if(db.sessions[k]===t.id){delete db.sessions[k];if(db.sessionMeta)delete db.sessionMeta[k];}if(typeof disconnectSessions417==='function')disconnectSessions417(t.id,null);}
 logAdmin(q.user,make?'set-admin':'revoke-admin',t.username);if(typeof secLog417==='function')secLog417('perm-change',q.user.id,t.id,(make?'تعيين مدير عام':'سحب إدارة عامة')+' @'+t.username,q.ip,'high'); /* 4.70 (128) */
 if(typeof legacyGrantLog==='function')legacyGrantLog(q,t,make?'admin-grant':'admin-revoke',(make?'تعيين مدير ':'سحب إدارة ')+t.username);
 notify(t.id,make?'عينك مالك التطبيق مديرًا 👑':'سحب مالك التطبيق صلاحية الإدارة عنك','security');
 for(const sk of io.sockets.sockets.values())if(sk.data.userId===t.id){
  sk.data.isAdmin=make;sk.data.vip=vipLevel(t);sk.emit('vipUpdated',{vip:vipLevel(t)});}
 save();r.json({ok:true,user:pub(t)});});
/* 2) moderator reports list (panel) */
app.get('/api/admin/reports',auth,moderatorOrAdmin,(q,r)=>{
 const _canDm=isOwnerUser(q.user);const _off=Math.max(0,Math.min(5000,+q.query.offset||0));
 const _sorted=(db.reports||[]).slice().sort((a,b)=>(a.done?1:0)-(b.done?1:0)||b.at-a.at);
 r.json({total:(db.reports||[]).length,offset:_off,reports:_sorted.slice(_off,_off+100).map(x=>_canDm?x:Object.assign({},x,{dmText:undefined,dmMessageId:undefined,roomText:undefined,roomMessageId:undefined})),
  pendingMoments:(db.moments||[]).filter(m=>m.status==='pending').length,
  role:q.user.isAdmin?'admin':((db.staffRoles||{})[q.user.id]||'')});});
/* 5) own verification request status */
app.get('/api/verify/status',auth,(q,r)=>{
 ensureExt();
 const req=(db.verifyReqs||[]).find(x=>x.userId===q.user.id)||null;
 r.json({verified:!!q.user.verified||!!q.user.isAdmin,request:req});});
/* 16) favourite people */
app.post('/api/fav-person',auth,(q,r)=>{
 const t=byId(+q.body.id);
 if(!t||t.id===q.user.id)return r.status(400).json({error:'مستخدم غير موجود'});
 if((t.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(t.id))
  return r.status(403).json({error:'لا يمكن مع الحظر'});
 q.user.favPeople=q.user.favPeople||[];
 const i=q.user.favPeople.indexOf(t.id);
 if(i>=0)q.user.favPeople.splice(i,1);else q.user.favPeople.push(t.id);
 save();r.json({ok:true,favorite:i<0,favPeople:q.user.favPeople});});
app.get('/api/fav-people',auth,(q,r)=>{
 const online=new Set();for(const sk of io.sockets.sockets.values())if(sk.data.userId)online.add(sk.data.userId);
 r.json({people:(q.user.favPeople||[]).map(id=>byId(id)).filter(Boolean)
  .filter(u=>!((u.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(u.id)))
  .sort((a,b)=>vipLevel(b)-vipLevel(a))
  .map(u=>Object.assign(pub(u),{online:onlineVisible465(u)&&online.has(u.id)}))});}); /* 4.69 (112): المفضلة تحترم الحظر */
/* 18) invite a friend to quiz/word (like ludo invite) */
io.on('connection',s=>{
 s.on('gameInvite',({userId,game}={})=>{
  const room=findRoom(s);if(!room||!room.users[s.id]||!s.data.userId||!userId)return;
  if(!['quiz','word','ludo','domino'].includes(game))return;
  if(typeof gameEnabled==='function'&&!gameEnabled(game))
   return s.emit('roomError','هذه اللعبة موقوفة من الإدارة مؤقتًا');
  const t=byId(+userId);if(!t)return;
  if((t.blocked||[]).includes(s.data.userId)||((byId(s.data.userId)||{}).blocked||[]).includes(t.id))return;
  if(typeof privacyModeAllowed418==='function'&&!privacyModeAllowed418(byId(s.data.userId),t,(t.privacy&&t.privacy.roomInviteFrom)||'all'))return;
  const gname={quiz:'لعبة الأسئلة 🎮',word:'تخمين الكلمة 🔤',ludo:'لودو 🎲',domino:'دومينو 🁢'}[game];
  if(!acctRate468('invite:'+s.data.userId,10,60000))return;notify(t.id,s.data.name+' دعاك تلعب '+gname+' بغرفة '+room.name,'invite');
  for(const x of io.sockets.sockets.values())if(x.data.userId===t.id)
   x.emit('gameInvite',{from:s.data.name,game,roomId:room.id,roomName:room.name});});
});


// ===== Stage 4.9.0 audit fixes (23 Dec 2026, third review) =====
function trimDms(){ // per-conversation retention instead of one global cap
 const counts={};const keep=new Array(db.dms.length).fill(true);
 for(let i=db.dms.length-1;i>=0;i--){const m=db.dms[i];
  const k=m.groupId?('g'+m.groupId):('u'+Math.min(m.from||0,m.to||0)+':'+Math.max(m.from||0,m.to||0));
  counts[k]=(counts[k]||0)+1;if(counts[k]>2000)keep[i]=false;}
 if(keep.some(x=>!x))db.dms=db.dms.filter((_,i)=>keep[i]);}
const validVideo=v=>{if(!(typeof v==='string'&&v.length<2500000&&/^data:video\/(mp4|webm|quicktime);base64,[A-Za-z0-9+/=]+$/.test(v)))return false;
 const type=v.slice(11,v.indexOf(';'));const h=_magicHead418(v);if(_polyglot472(v))return false;
 if(type==='webm')return _is418(h,[0x1a,0x45,0xdf,0xa3]);
 return _ascii418(h,'ftyp',4);};
function eventActivity(userId,points){try{const now=Date.now();
 for(const ev of (db.adminEvents||[])){if(ev.deleted||ev.paused||ev.startsAt>now||ev.endsAt<now)continue;
  if(!(ev.participants||[]).includes(userId))continue;
  ev.scores=ev.scores||{};const day=new Date(now).toISOString().slice(0,10);
  ev.dailyScores=ev.dailyScores||{};const dk=userId+':'+day;
  if((ev.dailyScores[dk]||0)>=100)continue;
  const add=Math.min(points,100-(ev.dailyScores[dk]||0));
  ev.dailyScores[dk]=(ev.dailyScores[dk]||0)+add;
  ev.scores[userId]=(ev.scores[userId]||0)+add;}
 }catch(e){}}
/* presence status + level/badge progress + unified privileges */
app.post('/api/me/presence',auth,(q,r)=>{const v=clean(q.body.status,20);
 if(!['available','busy','away','invisible'].includes(v))return r.status(400).json({error:'حالة غير صالحة'});
 q.user.presenceStatus=v;save();r.json({ok:true,presenceStatus:v});});
app.get('/api/me/progress',auth,(q,r)=>{const u=q.user;const lvl=levelOf(u);
 const curXp=Math.pow(lvl-1,2)*((db.levelCfg439&&db.levelCfg439.xpDivisor)||100),nextXp=Math.pow(lvl,2)*((db.levelCfg439&&db.levelCfg439.xpDivisor)||100);
 const sent=db.gifts.filter(g=>g.fromId===u.id&&g.type==='gift').length;
 const sup=db.gifts.filter(g=>g.fromId===u.id&&g.type==='support').reduce((a,g)=>a+(g.cost||0),0);
 r.json({level:lvl,xp:u.xp||0,curXp,nextXp,remaining:Math.max(0,nextXp-(u.xp||0)),
  pct:Math.min(100,Math.round(((u.xp||0)-curXp)/Math.max(1,nextXp-curXp)*100)),
  badges:BADGE_DEFS.map(b=>{const cur=b.xp?(u.xp||0):b.gifts?sent:sup;const goal=b.xp||b.gifts||b.support||1;
   return {id:b.id,name:b.name,icon:b.icon,cur,goal,earned:(u.badges||[]).includes(b.id),pct:Math.min(100,Math.round(cur/goal*100))};})});});
app.get('/api/me/privileges',auth,(q,r)=>{const u=q.user;ensureExt();pruneExpired(u);
 const items=(u.ownedItems||[]).map(g=>{const it=shopItemById(g.itemId);
  return {itemId:g.itemId,name:it?it.name:g.itemId,icon:it?it.icon:'🎁',kind:it?it.kind:'',expiresAt:g.expiresAt||null,source:g.source||''};});
 const log=(db.grantLog||[]).filter(g=>g.toId===u.id).map(g=>({kind:'grant',action:g.action,type:g.type,detail:g.detail,reason:g.reason,by:g.byName,at:g.at}));
 r.json({vip:vipLevel(u),vipExpiresAt:u.vipExpiresAt||null,hostBadge:!!u.hostBadge,verified:!!u.verified||!!u.isAdmin,
  items,log:log.sort((a,b)=>b.at-a.at).slice(0,100)});});
/* export my data (no password hash, no session tokens) */
app.post('/api/me/export',auth,(q,r)=>{if(totpSelf460(q,r,'data-export'))return;const _pge469=pwGate468(q,q.body.password,'data-export');if(!_pge469.ok)return r.status(_pge469.locked?429:403).json({error:_pge469.locked?'محاولات كثيرة غلط، انتظر 10 دقائق':'تصدير بياناتك يحتاج تأكيد كلمة السر 🔐'});q._exportOk=true;exportData417(q,r);}); /* 4.69 (115) */
app.get('/api/me/export',auth,(q,r)=>r.status(403).json({error:'تصدير بياناتك يحتاج تأكيد كلمة السر 🔐',needStepUp:true}));
/* backup recovery codes (local, hashed, shown once) + recover with code */
app.post('/api/me/backup-codes',auth,(q,r)=>{
 if(totpSelf460(q,r,'backup-codes'))return;
 {const _pg=pwGate468(q,q.body.password,'account-sensitive');if(!_pg.ok)return r.status(_pg.locked?429:403).json({error:_pg.locked?'محاولات كثيرة غلط، انتظر 10 دقائق':'كلمة السر غلط'});}
 const codes=[];q.user.backupCodesHash=[];
 for(let i=0;i<8;i++){const c=crypto.randomBytes(10).toString('hex').toUpperCase().replace(/(.{5})(.{5})(.{5})(.{5})/,'$1-$2-$3-$4');
  codes.push(c);q.user.backupCodesHash.push(hash(c));}
 if(typeof secLog417==='function')secLog417('backup-codes-gen',q.user.id,q.user.id,'توليد رموز استعادة جديدة (أُلغيت القديمة)',q.ip,'warn');notify(q.user.id,'تم توليد رموز استعادة جديدة لحسابك وأُلغيت القديمة 🔐','security');save();r.json({ok:true,codes,note:'احفظها بمكان آمن، لن تظهر مرة ثانية. كل رمز يُستخدم مرة واحدة لاستعادة الحساب.'});});
app.post('/api/recover/code',(q,r)=>{const idf=clean(q.body.identifier,60).toLowerCase();
 const _rk='recover|'+(q.ip||'')+'|'+idf;if(typeof loginBlocked==='function'&&loginBlocked(_rk)){if(typeof secLogThrottle470==='function')secLogThrottle470('rcb|'+_rk,'recover-blocked',null,null,'محاولة استعادة أثناء القفل (معرّف مجرّب #'+(typeof identHash470==='function'?identHash470(idf):'')+')',q.ip,'warn');return r.status(429).json({error:'محاولات كثيرة، انتظر 10 دقائق'});} /* 4.70 (125) */
 const code=clean(q.body.code,30).toUpperCase();const np=String(q.body.newPassword||'');
 if(np.length<8||np.length>128||_COMMON_PW454.has(np.toLowerCase()))return r.status(400).json({error:'كلمة سر جديدة قوية 8 أحرف على الأقل ومو شائعة'});
 const u=db.users.find(x=>x.username===idf||(x.email&&x.email.toLowerCase()===idf)||x.phone===normalizePhone(idf)||String(x.id)===idf);
 const _rak=u?'recover|acct|'+u.id:null;
 if(_rak&&typeof loginBlocked==='function'&&loginBlocked(_rak)){if(typeof secLogThrottle470==='function')secLogThrottle470('rcb|'+_rak,'recover-blocked',u.id,u.id,'محاولة استعادة أثناء قفل الحساب',q.ip,'warn');return r.status(429).json({error:'محاولات كثيرة، انتظر 10 دقائق'});} /* 4.70 (125) */
 if(!u||!Array.isArray(u.backupCodesHash)||!u.backupCodesHash.length){if(typeof loginFail==='function'){loginFail(_rk);if(_rak)loginFail(_rak);}if(typeof secLog417==='function')secLog417('recover-fail',u?u.id:null,u?u.id:null,'محاولة استعادة فاشلة ('+(u?'لا رموز استعادة':'حساب غير موجود')+'، معرّف مجرّب #'+(typeof identHash470==='function'?identHash470(idf):'')+')',q.ip,'warn');return r.status(400).json({error:'بيانات الاستعادة غلط'});} /* 4.70 (125) */
 const i=u.backupCodesHash.findIndex(h=>verify(code,h));
 if(i<0){if(typeof loginFail==='function'){loginFail(_rk);if(_rak)loginFail(_rak);}if(typeof secLog417==='function')secLog417('recover-code-fail',null,u.id,'رمز استعادة غلط',q.ip,'high');return r.status(403).json({error:'بيانات الاستعادة غلط'});}
 if(typeof secLog417==='function')secLog417('recover-code-ok',u.id,u.id,'استعادة حساب برمز احتياطي',q.ip,'high');
 u.backupCodesHash.splice(i,1);u.pass=hash(np);
 const _hadTotp=!!u.totpEnabled;u.totpEnabled=false;u.totpSecret=null;u.totpPending=null;
 if(db.totpFails)delete db.totpFails[u.id];
 for(const k in db.sessions)if(db.sessions[k]===u.id){tombstone477(k,u.id,'recover',q.ip);delete db.sessions[k];if(db.sessionMeta)delete db.sessionMeta[k];}clearSessionCookies477(q,r);
 if(typeof disconnectSessions417==='function')disconnectSessions417(u.id,null);
 if(_hadTotp&&typeof secLog417==='function')secLog417('recover-totp-disabled',u.id,u.id,'استعادة برمز احتياطي عطّلت التحقق بخطوتين المفقود',q.ip,'high');
 notify(u.id,'تمت استعادة حسابك برمز احتياطي وتغيير كلمة السر'+(_hadTotp?' وتعطيل التحقق بخطوتين — فعّله من جديد من الأمان':'')+' 🔐','security');
 save();r.json({ok:true,remaining:u.backupCodesHash.length,totpDisabled:_hadTotp,note:_hadTotp?'عُطّل التحقق بخطوتين، فعّله من جديد بعد الدخول':undefined});});
/* moments: edit own post/privacy, comment like/report */
app.post('/api/moments/edit',auth,(q,r)=>{const m=momentById(q.body.id);
 if(!m)return r.status(404).json({error:'المنشور غير موجود'});
 if(m.userId===db.firstAdminId&&m.userId!==q.user.id)return r.status(403).json({error:'منشور مالك التطبيق محمي'});
 if(m.userId!==q.user.id)return r.status(403).json({error:'تعديل المنشور لصاحبه فقط'}); /* 4.69 */
 if(q.body.text!==undefined){const t=s2clean(q.body.text,1000);const ab=abuseCheck(q.user.id,t);if(ab)return r.status(400).json({error:ab});m.text=t;}
 if(q.body.privacy&&['public','followers','friends','private'].includes(q.body.privacy))m.privacy=q.body.privacy;
 m.editedAt=Date.now();save();r.json({ok:true,moment:momentPub(m,q.user)});});
app.post('/api/moments/comment-like',auth,(q,r)=>{const m=momentById(q.body.id);
 if(!m||!momentVisible(m,q.user))return r.status(404).json({error:'المنشور غير موجود'});
 const c=(m.comments||[]).find(x=>x.id===clean(q.body.commentId,60));
 if(!c)return r.status(404).json({error:'التعليق غير موجود'});
 c.likes=c.likes||[];const i=c.likes.indexOf(q.user.id);
 if(i>=0)c.likes.splice(i,1);else c.likes.push(q.user.id);
 save();r.json({ok:true,likes:c.likes.length,likedByMe:i<0});});
app.post('/api/moments/comment-report',auth,(q,r)=>{const m=momentById(q.body.id);
 if(!m||!momentVisible(m,q.user))return r.status(404).json({error:'المنشور غير موجود'});
 const c=(m.comments||[]).find(x=>x.id===clean(q.body.commentId,60));
 if(!c)return r.status(404).json({error:'التعليق غير موجود'});
 if(c.userId===q.user.id)return r.status(400).json({error:'ما تقدر تبلّغ عن تعليقك'});
 if((db.reports||[]).some(x=>!x.done&&x.from===q.user.id&&x.commentId===c.id))
  return r.status(400).json({error:'بلّغت عنه أصلًا، الإدارة بتراجعه'});
 if(!reportRate468(q.user))return r.status(429).json({error:'بلاغات كثيرة، انتظر شوي'});
 db.reports.unshift({id:Date.now()+Math.random(),from:q.user.id,fromName:q.user.name,about:c.userId,
  targetType:'moment-comment',targetId:m.id,commentId:c.id,roomText:clean(c.text||'',200),reason:clean(q.body.reason,200)||'تعليق مسيء',
  status:'جديد',done:false,at:Date.now()});
 trimReports468();notifyModerators468('بلاغ جديد عن تعليق 🚩');
 save();r.json({ok:true});});
/* family pinned announcement + chat report */
app.post('/api/families/pin',auth,(q,r)=>{const f=famById(q.body.familyId);
 if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 const me=f.members.find(m=>m.userId===q.user.id);
 if(!me||!['leader','deputy','mod'].includes(me.role))return r.status(403).json({error:'التثبيت لقيادة العائلة'});
 f.pinned=clean(q.body.text,300);save();r.json({ok:true,pinned:f.pinned});});
/* owner grant log search/pagination */
app.get('/api/owner/grant-log',auth,ownerOnly,(q,r)=>{const s=clean(q.query.q,60).toLowerCase();
 const off=Math.max(0,Math.floor(+q.query.offset||0));
 const all=(db.grantLog||[]).filter(g=>!s||(g.toName||'').toLowerCase().includes(s)||(g.toUsername||'').includes(s)||String(g.toId)===s||(g.detail||'').toLowerCase().includes(s));
 r.json({total:all.length,log:all.slice(off,off+100)});});
/* DM typing + edit (15 min) */
io.on('connection',s=>{
 s.on('dmTyping',({toUserId}={})=>{if(!s.data.userId||!toUserId)return;
   const _nowT=Date.now();if(s.data._dmTypingAt&&_nowT-s.data._dmTypingAt<2500)return;s.data._dmTypingAt=_nowT;
   const _me=byId(s.data.userId),_t=byId(+toUserId);
   if(!_me||!_t||dmDenyReason(_me,_t)||(_t.mutedChats||[]).includes('u'+s.data.userId))return; /* 4.79: الكتم يوقف مؤشر الكتابة */
  for(const x of io.sockets.sockets.values())if(x.data.userId===+toUserId)
   x.emit('dmTyping',{fromUserId:s.data.userId,name:s.data.name});});
 s.on('dmEdit',({id,text}={},ack)=>{const done=r=>{if(typeof ack==='function')ack(r);};
  if(!s.data.userId)return done({ok:false,error:'سجل دخولك'});
  const m=db.dms.find(x=>String(x.id)===String(id||''));
  if(!m||m.from!==s.data.userId)return done({ok:false,error:'الرسالة غير موجودة'});
  if((m.deletedFor||[]).includes(s.data.userId)||(m.to&&(m.deletedFor||[]).includes(m.to)))return done({ok:false,error:'الرسالة محذوفة'}); /* 4.79: المحذوفة لا تُحيا بالتعديل */
  if(m.groupId){const _g479=(db.groupChats||[]).find(g=>g.id===m.groupId);if(!_g479||!_g479.members.includes(s.data.userId))return done({ok:false,error:'غير مصرح'});} /* 4.79: عضوية حالية */
  else{const _me479=byId(s.data.userId),_t479=byId(m.to);if(!_me479||!_t479||(_me479.blocked||[]).includes(m.to)||(_t479.blocked||[]).includes(s.data.userId))return done({ok:false,error:'ما تقدر تعدّل مع الحظر 🚫'});} /* 4.79: التعديل لا يتجاوز الحظر */
  if(Date.now()-m.at>15*60000)return done({ok:false,error:'انتهت مهلة التعديل (15 دقيقة)'});
  const t=clean(text,1000);if(!t)return done({ok:false,error:'رسالة فاضية'});
  const ab=abuseCheck(s.data.userId,t);if(ab)return done({ok:false,error:ab});
  const _lb479=linkBlock468(byId(s.data.userId),t);if(_lb479)return done({ok:false,error:_lb479}); /* 4.79 */
  m.text=t;m.editedAt=Date.now();save();
  for(const x of io.sockets.sockets.values()){const _xu=byId(x.data.userId);
   if(m.groupId){if(x.data.userId!==s.data.userId&&!(_xu&&groupMsgVisible479(m,_xu)))continue;}
   else if(x.data.userId!==m.to&&x.data.userId!==m.from)continue;
   x.emit('dmEdited',{id:m.id,groupId:m.groupId||null,text:t,editedAt:m.editedAt});}
  done({ok:true,id:m.id,editedAt:m.editedAt});});
});
/* auto-settle pending Moyasar orders hourly (server-verified only) */
let _settleBusy=false;
function settleCandidates(limit){
 const withPay=db.orders.filter(o=>o.paymentId);
 const pending=withPay.filter(o=>['pending','expired','failed','cancelled'].includes(o.status))
  .sort((a,b)=>(a.lastCheckedAt||a.created||0)-(b.lastCheckedAt||b.created||0));
 const paid=withPay.filter(o=>o.status==='paid')
  .sort((a,b)=>(a.lastCheckedAt||0)-(b.lastCheckedAt||0)); // rotation: least-recently checked first
 return pending.concat(paid).slice(0,limit||20);}
async function autoSettlePending(){if(!MOY_ON||_settleBusy)return;_settleBusy=true;
 try{for(const o of settleCandidates(20)){try{await settleOrderFromMoyasar(o);}catch(e){}}
  expirePendingOrders();}catch(e){}finally{_settleBusy=false;}}
const _settleTimer=setInterval(autoSettlePending,3600000);if(_settleTimer.unref)_settleTimer.unref();
const _settleBoot=setTimeout(autoSettlePending,20000);if(_settleBoot.unref)_settleBoot.unref();



/* ===== Stage 4.10.0: professional coin wallet ===== */
function walletDelta(x){
 let c=0,d=0;
 if(x.coinsDelta!==undefined||x.diamondsDelta!==undefined){c=x.coinsDelta||0;d=x.diamondsDelta||0;}
 else if(x.kind==='convert'){const a=x.amount||0;if(x.dir==='dia2coins'){c=a*10;d=-a;}else if(x.dir==='coins2dia'){c=-a*12;d=a;}}
 else if(x.kind==='shop'||x.kind==='vip-renew'){const pr=x.price||0;if(x.currency==='diamonds')d=-pr;else c=-pr;}
 else if(x.amount!==undefined){if(x.currency==='diamonds')d=x.amount;else c=x.amount;}
 return{coins:c,diamonds:d};}
const WALLET_KIND_AR={purchase:'شحن 💳','manual-topup':'شحن يدوي 🏦',refund:'استرداد ↩️','gift-sent':'هدية مرسلة 🎁','gift-received':'هدية مستلمة 🎁','support-sent':'دعم مرسل 💎','support-received':'دعم مستلم 💎',admin:'تعديل إدارة','admin-edit':'تعديل إدارة','owner-grant':'منح المالك 👑','owner-revoke':'خصم المالك 👑','owner-adjust':'تعديل المالك 👑',shop:'شراء من المتجر 🛍️',convert:'تحويل عملات 🔄',daily:'مكافأة يومية 🎉','daily-event':'فعالية اليوم 🎉',task:'مهمة ✅',event:'فعالية 🎉','vip-renew':'تجديد VIP 👑','withdraw-request':'طلب سحب 💸','withdraw-approved':'موافقة سحب 💸','withdraw-transferring':'سحب قيد التحويل 💸','withdraw-completed':'سحب مكتمل 💸','withdraw-rejected':'سحب مرفوض 💸','transfer-out':'تحويل لمستخدم ↪️','transfer-in':'تحويل من مستخدم ↩️','level-reward':'مكافأة مستوى ⭐','earn-rejected':'أرباح مرفوضة','manual-topup-reverse':'عكس شحن يدوي ↩️','earn-approved':'اعتماد أرباح ✅','earn-clawback':'استرداد أرباح ↩️','gift-reversal':'عكس هدية ↩️','withdraw-cancel':'إلغاء سحب 💸','restore-adjust':'تسوية استعادة 🛡️'};
app.get('/api/wallet/pro',auth,(q,r)=>{
 const uid=q.user.id;
 const logs=(db.balanceLog||[]).filter(x=>x.userId===uid);
 let coinsEarned=0,coinsSpent=0,diamondsEarned=0,diamondsSpent=0,refundedCoins=0,refundedDiamonds=0,purchaseCoins=0,purchaseDiamonds=0;
 const tx=logs.map(x=>{const dl=walletDelta(x);
  if(x.kind==='refund'){refundedCoins+=-dl.coins;refundedDiamonds+=-dl.diamonds;}
  else if(x.kind==='purchase'){purchaseCoins+=dl.coins;purchaseDiamonds+=dl.diamonds;coinsEarned+=dl.coins;diamondsEarned+=dl.diamonds;}
  else if(x.kind!=='convert'){if(dl.coins>0)coinsEarned+=dl.coins;else coinsSpent+=-dl.coins;
   if(dl.diamonds>0)diamondsEarned+=dl.diamonds;else diamondsSpent+=-dl.diamonds;}
  const ord=x.orderId?db.orders.find(o=>o.id===x.orderId):null;
  return{id:String(x.id),kind:x.kind||'balance',kindAr:WALLET_KIND_AR[x.kind]||'عملية رصيد',
   label:x.title||x.itemName||WALLET_KIND_AR[x.kind]||'عملية رصيد',
   coinsDelta:dl.coins,diamondsDelta:dl.diamonds,earnDelta:x.earnDelta||0,amount:x.amount!==undefined?x.amount:Math.abs(x.earnDelta||dl.coins||0),at:x.at||0,
   status:x.kind==='refund'?'refunded':(/^withdraw-/.test(x.kind||'')?x.kind.replace('withdraw-',''):(x.status||'done')),ref:x.orderId||x.manualRequestId||String(x.id),
   paymentId:ord?(ord.paymentId||null):null,amount:(x.kind==='purchase'||x.kind==='refund')?(x.amount!==undefined?x.amount:(ord?ord.amount:null)):(x.earnDelta?Math.abs(x.earnDelta):null), /* 4.64 */
   otherName:x.otherName||'',reason:x.reason||'',by:x.by||'',spendSplit480:x.spendSplit480||null, /* 4.80: تدقيق دلاء الصرف */
   balanceAfter:(x.coins!==undefined||x.diamonds!==undefined)?{coins:x.coins||0,diamonds:x.diamonds||0}:null};});
 const loggedOrders=new Set(logs.map(x=>x.orderId).filter(Boolean));
 for(const o of db.orders.filter(o=>o.userId===uid)){
  if(loggedOrders.has(o.id))continue;
  if(o.status==='paid'){coinsEarned+=o.coins||0;diamondsEarned+=o.diamonds||0;}
  tx.push({id:o.id,kind:'order',kindAr:o.status==='paid'?'شحن 💳':o.status==='refunded'?'استرداد ↩️':'طلب دفع 💳',
   label:o.title,coinsDelta:o.status==='paid'?(o.coins||0):0,diamondsDelta:o.status==='paid'?(o.diamonds||0):0,
   amount:o.amount,currency:o.currency,at:o.status==='refunded'?(o.refundedAt||o.paidAt||o.created||0):(o.paidAt||o.created||0),
   status:o.status,ref:o.id,paymentId:o.paymentId||null,otherName:'',reason:o.refundReason||'',by:'moyasar',balanceAfter:null});}
 const _arcU481=(db.ledgerArchive481&&db.ledgerArchive481.byUser&&db.ledgerArchive481.byUser[uid])||null; /* 4.81 (10): إجماليات المحفظة تشمل المؤرشف */
 if(_arcU481&&_arcU481.totals){coinsEarned+=_arcU481.totals.coinsEarned||0;coinsSpent+=_arcU481.totals.coinsSpent||0;
  diamondsEarned+=_arcU481.totals.diamondsEarned||0;diamondsSpent+=_arcU481.totals.diamondsSpent||0;
  refundedCoins+=_arcU481.totals.refundedCoins||0;refundedDiamonds+=_arcU481.totals.refundedDiamonds||0;
  purchaseCoins+=_arcU481.totals.purchaseCoins||0;purchaseDiamonds+=_arcU481.totals.purchaseDiamonds||0;}
 coinsEarned=Math.max(0,coinsEarned);diamondsEarned=Math.max(0,diamondsEarned);
 tx.sort((a,b)=>b.at-a.at);
 const filter=clean(q.query.filter,20)||'all';
 const group=t=>{if(t.kind==='refund')return 'refund';
  if(t.kind==='order'||t.kind==='purchase'||t.kind==='manual-topup')return 'charge';
  if(/^(gift|support)-sent$/.test(t.kind))return 'gift-sent';
  if(/^(gift|support)-received$/.test(t.kind))return 'gift-received';
  if(t.kind==='convert')return 'convert';
  if(t.kind==='shop'||t.kind==='vip-renew')return 'shop';
  if(/^owner-/.test(t.kind)||t.kind==='admin'||t.kind==='admin-edit')return 'owner';
  if(['daily','daily-event','task','event'].includes(t.kind))return 'rewards';
  if(t.coinsDelta<0||t.diamondsDelta<0)return 'spent';
  return 'earned';};
 const search=clean(q.query.q,80).toLowerCase();
 let filtered=filter==='all'?tx:filter==='earned'?tx.filter(t=>t.kind!=='convert'&&t.kind!=='refund'&&(t.coinsDelta>0||t.diamondsDelta>0))
  :filter==='spent'?tx.filter(t=>t.kind!=='convert'&&t.kind!=='refund'&&(t.coinsDelta<0||t.diamondsDelta<0))
  :tx.filter(t=>group(t)===filter);
 if(search)filtered=filtered.filter(t=>[t.ref,t.paymentId,t.otherName,t.reason,t.label,t.kindAr].some(v=>String(v||'').toLowerCase().includes(search)));
 const offset=Math.max(0,Math.floor(+q.query.offset||0));
 const limit=Math.max(1,Math.min(100,Math.floor(+q.query.limit||40)));
 const charges=db.orders.filter(o=>o.userId===uid&&(o.status==='paid'||o.status==='refunded')&&o.paidAt)
  .sort((a,b)=>(b.paidAt||0)-(a.paidAt||0)); // by successful charge date
 const dupPays=db.orders.filter(o=>o.userId===uid).flatMap(o=>(o.duplicatePayments||[]).map(x=>Object.assign({orderId:o.id},x)));
 const wrongPays=db.orders.filter(o=>o.userId===uid).flatMap(o=>(o.wrongPayments||[]).map(x=>Object.assign({orderId:o.id},x)));
 r.json({coins:q.user.coins||0,diamonds:q.user.diamonds||0,vip:vipLevel(q.user),
  paymentEnabled:MOY_ON,testMode:MOY_TEST,packages:packagesList(),
  lastCharge:charges.length?orderPub(charges[0]):null,
  totals:{coinsEarned,coinsSpent,diamondsEarned,diamondsSpent,refundedCoins,refundedDiamonds,purchaseCoins,purchaseDiamonds,duplicatePayments:dupPays.length,duplicateAmount:dupPays.reduce((a,x)=>a+(x.amount||0),0),wrongAmountPayments:wrongPays.length},
  tx:filtered.slice(offset,offset+limit),txTotal:filtered.length,txOffset:offset,txFilter:filter,
  ledgerArchived481:_arcU481?{entries:_arcU481.entries||0,note:'قيود أقدم مؤرشفة خارج السجل النشط — إجمالياتها محسوبة أعلاه'}:null,
  orders:db.orders.filter(o=>o.userId===uid).sort((a,b)=>(b.created||0)-(a.created||0)).slice(0,50).map(o=>orderPub(o)),
  manualTopup:(typeof manualTopupFor==='function'?manualTopupFor(q.user):null),
  note:'العملات المشتراة للاستخدام داخل التطبيق وليست قابلة للسحب. أرباح الهدايا المعتمدة قابلة لطلب السحب حسب الشروط. الإجماليات حسب سجل العمليات المحفوظ.'});});
app.get('/api/owner/packages',auth,ownerOnly,(q,r)=>r.json({packages:packagesList(true),paymentEnabled:MOY_ON}));
app.post('/api/owner/package-save',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;
 ensureExt();
 const id=clean(q.body.id,40).toLowerCase().replace(/[^a-z0-9_-]/g,'');
 if(!/^[a-z0-9][a-z0-9_-]{1,39}$/.test(id))return r.status(400).json({error:'معرف الباقة: أحرف إنجليزية وأرقام فقط'});
 const title=clean(q.body.title,60);if(!title)return r.status(400).json({error:'اكتب اسم الباقة'});
 let amount;
 if(q.body.amountUsdCents!==undefined&&q.body.amount===undefined){const c=Number(q.body.amountUsdCents);
  if(!Number.isInteger(c)||!(c>=100&&c<=2666667))return r.status(400).json({error:'السعر بالدولار: $1 على الأقل وبسنتات صحيحة — ما انحفظ شي'});
  amount=sarHalalasFromUsdCents(c);}
 else{amount=Number(q.body.amount);
  if(!Number.isInteger(amount)||!(amount>=100&&amount<=10000000))return r.status(400).json({error:'السعر غير صحيح — $1 على الأقل — ما انحفظ شي'});}
 const num=(v,max)=>Number(v||0);
 const _nums=[[q.body.coins,10000000],[q.body.bonusCoins,10000000],[q.body.diamonds,1000000],[q.body.bonusDiamonds,1000000],[q.body.vip,10],[q.body.durationDays===undefined?30:q.body.durationDays,3650]];
 if(_nums.some(([v,max])=>!Number.isInteger(Number(v||0))||Number(v||0)<0||Number(v||0)>max))
  return r.status(400).json({error:'كميات الباقة أعداد صحيحة ضمن الحد — السالب والكسور مرفوضة، ما انقصّ شي'});
 if(Number(q.body.vip||0)>0&&Number(q.body.durationDays===undefined?30:q.body.durationDays)<1)
  return r.status(400).json({error:'باقة VIP لازم مدتها يوم على الأقل'});
 const pkg={id,title,desc:clean(q.body.desc,160),icon:clean(q.body.icon,8)||'🪙',amount,currency:'SAR',
  coins:num(q.body.coins,10000000),bonusCoins:num(q.body.bonusCoins,10000000),
  diamonds:num(q.body.diamonds,1000000),bonusDiamonds:num(q.body.bonusDiamonds,1000000),
  vip:num(q.body.vip,10),
  durationDays:q.body.durationDays===undefined?30:num(q.body.durationDays,3650),
  offerStartsAt:Math.max(0,Math.floor(+q.body.offerStartsAt||0)),offerEndsAt:Math.max(0,Math.floor(+q.body.offerEndsAt||0)),
  hidden:!!q.body.hidden};
 if(pkg.offerEndsAt&&pkg.offerStartsAt&&pkg.offerEndsAt<pkg.offerStartsAt)return r.status(400).json({error:'نهاية العرض قبل بدايته'});
 if(!pkg.coins&&!pkg.bonusCoins&&!pkg.diamonds&&!pkg.bonusDiamonds&&!pkg.vip)
  return r.status(400).json({error:'الباقة لازم تعطي كوينز أو ماسات أو VIP'});
 if(PACKAGES.some(p=>p.id===id)){
  if(db.packageOverrides[id]&&db.packageOverrides[id].deleted&&q.body.restore!==true)
   return r.status(409).json({error:'هذه الباقة محذوفة — استخدم زر الاسترجاع، الإخفاء/الحفظ العادي ما يرجّعها'});
  db.packageOverrides[id]=Object.assign({},pkg);delete db.packageOverrides[id].id;delete db.packageOverrides[id].deleted;}
 else{const i=db.customPackages.findIndex(p=>p.id===id);
  if(i>=0)db.customPackages[i]=pkg;else db.customPackages.push(pkg);}
 db.packagePrices[id]=amount;
 logAdmin(q.user,'package-save',id+' '+title+' $'+(usdCentsFromSarHalalas(amount)/100));save();
 r.json({ok:true,package:pkgNorm(pkg),packages:packagesList(true)});});
app.post('/api/owner/package-delete',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;
 ensureExt();const id=clean(q.body.id,40).toLowerCase().replace(/[^a-z0-9_-]/g,'');
 if(q.body.confirm!==true)return r.status(400).json({error:'لازم تأكيد الحذف'});
 if(PACKAGES.some(p=>p.id===id)){db.packageOverrides[id]=Object.assign({},db.packageOverrides[id]||{},{deleted:true});}
 else{const before=db.customPackages.length;db.customPackages=db.customPackages.filter(p=>p.id!==id);
  if(db.customPackages.length===before)return r.status(404).json({error:'الباقة غير موجودة'});}
 delete db.packagePrices[id];
 logAdmin(q.user,'package-delete',id);save();
 r.json({ok:true,packages:packagesList(true)});});
app.post('/api/owner/wallet-adjust',auth,ownerOnly,(q,r)=>{
 const t=byId(+q.body.id);if(!t)return r.status(404).json({error:'المستخدم غير موجود، تأكد من ID'});
 if(idem(q,r))return;
 const reason=clean(q.body.reason,200);
 if(reason.length<2)return r.status(400).json({error:'اكتب سبب المنح/الخصم'});
 if(q.body.confirm!==true)return r.status(400).json({error:'لازم تأكيد العملية'});
 const dc=Number(q.body.coins||0),dd=Number(q.body.diamonds||0);
 if(!Number.isInteger(dc)||!Number.isInteger(dd)||Math.abs(dc)>1000000||Math.abs(dd)>100000)
  return r.status(400).json({error:'كمية صحيحة ضمن الحد (كوينز ±1,000,000، ماسات ±100,000) — ما انقصّ شي'});
 if(!dc&&!dd)return r.status(400).json({error:'اكتب كمية كوينز أو ماسات (+منح / -خصم)'});
 if((t.coins||0)+dc<0||(t.diamonds||0)+dd<0)return r.status(400).json({error:'الخصم أكبر من رصيده'});
 const beforeCoins=t.coins||0,beforeDiamonds=t.diamonds||0;finReconcile438(t);finDiaWallet440(t);
 if((dc<0||dd<0)&&typeof finOwnerDebit447==='function')finOwnerDebit447(t,Math.max(0,-dc),Math.max(0,-dd));t.coins=beforeCoins+dc;t.diamonds=beforeDiamonds+dd;if(dc>0)finCredit438(t,dc,'granted');if(dd>0)finDiaCredit440(t,dd,'granted');
 const kind=(dc<0||dd<0)&&(dc<=0&&dd<=0)?'owner-revoke':((dc>0&&dd<0)||(dc<0&&dd>0)?'owner-adjust':'owner-grant');
 const opId='op_'+crypto.randomBytes(8).toString('hex');
 db.balanceLog=db.balanceLog||[];
 balLog439({id:opId,userId:t.id,kind,
  title:kind==='owner-revoke'?'خصم المالك':kind==='owner-adjust'?'تعديل المالك':'منح المالك',
  coinsDelta:dc,diamondsDelta:dd,coins:t.coins,diamonds:t.diamonds,
  beforeCoins,beforeDiamonds,at:Date.now(),by:q.user.name,byId:q.user.id,reason,reversesOpId:clean(q.body.correctionOf,60)||null,correction:!!q.body.correctionOf});
 const detail='كوينز '+(dc>=0?'+':'')+dc+' ماسات '+(dd>=0?'+':'')+dd+' (محفظة '+opId+')';
 if(typeof grantLogAdd==='function')grantLogAdd(q,t,kind==='owner-revoke'?'revoke':'grant','currency',detail,reason);
 else logAdmin(q.user,'wallet-adjust',t.username+' '+detail+' | '+reason);
 save();
 notify(t.id,(kind==='owner-revoke'?'خصم المالك من رصيدك: ':kind==='owner-adjust'?'عدّل المالك رصيدك: ':'منحك المالك: ')+
  (dc?'🪙 '+(dc>0?'+':'')+dc+' كوينز ':'')+(dd?'💎 '+(dd>0?'+':'')+dd+' ماسة':'')+
  ' — السبب: '+reason+' • رصيدك الآن 🪙 '+t.coins+' 💎 '+t.diamonds,'payment');
 r.json({ok:true,opId,before:{coins:beforeCoins,diamonds:beforeDiamonds},
  user:Object.assign(pub(t),{coins:t.coins,diamonds:t.diamonds})});});

/* ===== Stage 4.14.0: manual top-up (bank transfer, owner-approved) =====
   For owners who cannot use Moyasar (e.g. Yemeni account): the owner sets the
   transfer method/account/beneficiary in the panel (empty until he does — no
   real account number is baked in), users request a package or a custom
   amount with an optional transfer reference, and only the owner can accept
   (coins/diamonds/VIP granted once, logged) or reject with a reason. */
function ensureManual(){
 if(!db.manualTopupSettings||typeof db.manualTopupSettings!=='object'||Array.isArray(db.manualTopupSettings))
  db.manualTopupSettings={methodName:'',accountNumber:'',beneficiary:'',notes:'',enabled:true};
 const s=db.manualTopupSettings;
 s.methodName=clean(s.methodName,60);s.accountNumber=clean(s.accountNumber,80);
 s.beneficiary=clean(s.beneficiary,80);s.notes=clean(s.notes,300);
 s.enabled=s.enabled!==false;
 if(!Array.isArray(db.manualTopupRequests))db.manualTopupRequests=[];
 // sanitize restored/legacy rows: drop anything malformed or out of bounds
 db.manualTopupRequests=db.manualTopupRequests.filter(x=>x&&typeof x==='object'
  &&typeof x.id==='string'&&/^mt_[A-Za-z0-9_-]{4,40}$/.test(x.id)
  &&Number.isInteger(x.userId)
  &&['pending','approved','rejected','cancelled','reversed'].includes(x.status) /* 4.64 */
  &&Number.isInteger(x.coins||0)&&(x.coins||0)>=0&&(x.coins||0)<=10000000
  &&Number.isInteger(x.diamonds||0)&&(x.diamonds||0)>=0&&(x.diamonds||0)<=1000000
  &&Number.isInteger(x.vip||0)&&(x.vip||0)>=0&&(x.vip||0)<=10);
 return s;}
function manualConfigured(s){return !!(s&&s.methodName&&s.accountNumber&&s.beneficiary);}
function manualSettingsPub(){const s=ensureManual();
 return{methodName:s.methodName,accountNumber:s.accountNumber,beneficiary:s.beneficiary,
  notes:s.notes,enabled:s.enabled,configured:manualConfigured(s)};}
function manualPub(x){const u=byId(x.userId);
 return{id:x.id,userId:x.userId,userName:u?u.name:'محذوف',username:u?u.username:'',
  packageId:x.packageId||'',title:x.title||'',coins:x.coins||0,diamonds:x.diamonds||0,
  bonusCoins:x.bonusCoins||0,bonusDiamonds:x.bonusDiamonds||0,
  vip:x.vip||0,durationDays:x.durationDays||30,
  amountHalalas:x.amountHalalas||0,currency:x.currency||'SAR',priceCurrency:'USD',priceUsdCents:usdCentsFromSarHalalas(x.amountHalalas||0),
  transferAmountText:x.transferAmountText||'',reference:x.reference||'',
  status:x.status,created:x.created||0,decidedAt:x.decidedAt||null,
  decisionReason:x.decisionReason||'',decidedByName:x.decidedByName||'',
  balanceAfter:(x.balanceAfterCoins!==undefined||x.balanceAfterDiamonds!==undefined)
   ?{coins:x.balanceAfterCoins||0,diamonds:x.balanceAfterDiamonds||0}:null};}
function manualTopupFor(u){ensureManual();
 return{settings:manualSettingsPub(),packages:packagesList(),
  requests:db.manualTopupRequests.filter(x=>x.userId===u.id)
   .sort((a,b)=>(b.created||0)-(a.created||0)).slice(0,50).map(manualPub)};}
app.get('/api/manual-topup',auth,(q,r)=>r.json(manualTopupFor(q.user)));
app.post('/api/manual-topup/request',auth,(q,r)=>{
 const s=ensureManual();
 if(!manualConfigured(s))return r.status(503).json({error:'الشحن اليدوي غير مضبوط بعد — المالك ما حط وسيلة التحويل'});
 if(!s.enabled)return r.status(503).json({error:'الشحن اليدوي موقوف حاليًا من المالك'});
 if(idem(q,r))return;
 const mine=db.manualTopupRequests.filter(x=>x.userId===q.user.id);
 if(mine.filter(x=>x.status==='pending').length>=5)
  return r.status(429).json({error:'عندك 5 طلبات شحن يدوي معلّقة — انتظر قرار المالك فيها أول'});
 const dayAgo=Date.now()-86400000;
 if(mine.filter(x=>(x.created||0)>dayAgo).length>=10)
  return r.status(429).json({error:'طلبات شحن يدوي كثيرة اليوم، حاول بكرة'});
 const reference=clean(q.body.reference,300);
 if(reference.length<3)return r.status(400).json({error:'اكتب مرجع/رقم عملية التحويل — لازم للتحقق ومنع التكرار'});
 const _refNorm464=v=>String(v||'').toLowerCase().replace(/[^a-z0-9\u0600-\u06ff]/g,'');
 if(reference&&db.manualTopupRequests.some(x=>x.reference&&!['rejected','cancelled'].includes(x.status)&&_refNorm464(x.reference)===_refNorm464(reference))) /* 4.86 */ /* 4.64 */
  return r.status(409).json({error:'مرجع التحويل هذا مستخدم بطلب سابق — ما ينفع يتكرر'});
 const transferAmountText=clean(q.body.transferAmountText,60);
 let snap;
 const packageId=clean(q.body.packageId,40);
 if(packageId){
  const p=pkgById(packageId);
  if(!p)return r.status(400).json({error:'باقة غير موجودة أو مخفية'});
  snap={packageId:p.id,title:p.title,
   coins:p.totalCoins!==undefined?p.totalCoins:(p.coins||0)+(p.bonusCoins||0),
   diamonds:p.totalDiamonds!==undefined?p.totalDiamonds:(p.diamonds||0)+(p.bonusDiamonds||0),
   bonusCoins:p.bonusCoins||0,bonusDiamonds:p.bonusDiamonds||0,
   vip:p.vip||0,durationDays:p.durationDays||30,
   amountHalalas:p.amount,currency:p.currency||'SAR'};
 }else{
  const coins=Number(q.body.coins||0),diamonds=Number(q.body.diamonds||0);
  if(!Number.isInteger(coins)||!Number.isInteger(diamonds)||coins<0||diamonds<0
   ||coins>1000000||diamonds>100000)
   return r.status(400).json({error:'كمية مخصصة صحيحة ضمن الحد (كوينز حتى 1,000,000، ماسات حتى 100,000) — الكسور مرفوضة، ما انقصّ شي'});
  if(!coins&&!diamonds)return r.status(400).json({error:'اختر باقة أو اكتب كمية كوينز/ماسات مخصصة'});
  if(!transferAmountText)return r.status(400).json({error:'اكتب مبلغ التحويل اللي حوّلته (مثال: 5000 ريال يمني)'});
  snap={packageId:'',title:'شحن يدوي مخصص',coins,diamonds,bonusCoins:0,bonusDiamonds:0,
   vip:0,durationDays:30,amountHalalas:0,currency:'SAR'};
 }
 const req=Object.assign({id:'mt_'+crypto.randomBytes(8).toString('hex'),
  userId:q.user.id,transferAmountText,reference,status:'pending',
  created:Date.now(),decidedAt:null,decisionReason:'',decidedByName:''},snap);
 db.manualTopupRequests.unshift(req);save();
 const owner=byId(db.firstAdminId);
 if(owner&&owner.id!==q.user.id)
  notify(owner.id,'🏦 طلب شحن يدوي جديد من '+q.user.name+': '+req.title
   +(req.coins?' 🪙 '+req.coins:'')+(req.diamonds?' 💎 '+req.diamonds:'')
   +(req.vip?' 👑 VIP'+req.vip:'')
   +(transferAmountText?' • حوّل: '+transferAmountText:'')
   +' — راجعه في لوحة التحكم','payment',{kind:'manual-topup',id:req.id});
 notify(q.user.id,'وصل طلب الشحن اليدوي: '+req.title+' — بانتظار تأكيد المالك 🏦','payment',
  {kind:'manual-topup',id:req.id});
 r.json({ok:true,request:manualPub(req),
  note:'ما تُضاف العملات إلا بعد ما يؤكد المالك وصول التحويل ويقبل الطلب.'});});
app.post('/api/manual-topup/cancel',auth,(q,r)=>{if(idem(q,r))return;
 ensureManual();
 const req=db.manualTopupRequests.find(x=>x.id===clean(q.body.id,60)&&x.userId===q.user.id);
 if(!req)return r.status(404).json({error:'الطلب غير موجود'});
 if(req.status==='cancelled')return r.json({ok:true,already:true,request:manualPub(req)});
 if(req.status!=='pending')return r.status(409).json({error:'طلب محسوم ما ينلغي',request:manualPub(req)});
 req.status='cancelled';req.decidedAt=Date.now();req.decisionReason='ألغاه المستخدم';
 req.decidedByName=q.user.name;save();
 r.json({ok:true,request:manualPub(req)});});
app.get('/api/owner/manual-topup',auth,ownerOnly,(q,r)=>{
 ensureManual();
 const all=db.manualTopupRequests.slice()
  .sort((a,b)=>((a.status==='pending'?0:1)-(b.status==='pending'?0:1))||((b.created||0)-(a.created||0)));
 r.json({settings:manualSettingsPub(),
  pendingCount:all.filter(x=>x.status==='pending').length,
  requests:all.slice(0,100).map(manualPub)});});
app.post('/api/owner/manual-topup/settings',auth,ownerOnly,(q,r)=>{if(idem(q,r))return;
 ensureManual();const s=db.manualTopupSettings;
 s.methodName=clean(q.body.methodName,60);
 s.accountNumber=clean(q.body.accountNumber,80);
 s.beneficiary=clean(q.body.beneficiary,80);
 s.notes=clean(q.body.notes,300);
 s.enabled=q.body.enabled!==false;
 logAdmin(q.user,'manual-topup-settings',
  (manualConfigured(s)?'مضبوط: '+s.methodName:'غير مكتمل')+(s.enabled?'':' • موقوف'));
 save();r.json({ok:true,settings:manualSettingsPub()});});
app.post('/api/owner/manual-topup/decide',auth,ownerOnly,(q,r)=>{
 ensureManual();
 if(idem(q,r))return;
 const req=db.manualTopupRequests.find(x=>x.id===clean(q.body.id,60));
 if(!req)return r.status(404).json({error:'الطلب غير موجود'});
 if(req.status!=='pending')
  return r.status(409).json({error:'الطلب محسوم أصلًا ('+req.status+') — ما انضافت عملات مرة ثانية',
   request:manualPub(req)});
 if(q.body.confirm!==true)return r.status(400).json({error:'لازم تأكيد القرار'});
 const action=clean(q.body.action,10);
 const reason=clean(q.body.reason,200);
 const u=byId(req.userId);
 if(action==='reject'){
  if(reason.length<2)return r.status(400).json({error:'اكتب سبب الرفض'});
  req.status='rejected';req.decidedAt=Date.now();req.decisionReason=reason;
  req.decidedByName=q.user.name;
  logAdmin(q.user,'manual-topup-reject',req.id+' | '+reason);save();
  if(u)notify(u.id,'انرفض طلب الشحن اليدوي: '+req.title+' — السبب: '+reason,'payment',
   {kind:'manual-topup',id:req.id});
  return r.json({ok:true,request:manualPub(req)});}
 if(action!=='accept')return r.status(400).json({error:'قرار غير معروف'});
 if(!u)return r.status(400).json({error:'حساب صاحب الطلب محذوف — ارفض الطلب بسبب'});
 const finalReason=reason||'تأكد وصول التحويل اليدوي';
 // grant exactly the snapshot taken at request time, exactly once (status guard above)
 u.coins=(u.coins||0)+(req.coins||0);u.diamonds=(u.diamonds||0)+(req.diamonds||0);finCredit438(u,Math.max(0,(req.coins||0)-(req.bonusCoins||0)),'purchased');finCredit438(u,req.bonusCoins||0,'free');finDiaCredit440(u,Math.max(0,(req.diamonds||0)-(req.bonusDiamonds||0)),'purchased');finDiaCredit440(u,req.bonusDiamonds||0,'free');
 if(req.vip>0&&!u.isAdmin){
  req.vipGranted={level:Math.min(10,req.vip),prevVip:u.vip||0,
   prevExpiresAt:u.vipExpiresAt||null,at:Date.now()};
  u.vip=Math.max(vipLevel(u),Math.min(10,req.vip));
  u.vipExpiresAt=Math.max(Date.now(),u.vipExpiresAt||0)+(req.durationDays||30)*86400000;
  u.vipWarnedFor=null;if(typeof syncVipItems==='function')syncVipItems(u);
  if(typeof pushVipSockets==='function')pushVipSockets(u);}
 req.status='approved';req.decidedAt=Date.now();req.decisionReason=finalReason;
 req.decidedByName=q.user.name;
 req.balanceAfterCoins=u.coins;req.balanceAfterDiamonds=u.diamonds;
 db.balanceLog=db.balanceLog||[];
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:u.id,
  kind:'manual-topup',manualRequestId:req.id,title:req.title,
  coinsDelta:req.coins||0,diamondsDelta:req.diamonds||0,
  coins:u.coins,diamonds:u.diamonds,at:Date.now(),by:q.user.name,byId:q.user.id,
  reason:finalReason});
 const detail='شحن يدوي '+req.id+': '+req.title
  +(req.coins?' 🪙 +'+req.coins:'')+(req.diamonds?' 💎 +'+req.diamonds:'')
  +(req.vip?' 👑 VIP'+req.vip+' ('+(req.durationDays||30)+' يوم)':'');
 if(typeof grantLogAdd==='function')grantLogAdd(q,u,'grant','manual-topup',detail,finalReason);
 else logAdmin(q.user,'manual-topup-accept',u.username+' '+detail+' | '+finalReason);
 save();
 notify(u.id,'تم قبول طلب الشحن اليدوي: '+req.title+' ✅'
  +(req.coins?' 🪙 +'+req.coins:'')+(req.diamonds?' 💎 +'+req.diamonds:'')
  +(req.vip?' 👑 VIP'+req.vip:'')
  +' — رصيدك الآن 🪙 '+u.coins+' 💎 '+u.diamonds,'payment',
  {kind:'manual-topup',id:req.id});
 r.json({ok:true,request:manualPub(req),
  user:Object.assign(pub(u),{coins:u.coins,diamonds:u.diamonds})});});

/* ===== 4.17.0/4.18.0 security layer: audit chain, TOTP 2FA, devices, privacy center,
   DM/follow requests, owner security center, kill switches, mic control ===== */
/* 4.71 (131-135): تنقيح موحّد + سلسلة HMAC برقم متسلسل ومرساة موقّعة + تنبيه بلا إغراق */
function redact471(v){return String(v||'')
 .replace(/("(?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|token|secret|authorization|cookie|session|totp|otp|pin|code|key)"\s*:\s*")[^"]*(")/gi,'$1[محذوف]$2')
 .replace(/Bearer\s+[A-Za-z0-9._-]+/gi,'Bearer [محذوف]')
 .replace(/(api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|token|secret|authorization|cookie|session|totp|otp|pin|code|key)(?:\s*[:=]\s*|\s+is\s+|\s+)\S+/gi,'$1=[محذوف]')
 .replace(/(كلمة السر|رمز الاستعادة|رمز التحقق|الرمز السري)\s*(?:[:=]|هي)\s*\S+/g,'$1=[محذوف]')
 .replace(/\bsk_(live|test)_[A-Za-z0-9_-]+/g,'[محذوف]').replace(/\bsk-[A-Za-z0-9_-]{10,}/g,'[محذوف]')
 .replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,'[محذوف]')
 .replace(/[A-Fa-f0-9]{5}(-[A-Fa-f0-9]{5}){3}/g,'[محذوف]')
 .replace(/\b[A-Z2-7]{16,}(?:\s?[A-Z2-7]{4})*\b/g,'[محذوف]')
 .replace(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi,'[بريد محذوف]')
 .replace(/\b(?:\+\d[\d\s-]{8,14}\d|0\d{9}|\d{3}[\s-]\d{3}[\s-]\d{4})\b/g,'[رقم محذوف]')
 .replace(/[a-f0-9]{48,}/gi,'[محذوف]');}
function secKeys471(){const out=[];for(const raw of [process.env.FIN_ENC_KEY,process.env.DB_ENC_KEY,process.env.TOTP_ENC_KEY,process.env.SUPABASE_SERVICE_ROLE_KEY])
  if(raw&&!out.includes(raw))out.push(crypto.createHash('sha256').update('multaqa-seclog-v3:'+raw).digest());return out;}
function secKey471(){return secKeys471()[0]||null;}
function secHashVerify471(e){const data=[e.prev,e.id,e.at,e.type,e.actorId,e.targetId,e.detail,e.ip,e.severity].join('|');
 if(e.v>=3){const d3=data+'|v3|'+(e.seq||0);const ks=secKeys471();
  if(!ks.length)return crypto.createHash('sha256').update(d3).digest('hex')===e.hash;
  return ks.some(k=>crypto.createHmac('sha256',k).update(d3).digest('hex')===e.hash);}
 return crypto.createHash('sha256').update(data).digest('hex')===e.hash;} /* 4.71-review: إضافة مفتاح بيئة لاحقًا لا تكسر السلسلة */
function secAnchorVerify471(a){const d=[a.seq,a.head,a.total,a.pruned,a.broken?1:0].join('|');const ks=secKeys471();
 if(!ks.length)return crypto.createHash('sha256').update('anchor:'+d).digest('hex')===a.sig;
 return ks.some(k=>crypto.createHmac('sha256',k).update('anchor:'+d).digest('hex')===a.sig);}
function secHash418(e){const data=[e.prev,e.id,e.at,e.type,e.actorId,e.targetId,e.detail,e.ip,e.severity].join('|');
 if(e.v>=3){const k=secKey471();const d3=data+'|v3|'+(e.seq||0);
  return k?crypto.createHmac('sha256',k).update(d3).digest('hex'):crypto.createHash('sha256').update(d3).digest('hex');}
 return crypto.createHash('sha256').update(data).digest('hex');}
function secAnchorSign471(a){const k=secKey471();const d=[a.seq,a.head,a.total,a.pruned,a.broken?1:0].join('|');
 return k?crypto.createHmac('sha256',k).update('anchor:'+d).digest('hex'):crypto.createHash('sha256').update('anchor:'+d).digest('hex');}
function secAnchorUpdate471(e,hadV3NoAnchor){const prev=db.secAnchor471||{total:(db.securityLog||[]).length-1,pruned:0};
 const a={seq:e.seq,head:e.hash,total:(prev.total||0)+1,pruned:prev.pruned||0,at:Date.now()};
 if(prev.broken||hadV3NoAnchor)a.broken=true; /* 4.71-review: إعادة الإرساء بعد حذف المرساة لا تغسل العبث */
 if((db.securityLog||[]).length>=10000&&a.total>10000)a.pruned=a.total-10000;
 a.sig=secAnchorSign471(a);db.secAnchor471=a;return a;}
function notifyOwner418(text){const o=db.firstAdminId&&byId(db.firstAdminId);if(!o)return;
 o.notifs=o.notifs||[];o.notifs.unshift({id:Date.now()+Math.random(),text:clean(text,200),type:'security',at:Date.now(),read:false,target:{kind:'security'}});
 pruneNotifs471(o);
 for(const sk of io.sockets.sockets.values())if(sk.data.userId===o.id&&sk.data.tokenHash&&db.sessions[sk.data.tokenHash]===o.id)sk.emit('notif',{text:clean(text,200),type:'security',at:Date.now()});} /* 4.69 (113/118): جلسة ملغاة لا تستلم تنبيه المالك */
function pruneProcessed418(){db.processedReqs=db.processedReqs||{};const now=Date.now();
 for(const k of Object.keys(db.processedReqs)){const v=db.processedReqs[k];const at=(v&&typeof v==='object')?v.at:0;
  const keep=(v&&v.fin)?180*86400000:30*86400000;if(at&&now-at>keep)delete db.processedReqs[k];}
 const keys=Object.keys(db.processedReqs);
 if(keys.length>50000){keys.sort((a,b)=>(((db.processedReqs[a]||{}).at||0)-((db.processedReqs[b]||{}).at||0)));
  for(const x of keys.slice(0,keys.length-50000))delete db.processedReqs[x];}}
function privacyModeAllowed418(sender,target,mode){
 if(!sender||!target||sender.id===target.id)return false;
 if((target.blocked||[]).includes(sender.id)||(sender.blocked||[]).includes(target.id))return false;
 const m=mode||'all';if(m==='all')return true;if(m==='none')return false;
 const isFriend=(target.friends||[]).includes(sender.id)||(sender.friends||[]).includes(target.id);
 if(m==='friends')return isFriend;
 return isFriend||(sender.following||[]).includes(target.id)||(target.following||[]).includes(sender.id);}
function mentionNotify418(sender,text,where){
 try{const names=[...new Set((String(text||'').match(/@([a-z0-9_.-]{3,30})/gi)||[]).map(x=>x.slice(1).toLowerCase()))].slice(0,5);
  for(const n of names){const t=db.users.find(u=>u.username===n);if(!t||t.id===sender.id)continue;
   if(!privacyModeAllowed418(sender,t,(t.privacy&&t.privacy.mentionFrom)||'all'))continue;
   notify(t.id,sender.name+' ذكرك في '+where+' 📣','info');}}catch(e){}}
const _secNotify471=new Map();
function secLog417(type,actorId,targetId,detail,ip,severity){
 try{db.securityLog=db.securityLog||[];const _hadV3NoAnchor=!db.secAnchor471&&db.securityLog.some(x=>x.v===3);const prev=db.securityLog[0]?db.securityLog[0].hash:'GENESIS';
  const seq=Math.max((db.secAnchor471&&db.secAnchor471.seq)||0,(db.securityLog[0]&&db.securityLog[0].seq)||0)+1; /* 4.71-review: فقدان المرساة لا يعيد التسلسل */
  const e={id:'sec'+Date.now()+crypto.randomBytes(4).toString('hex'),type,actorId:actorId||null,targetId:targetId||null,
   detail:clean(redact471(detail),300),ip:clean(ip,45),severity:severity||'info',at:Date.now(),prev,v:3,seq}; /* 4.71 (131): v3 HMAC+seq */
  e.hash=secHash418(e);
  db.securityLog.unshift(e);db.securityLog=db.securityLog.slice(0,10000);
  secAnchorUpdate471(e,_hadV3NoAnchor);
  if((severity==='high')&&db.firstAdminId){ /* 4.61: حتى لو الفاعل جلسة المالك نفسها */
   /* 4.71 (134): تجميع التنبيه — نفس النوع/الفاعل/IP مرة كل 5 دقائق، والقيد نفسه يُسجَّل دائمًا */
   const nk=type+'|'+(actorId||'')+'|'+(ip||'')+(type==='sensitive-op'?'|'+e.detail.slice(0,80):'');const now=Date.now();
   const _gh=(_secNotify471.get('__global__')||[]).filter(x=>now-x<3600000);
   if(now-(_secNotify471.get(nk)||0)>=300000&&_gh.length<30){_secNotify471.set(nk,now);_gh.push(now);_secNotify471.set('__global__',_gh);
    if(_secNotify471.size>2000)for(const k of [..._secNotify471.keys()].slice(0,1000))if(k!=='__global__')_secNotify471.delete(k);
    notifyOwner418('🚨 تنبيه أمني: '+e.detail);}} /* 4.71-review: سقف تنبيهات عام ضد تعدد الهويات */
  save();return e;}catch(err){try{db.secLogFails471=(db.secLogFails471||0)+1;}catch(_){}return null;}}
/* 4.71 (132): تجهيل سجل الأمان عند حذف حساب (ذاتي أو بقرار المالك) مع قيد شاهد برأس ما قبل التجهيل */
function secAnonymize471(did,username,dname){
 const log=db.securityLog||[];const headBefore=log[0]?log[0].hash:'GENESIS';
 const chainBefore=secChainOk417();
 const _touched=new Set();
 for(const e of log){if(e.actorId===did||e.targetId===did)_touched.add(e);if(e.actorId===did)e.actorId=0;if(e.targetId===did)e.targetId=0;if(_touched.has(e))e.ip='';}
 for(const _nm of [username,dname])if(_nm&&String(_nm).length>=2)for(const e of _touched)
  e.detail=String(e.detail||'').replace(new RegExp(String(_nm).replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),'gi'),'حساب محذوف');
 for(const e of (db.adminLog||[])){let _ch=false;
  if(e.adminId===did){e.adminId=0;e.adminName='حساب محذوف';_ch=true;}
  for(const _nm of [username,dname])if(_nm&&String(_nm).length>=2&&String(e.detail||'').toLowerCase().includes(String(_nm).toLowerCase())){
   e.detail=String(e.detail).replace(new RegExp(String(_nm).replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),'gi'),'حساب محذوف');_ch=true;}
  if(_ch)e._anon471=true;}
 if((db.adminLog||[]).some(e=>e._anon471)){const _rev=(db.adminLog||[]).slice().reverse();let _pv='GENESIS';
  for(const e of _rev){e.prev=_pv;e.v=2;e.hash=adminHash471(e);delete e._anon471;_pv=e.hash;}} /* 4.71-review: تجهيل سجل الإدارة وإعادة ربطه */
 const rev=log.slice().reverse();let prev='GENESIS';
 for(const e of rev){e.prev=prev;if(e.v>=2)e.hash=secHash418(e);prev=e.hash;}
 if(db.secAnchor471&&log[0]){db.secAnchor471.head=log[0].hash;db.secAnchor471.sig=secAnchorSign471(db.secAnchor471);}
 return secLog417('account-anonymized',null,null,'تجهيل سجل أمان حساب محذوف — رأس السلسلة قبل التجهيل #'+String(headBefore).slice(0,16)+' • السلسلة قبله '+(chainBefore?'سليمة':'كانت مكسورة ⚠️'),'','high');}
/* 4.70 (125): قيود غير المصادقين مهدّأة حتى لا يُغرق السجل ويطرد الأقدم */
const _secThrottle470=new Map();
function secLogThrottle470(key,type,actorId,targetId,detail,ip,severity){
 const now=Date.now(),last=_secThrottle470.get(key)||0;
 if(now-last<60000)return null;
 _secThrottle470.set(key,now);
 if(_secThrottle470.size>5000)for(const k of [..._secThrottle470.keys()].slice(0,2500))_secThrottle470.delete(k);
 return secLog417(type,actorId,targetId,detail,ip,severity);}
function identHash470(v){return crypto.createHash('sha256').update(String(v||'')).digest('hex').slice(0,12);}
function secChainOk417(){const l=db.securityLog||[];
 for(let i=0;i<l.length;i++){const e=l[i];
  if(i<l.length-1&&e.prev!==l[i+1].hash)return false;
  if(e.seq!=null&&e.v!==3)return false; /* 4.71 (131): تخفيض v لا يمر */
  if(e.v>=2&&!secHashVerify471(e))return false;
  if(e.v===3&&i<l.length-1&&l[i+1].v===3&&e.seq!==l[i+1].seq+1)return false;}
 const a=db.secAnchor471;
 if(!a&&l.some(e=>e.v===3))return false; /* 4.71-review: حذف المرساة عبث */
 if(a){if(a.broken)return false;if(!secAnchorVerify471(a))return false;
  if(l.length&&a.head!==l[0].hash)return false; /* حذف الرأس يُكشف */
  if(l.length!==Math.min(10000,a.total||0))return false;} /* حذف أي قيد يُكشف بالعدد */
 return true;}
function secChainInfo418(){const l=db.securityLog||[];let legacy=0,v2=0,v3=0;
 for(const e of l)if(e.v===3)v3++;else if(e.v===2)v2++;else legacy++;
 return {ok:secChainOk417(),entries:l.length,v3,v2,legacy,anchor:db.secAnchor471?{seq:db.secAnchor471.seq,total:db.secAnchor471.total,pruned:db.secAnchor471.pruned||0,signed:!!secKey471()}:null,
  secLogFails:db.secLogFails471||0,
  note:'قيود v3 بهاش HMAC بمفتاح بيئة ورقم متسلسل ومرساة موقّعة تكشف حذف الرأس/أي قيد'+(secKey471()?'':' (لا مفتاح بيئة — اضبط FIN_ENC_KEY لتوقيع حقيقي)')+'؛ القديمة تُفحص بربط prev وإعادة الهاش'};}
/* TOTP (RFC 6238, local crypto, no external service) */
const B32_417='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32enc417(buf){let bits=0,val=0,out='';for(const b of buf){val=(val<<8)|b;bits+=8;while(bits>=5){out+=B32_417[(val>>>(bits-5))&31];bits-=5;}}if(bits>0)out+=B32_417[(val<<(5-bits))&31];return out;}
function b32dec417(str){let bits=0,val=0;const out=[];for(const c of String(str||'').toUpperCase().replace(/[^A-Z2-7]/g,'')){val=(val<<5)|B32_417.indexOf(c);bits+=5;if(bits>=8){out.push((val>>>(bits-8))&255);bits-=8;}}return Buffer.from(out);}
function totpCode417(secret,at){const ctr=Math.floor((at||Date.now())/30000);const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(ctr));
 const h=crypto.createHmac('sha1',b32dec417(secret)).update(b).digest();const o=h[h.length-1]&15;
 const code=((h[o]&127)<<24|(h[o+1]&255)<<16|(h[o+2]&255)<<8|(h[o+3]&255))%1000000;return String(code).padStart(6,'0');}
function totpEncKey418(){
 const raw=process.env.TOTP_ENC_KEY||process.env.DB_ENC_KEY||process.env.FIN_ENC_KEY||process.env.SUPABASE_SERVICE_ROLE_KEY||'';
 if(!raw)return null;
 return crypto.createHash('sha256').update('multaqa-totp-v1:'+raw).digest();}
function totpEnc418(plain){
 const key=totpEncKey418();if(!key||!plain)return plain;
 const iv=crypto.randomBytes(12);
 const c=crypto.createCipheriv('aes-256-gcm',key,iv);
 const enc=Buffer.concat([c.update(String(plain),'utf8'),c.final()]);
 return 'enc1:'+iv.toString('base64')+':'+c.getAuthTag().toString('base64')+':'+enc.toString('base64');}
function totpDec418(stored){
 if(!stored||!String(stored).startsWith('enc1:'))return stored;
 const key=totpEncKey418();if(!key)return null;
 try{const parts=String(stored).split(':');
  const d=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(parts[1],'base64'));
  d.setAuthTag(Buffer.from(parts[2],'base64'));
  return Buffer.concat([d.update(Buffer.from(parts[3],'base64')),d.final()]).toString('utf8');
 }catch(e){return null;}}
function totpSecretOf418(u){
 if(!u||!u.totpSecret)return null;
 if(String(u.totpSecret).startsWith('enc1:'))return totpDec418(u.totpSecret);
 const plain=u.totpSecret;
 if(totpEncKey418()){u.totpSecret=totpEnc418(plain);save();}
 return plain;}
function totpVerify417(secret,code){if(!secret||!/^\d{6}$/.test(String(code||'')))return false;
 for(const d of[-30000,0,30000]){const c=totpCode417(secret,Date.now()+d);
  try{if(crypto.timingSafeEqual(Buffer.from(c),Buffer.from(String(code))))return true;}catch(e){}}return false;}
function totpCounter468(secret,code){if(!secret||!/^\d{6}$/.test(String(code||'')))return -1;
 for(const d of[-30000,0,30000]){const c=totpCode417(secret,Date.now()+d);
  try{if(crypto.timingSafeEqual(Buffer.from(c),Buffer.from(String(code))))return Math.floor((Date.now()+d)/30000);}catch(e){}}return -1;}
function totpGate418(u,code,ip,ctx){
 if(!u||!u.totpEnabled)return {ok:false};
 db.totpFails=db.totpFails||{};const rec=db.totpFails[u.id]||{n:0,until:0};
 if(rec.until&&rec.until>Date.now())return {ok:false,locked:true,until:rec.until};
 if(!code)return {ok:false,missing:true};
 const _ctr468=totpCounter468(totpSecretOf418(u),String(code));
 if(_ctr468>=0&&_ctr468>(u._totpLastCtr468||0)){u._totpLastCtr468=_ctr468;delete db.totpFails[u.id];save();return {ok:true};}
 if(_ctr468>=0){secLog417('totp-replay',u.id,u.id,'رفض إعادة استخدام رمز تحقق ('+(ctx||'')+')',ip,'warn');save();return {ok:false,replay:true};}
 rec.n=(rec.n||0)+1;
 if(rec.n>=5){rec.until=Date.now()+10*60*1000;rec.n=0;db.totpFails[u.id]=rec;
  secLog417('totp-lockout',u.id,u.id,'انقفل رمز التحقق 10 دقائق بعد محاولات غلط ('+(ctx||'')+')',ip,'high');save();
  return {ok:false,locked:true,until:rec.until};}
 db.totpFails[u.id]=rec;save();return {ok:false};}
function stepUpUser418(u,body,headers,ip,path){
 if(!u)return false;body=body||{};headers=headers||{};
 if(u.totpEnabled)return totpGate418(u,String(body.totp||headers['x-totp']||''),ip,path||'stepup').ok;
 const pw=body.confirmPassword||body.stepUpPassword||(path==='/api/owner/backup-encrypted'?'':body.password)||headers['x-confirm-password']||'';
 if(!pw)return false; /* 4.71 (136): تخمين تأكيد كلمة السر مقفل كغيره */
 return pwGate468({user:u,ip},pw,'stepup:'+(path||'')).ok;}
function stepUpOk417(q){return stepUpUser418(q.user,q.body,q.headers,q.ip,String(q.path||q.url||'').split('?')[0]);}
function disconnectSessions417(userId,exceptHash,onlyHash){
 for(const s of io.sockets.sockets.values()){
  if(s.data.userId!==userId)continue;
  if(onlyHash&&s.data.tokenHash!==onlyHash)continue;
  if(exceptHash&&s.data.tokenHash===exceptHash)continue;
  try{s.emit('forceLogout',{reason:'أُنهيت جلستك من إعدادات الأمان 🔐'});}catch(e){}
  try{s.disconnect(true);}catch(e){}}}
/* 4.80: clientRequestId إلزامي خادميًا في كل مسار مالي أدناه. استثناء مقصود: store/attach وstore/verify وwebhook — عدم تكرارها أصيل برقم العملية وحالة الطلب، وإعادة التحقق يجب أن تقرأ Moyasar من جديد. */
const FIN_PATHS_417=['/api/gifts/send','/api/support/send','/api/gifts/group','/api/support/room','/api/wallet/convert','/api/shop/buy','/api/vip/renew','/api/dms/gift',
 '/api/owner/grant','/api/owner/revoke','/api/owner/wallet-adjust','/api/admin/balance','/api/owner/manual-topup/decide',
 '/api/admin/store/refund','/api/owner/payment-refund','/api/admin/package-price','/api/owner/package-save','/api/owner/package-delete',
 '/api/admin/gift-save','/api/admin/gift-delete','/api/admin/gift-restore451','/api/admin/gift-move451','/api/admin/gift-override439','/api/admin/set-vip','/api/admin/vip-grant','/api/manual-topup/request','/api/owner/gift-reverse','/api/daily','/api/tasks/claim','/api/events/answer','/api/admin-events/claim','/api/fin/withdraw438','/api/fin/transfer439','/api/fin/admin/withdraw-decide438','/api/fin/admin/earn-decide439','/api/fin/admin/earnings-approve438','/api/fin/admin/settings438','/api/fin/kyc439','/api/fin/admin/kyc-decide439','/api/fin/withdraw-cancel440','/api/manual-topup/cancel','/api/store/order','/api/store/order/cancel','/api/owner/manual-topup/settings','/api/admin/staff-role','/api/owner/manual-topup/reverse441','/api/admin/store/settle-pending','/api/admin/shop-save','/api/owner/item-save','/api/owner/item-visibility','/api/admin/shop-delete','/api/admin/event-save','/api/admin/task-cfg439','/api/admin/level-cfg439'];
const OWNER_SENSITIVE_417=['/api/admin/balance','/api/owner/wallet-adjust','/api/admin/set-vip','/api/admin/vip-grant','/api/admin/set-admin','/api/admin/staff-role','/api/admin/staff-perms439','/api/admin/delete-user','/api/admin/delete-room','/api/rooms/owner-delete','/api/admin/prune-ownerless-rooms','/api/admin/stop-room','/api/admin/gift-save','/api/admin/gift-delete','/api/admin/gift-restore451','/api/admin/gift-move451','/api/admin/gift-override439','/api/admin/package-price','/api/owner/package-save','/api/owner/package-delete','/api/admin/shop-save','/api/owner/item-save','/api/owner/item-visibility','/api/admin/shop-delete','/api/admin/content-save','/api/admin/content-delete','/api/owner/gift-reverse','/api/owner/security/kill','/api/owner/security/force-logout-user','/api/admin/announce','/api/rooms/transfer-owner','/api/admin/app-settings','/api/admin/edit-user','/api/admin/task-cfg439','/api/admin/level-cfg439','/api/admin/family-edit439','/api/admin/pin-room439','/api/admin/set-verified','/api/admin/host-badge','/api/owner/backup-encrypted','/api/admin/backup','/api/admin/restore','/api/owner/restore','/api/fin/admin/settings438','/api/fin/admin/withdraw-decide438','/api/fin/admin/earn-decide439','/api/fin/admin/earnings-approve438','/api/fin/admin/kyc-decide439','/api/owner/manual-topup/settings','/api/owner/manual-topup/decide','/api/manual-topup/decide','/api/owner/grant','/api/owner/revoke','/api/admin/restore-rollback','/api/admin/store/refund','/api/owner/payment-refund','/api/owner/backup-decrypt-check','/api/owner/backup-restore','/api/owner/auto-backup-restore', /* 4.86 */'/api/admin/verify-decide','/api/admin/suspend-user','/api/owner/manual-topup/reverse441','/api/admin/store/settle-pending','/api/admin/moderation-settings','/api/admin/suspend-user','/api/admin/families/dissolve','/api/admin/families/clear-content','/api/admin/event-delete','/api/admin/event-pause','/api/admin/games','/api/admin/moments/moderate','/api/admin/report-update','/api/owner/ledger-archive481','/api/owner/auto-backup-now488','/api/owner/external-backup-restore488']; /* 4.69 + 4.81 (11) */
const SENSITIVE_VIEW_418=['/api/admin','/api/admin/full','/api/owner/console448','/api/owner/security-report454','/api/fin/admin/kyc-list439','/api/admin/verify-requests','/api/owner/search','/api/owner/security-center','/api/owner/wallet-reconcile','/api/admin/reports','/api/admin/report-update','/api/owner/overview','/api/owner/grant-log','/api/owner/payment-issues','/api/owner/manual-topup','/api/fin/admin/overview438','/api/fin/admin/kyc-list439','/api/fin/admin/report439','/api/admin/verify-requests','/api/fin/admin/overview-delegate439','/api/admin/games','/api/admin/moderation-settings','/api/owner/gift-stats450','/api/admin/families','/api/admin/moments','/api/admin/reports-period','/api/admin/staff','/api/owner/auto-backup-check','/api/admin/restore-snapshot','/api/admin/stats-extra','/api/owner/security-log471']; /* 4.71 (135) */
function secGuard417(q,r){
 const p=String(q.originalUrl||q.url||q.path||'').split('?')[0];
 const ks=db.killSwitches||{};
 const _tok=reqToken477(q).token;
 const _uid=db.sessions?db.sessions[tokHash(_tok)]:null;
 const _u=_uid?byId(_uid):null;
 /* wrap response: log 403 attempts + sensitive views + large financial ops */
 if(!r._secWrap418){r._secWrap418=true;const _json=r.json.bind(r);
  r.json=(body)=>{try{
   if(_u&&q.method==='POST'&&FIN_PATHS_417.includes(p)&&r.statusCode>=400)secLogThrottle470('finfail|'+_u.id+'|'+p,'fin-failed',_u.id,_u.id,'عملية مالية فاشلة '+p+' ('+r.statusCode+')',q.ip,'warn');if(r.statusCode===403&&_u&&p!=='/api/login')
    secLogThrottle470('forbid|'+_u.id+'|'+p,'forbidden-attempt',_u.id,_u.id,'محاولة ممنوعة 403: '+q.method+' '+p,q.ip,'warn'); /* 4.71-review: لا إغراق سجل */
   if(r.statusCode>=200&&r.statusCode<400&&_u&&q.method==='POST'&&
    (OWNER_SENSITIVE_417.includes(p)||['/api/password','/api/delete-account'].includes(p))
    &&(_u.isAdmin||isOwnerUser(_u)||(db.staffRoles||{})[_u.id]||((db.staffPerms439||{})[_u.id]||[]).length||!['/api/password','/api/delete-account'].includes(p))) /* 4.71 (135): كل عملية حساسة ناجحة في سجل الأمان؛ تغيير كلمة سر/حذف مستخدم عادي لا يُنبّه المالك (4.70) */
    if(p==='/api/delete-account')secLog417('sensitive-op',null,null,'عملية حساسة ناجحة: '+p+' (حساب محذوف مجهّل)','', 'high'); /* 4.69 (116) */
    else if(p==='/api/admin/delete-user')secLog417('sensitive-op',_u.id,null,'عملية حساسة ناجحة: '+p+' (حساب محذوف مجهّل)',q.ip,'high'); /* 4.71 (132) */
    else secLog417('sensitive-op',_u.id,+((q.body||{}).id)||_u.id,'عملية حساسة ناجحة: '+p,q.ip,'high');
   if(r.statusCode>=200&&r.statusCode<400&&_u&&q.method==='POST'&&/^\/api\/(admin|owner|fin\/admin)\//.test(p)&&!OWNER_SENSITIVE_417.includes(p)&&(_u.isAdmin||isOwnerUser(_u)||(db.staffRoles||{})[_u.id]||((db.staffPerms439||{})[_u.id]||[]).length))
    secLog417('admin-op',_u.id,+((q.body||{}).id||(q.body||{}).userId)||_u.id,'عملية إدارة ناجحة: '+p,q.ip,'info'); /* 4.76 (6): كل عملية إدارة في سجل التدقيق */
   if(r.statusCode>=200&&r.statusCode<400&&_u&&SENSITIVE_VIEW_418.includes(p))
    secLogThrottle470('sview|'+_u.id+'|'+p,'sensitive-view',_u.id,_u.id,'اطلاع إداري حساس: '+p,q.ip,'info');
   if(r.statusCode>=200&&r.statusCode<400&&_u&&q.method==='POST'&&(FIN_PATHS_417.includes(p)||p==='/api/admin/edit-user')){
    const _now464=Date.now();const _recent464=(db.balanceLog||[]).filter(x=>(x.at||0)>_now464-60000&&(x.userId===_u.id||x.byId===_u.id));
    let amt=0;for(const x of _recent464)amt=Math.max(amt,Math.abs(x.coinsDelta||0)+Math.abs(x.diamondsDelta||0)*10+Math.abs(x.earnDelta||0));
    if(!amt){amt=Math.max(Math.abs(+((q.body||{}).coins)||0),Math.abs(+((q.body||{}).amount)||0),Math.abs(+((q.body||{}).amountCoins)||0),Math.abs(+((q.body||{}).diamonds)||0)*10);
     if((q.body||{}).giftId&&typeof giftById==='function'){const _g=giftById(clean(q.body.giftId,30));if(_g)amt=Math.max(amt,(_g.cost||0)*(+((q.body||{}).qty||(q.body||{}).count)||1));}}
    const _hour464=(db.balanceLog||[]).filter(x=>(x.at||0)>_now464-3600000&&x.userId===_u.id&&(x.coinsDelta||0)<0).reduce((a,x)=>a+Math.abs(x.coinsDelta||0)+Math.abs(x.diamondsDelta||0)*10,0);
    if(amt>=10000){secLog417('large-financial',_u.id,+((q.body||{}).id||(q.body||{}).toId||(q.body||{}).userId)||_u.id,'عملية مالية كبيرة '+p+' بقيمة '+amt,q.ip,'high');
     if(_u.id!==db.firstAdminId)notify(_u.id,'⚠️ عملية مالية كبيرة على حسابك بقيمة '+amt+' كوينز تقريبًا — لو ما كنت أنت، غيّر كلمة السر فورًا','security');}
    else if(_hour464>=30000){const _last464=(db.securityLog||[]).find(e=>e.type==='fin-velocity464'&&e.actorId===_u.id&&(_now464-(e.at||0))<3600000);
     if(!_last464){secLog417('fin-velocity464',_u.id,_u.id,'صرف مالي متسارع/مقطّع: '+_hour464+' كوينز خلال ساعة',q.ip,'high');
      notify(_u.id,'⚠️ صرف كبير من حسابك خلال ساعة ('+_hour464+' كوينز) — لو ما كنت أنت، غيّر كلمة السر فورًا','security');}}} /* 4.64 (68) */
  }catch(e){}
   return _json(body);};}
 if(ks.registration&&p==='/api/register'){r.status(503).json({error:'التسجيل موقوف مؤقتًا من المالك'});return true;}
 if(ks.payments&&['/api/store/checkout','/api/store/verify','/api/manual-topup/request','/api/store/order','/api/store/attach','/api/owner/manual-topup/decide','/api/manual-topup/decide'].includes(p)&&!(_u&&_u.id===db.firstAdminId)){
  r.status(503).json({error:'الدفع والشحن موقوفان مؤقتًا من المالك'});return true;}
 if(ks.store&&['/api/shop/buy','/api/vip/renew','/api/wallet/convert','/api/store/buy'].includes(p)){
  r.status(503).json({error:'المتجر موقوف مؤقتًا من المالك'});return true;}
 if(ks.login&&p==='/api/login'){
  const _idn=String((q.body||{}).username||(q.body||{}).identity||'').toLowerCase();
  const _cand=db.users.find(u=>u.username===_idn||(u.email&&u.email.toLowerCase()===_idn)||(u.phone&&u.phone===_idn));
  if(!_cand||_cand.id!==db.firstAdminId){r.status(503).json({error:'الدخول موقوف مؤقتًا من المالك'});return true;}}
 if(ks.manualTopup&&p==='/api/manual-topup/request'){r.status(503).json({error:'الشحن اليدوي موقوف مؤقتًا من المالك'});return true;}
 if(ks.gifts&&(p==='/api/gifts/send'||p==='/api/dms/gift'||p==='/api/gifts/group'||p==='/api/support/send'||p==='/api/support/room'||p==='/api/fin/transfer439')){
  r.status(503).json({error:'الهدايا موقوفة مؤقتًا من المالك'});return true;}
 /* step-up on sensitive owner/admin ops: TOTP if enabled, else account password.
    Only enforced for admin/owner actors; others get the route's own 403. */
 const _sensitive=(q.method==='POST'&&OWNER_SENSITIVE_417.includes(p))||(q.method==='GET'&&p==='/api/admin/backup');
 if(_sensitive&&_u&&(_u.isAdmin||isOwnerUser(_u)||(db.staffRoles||{})[_u.id]||((db.staffPerms439||{})[_u.id]||[]).length||['/api/rooms/transfer-owner','/api/admin/delete-room'].includes(p))){ /* 4.69: مشرف الإدارة أيضًا بتأكيد إضافي */
  /* app-settings identity check and edit-user non-money edits stay usable for admins without step-up only if no identity/money change */
  const _light=(p==='/api/admin/app-settings'&&!(q.body&&(q.body.appName!==undefined||q.body.logoEmoji!==undefined||q.body.logoImage!==undefined)))
   ||(p==='/api/admin/edit-user'&&!(q.body&&(q.body.coins!==undefined||q.body.diamonds!==undefined||q.body.name!==undefined||q.body.title!==undefined||q.body.xp!==undefined||q.body.verified!==undefined)));
  if(!_light&&!stepUpUser418(_u,q.body,q.headers,q.ip,p)){
   secLogThrottle470('stepup|'+_u.id+'|'+p,'stepup-fail',_u.id,_u.id,'عملية حساسة بلا تحقق إضافي: '+p,q.ip,'high');
   r.status(403).json({error:_u.totpEnabled?'عملية حساسة: اكتب رمز التحقق بخطوتين 🔐':'عملية حساسة: أكّد بكلمة سر حسابك 🔐',
    needStepUp:true,needTotp:!!_u.totpEnabled});return true;}}
 /* idempotency mandatory on financial paths (edit-user only when money fields present) */
 const _fin=q.method==='POST'&&(FIN_PATHS_417.includes(p)||(p==='/api/admin/edit-user'&&q.body&&(q.body.coins!==undefined||q.body.diamonds!==undefined)));
 if(_fin&&_uid){const _ik=String((q.body&&q.body.clientRequestId)||'').trim();
  if(!/^[^\s]{1,80}$/.test(_ik)){r.status(400).json({error:'طلب مالي بلا مفتاح عدم تكرار صالح (clientRequestId) — مرفوض حمايةً من التكرار'});return true;}} /* 4.64 */
 return false;}
function exportData417(q,r){const u=q.user;const me=Object.assign({},u);
 delete me.pass;delete me._totpLastCtr468;delete me.totpPendingAt468;delete me.totpPendingFails468;delete me.walletPinHash;delete me.backupCodesHash;delete me.notifs;delete me.totpSecret;delete me.totpPending;delete me.knownDevices458;delete me.totpFails;for(const _k of Object.keys(me))if(/Hash$|Secret$|Pending$/.test(_k))delete me[_k];if(me.kyc439)me.kyc439={status:me.kyc439.status,idType:me.kyc439.idType,idLast4:me.kyc439.idLast4,at:me.kyc439.at,decidedAt:me.kyc439.decidedAt||null};
 secLog417('data-export',u.id,u.id,'تصدير بيانات الحساب',q.ip,'warn');
 r.set('Cache-Control','no-store');r.set('Content-Disposition','attachment; filename="multaqa-my-data.json"');
 r.json({exportedAt:new Date().toISOString(),account:me,
  dms:db.dms.filter(m=>((!m.groupId&&(m.from===u.id||m.to===u.id))||(m.groupId&&groupMsgVisible479(m,u)))&&!(m.deletedFor||[]).includes(u.id)).map(m=>Object.assign({},m,{replyTo:sanitizeReply479(m,u)})), /* 4.79 */
  orders:db.orders.filter(o=>o.userId===u.id).map(o=>orderPub(o)),
  gifts:db.gifts.filter(g=>g.fromId===u.id||g.toId===u.id),
  moments:(db.moments||[]).filter(m=>m.userId===u.id),
  balanceLog:(db.balanceLog||[]).filter(x=>x.userId===u.id),
  balanceLogArchived481:(()=>{const a=(db.ledgerArchive481&&db.ledgerArchive481.byUser&&db.ledgerArchive481.byUser[u.id])||null;
   return a?Object.assign({},a,{note:'مجموع قيود دفتر مؤرشفة أقدم من المحفوظة أعلاه — التفاصيل في نسخة المالك المشفرة'}):null;})(), /* 4.81 (9) */
  withdrawals:(db.withdrawals438||[]).filter(x=>x.userId===u.id).map(x=>Object.assign({},x,{account:undefined,accountEnc:undefined})),
  earnings:(db.earnLog438||[]).filter(x=>x.userId===u.id||x.fromId===u.id),
  grants:(db.grantLog||[]).filter(g=>g.toId===u.id),
  groups:(db.groupChats||[]).filter(g=>(g.members||[]).includes(u.id)).map(g=>({id:g.id,name:g.name,createdBy:g.createdBy,members:g.members})),
  families:(db.families||[]).filter(f=>(f.members||[]).some(m=>m.userId===u.id))
   .map(f=>({id:f.id,name:f.name,leaderId:f.leaderId,myRole:(f.members.find(m=>m.userId===u.id)||{}).role,
    myChat:(f.chat||[]).filter(c=>c.userId===u.id)})),
  tickets:(db.tickets||[]).filter(t=>t.userId===u.id),
  notifications:u.notifs||[],
  followRequests:{sent:(db.followReqs||[]).filter(x=>x.from===u.id),received:(db.followReqs||[]).filter(x=>x.to===u.id)},
  dmRequests:{sent:(db.dmReqs||[]).filter(x=>x.from===u.id),received:(db.dmReqs||[]).filter(x=>x.to===u.id)},
  manualTopupRequests:(db.manualTopupRequests||[]).filter(x=>x.userId===u.id),
  reportsMade:(db.reports||[]).filter(x=>x.from===u.id).map(x=>Object.assign({},x,{dmText:undefined,roomText:undefined})), /* 4.79: نسخة البلاغ لا تبقى في تصدير المبلّغ */
  roomsOwned:(db.rooms||[]).filter(x=>x.ownerId===u.id).map(x=>({id:x.id,name:x.name,createdAt:x.createdAt||null})),
  sessions:Object.entries(db.sessionMeta||{}).filter(([t,m])=>m.userId===u.id&&db.sessions[t]===u.id).map(([t,m])=>({at:m.at,lastActivity:m.lastActivity||m.at,ua:m.ua||'',ip:m.ip||'',current:t===tokHash(q.token)})),
  notifDevices:Object.values(db.pushTokens467||{}).filter(d=>d.userId===u.id).map(d=>({at:d.at})),
  groupMessages:(db.groupChats||[]).filter(g=>(g.members||[]).includes(u.id)).map(g=>({id:g.id,name:g.name,messages:db.dms.filter(m=>m.groupId===g.id&&!(m.deletedFor||[]).includes(u.id)&&groupMsgVisible479(m,u)).map(m=>Object.assign({},m,{replyTo:sanitizeReply479(m,u)}))})), /* 4.79 */
  momentCommentsMine:(db.moments||[]).flatMap(m=>(m.comments||[]).filter(c=>c.userId===u.id).map(c=>({momentId:m.id,text:c.text,at:c.at}))),
  momentLikesMine:(db.moments||[]).filter(m=>(m.likes||[]).includes(u.id)).map(m=>m.id),
  reportsAboutMe:(db.reports||[]).filter(x=>x.about===u.id).map(x=>({reason:x.reason||'',status:x.status||'',at:x.at})), /* 4.69 (115): بلا نص رسائل ولا هوية المبلّغ */
  roomChatMine:Object.entries(db.roomChat||{}).map(([roomId,msgs])=>({roomId,messages:(msgs||[]).filter(m=>m.userId===u.id)})).filter(x=>x.messages.length),
  verifyRequests:(db.verifyReqs||[]).filter(x=>x.userId===u.id).map(x=>({status:x.status,at:x.at,decidedAt:x.decidedAt||null})),
  securityEvents:(db.securityLog||[]).filter(e=>e.targetId===u.id||e.actorId===u.id).slice(0,200).map(e=>Object.assign({},e,{ip:e.actorId===u.id?e.ip:null}))
   .map(e=>({type:e.type,detail:e.detail,ip:e.ip,at:e.at}))});}
/* --- 2FA endpoints --- */
app.get('/api/security/status',auth,(q,r)=>r.json({totpEnabled:!!q.user.totpEnabled,
 sessions:Object.entries(db.sessionMeta||{}).filter(([t,m])=>m.userId===q.user.id&&db.sessions[t]===q.user.id).length,
 backupCodes:(q.user.backupCodesHash||[]).length,isOwner:isOwnerUser(q.user),role:roleOf469(q.user),rolePerms:rolePerms469(q.user),roleMatrix:ROLE_PERMS_469})); /* 4.69 (118-120) */
app.post('/api/security/2fa/setup',auth,(q,r)=>{
 const _pg468=pwGate468(q,q.body.password,'2fa-setup');if(!_pg468.ok)return r.status(_pg468.locked?429:403).json({error:_pg468.locked?'محاولات كثيرة غلط، انتظر 10 دقائق':'كلمة السر غلط'});
 if(q.user.totpEnabled)return r.status(400).json({error:'التحقق بخطوتين مفعّل أصلًا'});
 const secret=b32enc417(crypto.randomBytes(20));q.user.totpPending=totpEnc418(secret);q.user.totpPendingAt468=Date.now();q.user.totpPendingFails468=0;
 secLog417('2fa-setup',q.user.id,q.user.id,'بدء إعداد التحقق بخطوتين',q.ip,'warn');notify(q.user.id,'بدأ إعداد التحقق بخطوتين لحسابك 🔐 إن مو أنت غيّر كلمة سرك','security');save();
 r.json({ok:true,secret,otpauth:'otpauth://totp/'+encodeURIComponent('ملتقى الأحبة:'+q.user.username)+'?secret='+secret+'&issuer='+encodeURIComponent('ملتقى الأحبة')+'&digits=6&period=30',
  note:'امسح الرمز بتطبيق مصادقة (Google Authenticator) أو اكتب السر يدويًا، ثم أكّد برمز من 6 أرقام.'});});
app.post('/api/security/2fa/enable',auth,(q,r)=>{
 if(!q.user.totpPending)return r.status(400).json({error:'ابدأ الإعداد أولًا'});
 if(!q.user.totpPendingAt468||Date.now()-q.user.totpPendingAt468>10*60*1000){q.user.totpPending=null;q.user.totpPendingAt468=null;save();return r.status(400).json({error:'انتهى إعداد التحقق (10 دقائق)، ابدأ من جديد'});}
 const _ctr468=totpCounter468(totpDec418(q.user.totpPending),String(q.body.code||''));
 if(_ctr468<0){q.user.totpPendingFails468=(q.user.totpPendingFails468||0)+1;
  if(q.user.totpPendingFails468>=5){q.user.totpPending=null;q.user.totpPendingAt468=null;q.user.totpPendingFails468=0;
   secLog417('2fa-enable-lockout',q.user.id,q.user.id,'أُلغي إعداد التحقق بعد 5 رموز غلط',q.ip,'high');save();
   return r.status(429).json({error:'رموز غلط كثيرة، أُلغي الإعداد — ابدأ من جديد'});}
  save();return r.status(403).json({error:'الرمز غلط، جرّب الرمز الحالي'});}
 q.user.totpSecret=totpEnc418(totpDec418(q.user.totpPending));q.user.totpPending=null;q.user.totpPendingAt468=null;q.user.totpPendingFails468=0;q.user.totpEnabled=true;q.user._totpLastCtr468=_ctr468;
 secLog417('2fa-enable',q.user.id,q.user.id,'تفعيل التحقق بخطوتين',q.ip,'warn');
 for(const t in db.sessions)if(db.sessions[t]===q.user.id&&t!==tokHash(q.token)){delete db.sessions[t];if(db.sessionMeta)delete db.sessionMeta[t];}if(typeof disconnectSessions417==='function')disconnectSessions417(q.user.id,tokHash(q.token));notify(q.user.id,'تم تفعيل التحقق بخطوتين 🔐 وأُنهيت جلساتك الأخرى','security');save();r.json({ok:true});});
app.post('/api/security/2fa/disable',auth,(q,r)=>{
 {const _pg=pwGate468(q,q.body.password,'account-sensitive');if(!_pg.ok)return r.status(_pg.locked?429:403).json({error:_pg.locked?'محاولات كثيرة غلط، انتظر 10 دقائق':'كلمة السر غلط'});}
 if(q.user.totpEnabled){const _g=totpGate418(q.user,String(q.body.code||''),q.ip,'2fa-disable');if(!_g.ok)return r.status(_g.locked?429:403).json({error:_g.locked?'انقفل رمز التحقق مؤقتًا، انتظر 10 دقائق':'اكتب رمز التحقق الحالي لإيقافه',locked:!!_g.locked});}
 q.user.totpEnabled=false;q.user.totpSecret=null;q.user.totpPending=null;q.user.totpPendingAt468=null;q.user.backupCodesHash=[]; /* 4.68: إيقاف MFA يبطل رموز الاستعادة */
 secLog417('2fa-disable',q.user.id,q.user.id,'إيقاف التحقق بخطوتين',q.ip,'high');
 for(const t in db.sessions)if(db.sessions[t]===q.user.id&&t!==tokHash(q.token)){delete db.sessions[t];if(db.sessionMeta)delete db.sessionMeta[t];}if(typeof disconnectSessions417==='function')disconnectSessions417(q.user.id,tokHash(q.token));notify(q.user.id,'تم إيقاف التحقق بخطوتين ⚠️ وأُنهيت جلساتك الأخرى','security');save();r.json({ok:true});});
/* --- devices & login history --- */
app.get('/api/security/devices',auth,(q,r)=>{
 const list=Object.entries(db.sessionMeta||{})
  .filter(([t,m])=>m.userId===q.user.id&&db.sessions[t]===q.user.id)
  .map(([t,m])=>({id:t.slice(0,12),at:m.at,lastActivity:m.lastActivity||m.at,ua:m.ua||'',ip:m.ip||'',current:t===tokHash(q.token)}))
  .sort((a,b)=>b.at-a.at);
 r.json({devices:list});});
app.post('/api/security/sessions/revoke-all',auth,(q,r)=>{
 const _pg468=pwGate468(q,q.body.password||q.body.confirmPassword,'revoke-all');if(!_pg468.ok)return r.status(_pg468.locked?429:403).json({error:_pg468.locked?'محاولات كثيرة غلط، انتظر 10 دقائق':'إنهاء كل الجلسات يحتاج كلمة السر 🔐'});
 if(q.user.totpEnabled&&!totpGate418(q.user,String(q.body.totp||''),q.ip,'revoke-all').ok)
  return r.status(403).json({error:'اكتب رمز التحقق بخطوتين 🔐',needStepUp:true,needTotp:true});
 let n=0;for(const t in db.sessions)if(db.sessions[t]===q.user.id){delete db.sessions[t];if(db.sessionMeta)delete db.sessionMeta[t];n++;}
 disconnectSessions417(q.user.id,null);
 secLog417('sessions-revoke-all',q.user.id,q.user.id,'إنهاء كل الجلسات ('+n+')',q.ip,'high');clearSessionCookies477(q,r);
 save();r.json({ok:true,revoked:n});});
app.get('/api/security/login-history',auth,(q,r)=>r.json({history:(db.securityLog||[])
 .filter(e=>(e.targetId===q.user.id||e.actorId===q.user.id)&&/^(login|recover|reactivate|account-|first-device|2fa|sessions|password|privacy-change|contact-change|username-change|data-export|new-device|backup|unblock|user-block|block|totp|stepup|forbidden|large-financial|fin-velocity|perm-change|pin-|owner-force-logout)/ /* 4.70 (125-130) */.test(e.type)).slice(0,100)
 .map(e=>({type:e.type,detail:e.detail,ip:(e.actorId===q.user.id&&!/^(login-fail|login-lockout|recover|reactivate-fail)/.test(e.type))?(e.ip||''):'' /* 4.71 (133): لا IP للفاعل عند المستهدَف */ ,at:e.at}))})); /* 4.69 (117) */
/* --- privacy center --- */
const PRIV_KEYS_417={accountPrivate:'bool',showProfile:'bool',showAvatar:'bool',showDetails:'bool',showLastSeen:'bool',showOnline:'bool',
 showFollowers:'bool',showFollowing:'bool',dmFrom:'mode',roomInviteFrom:'mode',mentionFrom:'mode',commentFrom:'mode',followFrom:'followMode'};
app.get('/api/security/privacy',auth,(q,r)=>{const p=q.user.privacy||{};
 r.json({privacy:{accountPrivate:!!p.accountPrivate,showProfile:p.showProfile!==false,showAvatar:p.showAvatar!==false,showDetails:!!p.showDetails,
  showLastSeen:p.showLastSeen!==false,showOnline:p.showOnline!==false,showFollowers:p.showFollowers!==false,
  showFollowing:p.showFollowing!==false,dmFrom:p.dmFrom||'follow',roomInviteFrom:p.roomInviteFrom||'all',
  mentionFrom:p.mentionFrom||'all',commentFrom:p.commentFrom||'all',followFrom:p.followFrom||'all',hideMsgPreview:p.hideMsgPreview!==false},
  notifPrefs:q.user.notifPrefs||{},role:roleOf469(q.user),rolePerms:rolePerms469(q.user),
  blocked:(q.user.blocked||[]).map(id=>{const u=byId(id);return u?{id:u.id,name:u.name,username:u.username}:{id};}),
  dataInfo:{collected:['الاسم واسم المستخدم وكلمة سر مشفرة (scrypt)','البريد/الجوال اختياري','تاريخ الميلاد/العمر إن أدخلته (يُعرض العمر فقط وبإذنك)','الصور: صورة الحساب والغلاف وصور الرسائل واللحظات (داخل قاعدة البيانات كبيانات مشفرة النقل)','الصوتيات: رسائل صوتية ولحظات صوتية تحفظها أنت — صوت الغرف المباشر لا يُسجّل ولا يُحفظ','الرسائل الخاصة والجماعية وشات الغرف والتعليقات','مشاهدات الملف الشخصي (عداد وآخر مشاهدة يومية)','بيانات الجلسة: IP وعنوان المتصفح/الجهاز (User-Agent) ووقت الدخول وآخر نشاط، لأمان الحساب','سجل الدخول والأمان والعمليات المالية والهدايا','عناوين IP تظهر أيضًا لخوادم STUN/TURN (Google/Cloudflare STUN وMetered TURN) عند اتصال الصوت لأنها تمرر الاتصال'],
   why:'تشغيل الحساب والغرف والمحفظة وحماية الحساب فقط',
   retention:'الرسائل الخاصة والجماعية: آخر 2000 رسالة لكل محادثة؛ حذف رسالتك يمسح محتواها عند الطرفين، وحذف المحادثة يخفيها من واجهتك حتى يحذفها الطرف الآخر فيُمسح المحتوى، وحذف الحساب يحذف رسائلك. بيانات الحساب حتى حذف الحساب. الجلسات: 90 يومًا كحد أقصى و14 يوم خمول. محاولات الدخول الفاشلة وسجل الأمان: حتى 10000 قيد للتدقيق. السجلات المالية: محفوظة للتدقيق حتى بعد حذف الحساب لكن مجهّلة الهوية. مفاتيح عدم تكرار العمليات المالية: 180 يومًا.',
   external:['Supabase لقاعدة البيانات (إن فعّلها المالك)','Render لاستضافة الخادم','Moyasar للدفع عند تفعيله فقط','Metered TURN لتمرير الصوت عند الحاجة وGoogle/Cloudflare STUN لاكتشاف الاتصال'],
   notCollected:['بيانات بطاقات بنكية','تسجيل صوت الغرف المباشر','موقعك الجغرافي GPS','جهات اتصال هاتفك'],
   deletion:'عند حذف الحساب تُحذف بياناتك الشخصية ورسائلك ومنشوراتك وصورك، ويبقى سجل مالي/أمني مجهّل الهوية للتدقيق ومنع الاحتيال.'}});});
app.post('/api/security/privacy',auth,(q,r)=>{q.user.privacy=q.user.privacy||{};const p=q.body.privacy||{};const _dmFromBefore479=q.user.privacy.dmFrom;
 for(const k of Object.keys(PRIV_KEYS_417)){if(p[k]===undefined)continue;
  if(PRIV_KEYS_417[k]==='bool')q.user.privacy[k]=!!p[k];
  else if(k==='followFrom'){if(['all','friends','none'].includes(p[k]))q.user.privacy[k]=p[k];}
  else if(['all','follow','friends','none'].includes(p[k]))q.user.privacy[k]=p[k];}
 if(p.hideMsgPreview!==undefined)q.user.privacy.hideMsgPreview=!!p.hideMsgPreview; /* 4.69 (113) */
 if(q.user.privacy.dmFrom)q.user.privacy.allowDm=q.user.privacy.dmFrom==='all'; /* 4.69 (111): مزامنة الحقل القديم */
 if(_dmFromBefore479!==q.user.privacy.dmFrom)q.user.privacy.dmFromAt479=Date.now(); /* 4.79 */
 secLog417('privacy-change',q.user.id,q.user.id,'تحديث إعدادات الخصوصية',q.ip,'info');
 save();r.json({ok:true,privacy:q.user.privacy});});
app.post('/api/security/unblock',auth,(q,r)=>{const t=byId(+q.body.id);
 q.user.blocked=(q.user.blocked||[]).filter(x=>x!==+q.body.id);
 secLog417('unblock',q.user.id,+q.body.id||null,'فك حظر '+(t?t.username:+q.body.id),q.ip,'info');
 save();r.json({ok:true,blocked:q.user.blocked});});
/* --- follow requests --- */
app.get('/api/follow-requests',auth,(q,r)=>r.json({requests:(db.followReqs||[])
 .filter(x=>x.to===q.user.id&&x.status==='pending')
 .map(x=>{const u=byId(x.from);return{id:x.id,from:x.from,name:u?u.name:x.fromName,username:u?u.username:'',at:x.at};})}));
app.post('/api/follow-requests/decide',auth,(q,r)=>{
 const fr=(db.followReqs||[]).find(x=>x.id===q.body.id&&x.to===q.user.id&&x.status==='pending');
 if(!fr)return r.status(404).json({error:'الطلب غير موجود'});
 const from=byId(fr.from);
 if(q.body.accept&&(q.user.privacy&&q.user.privacy.followFrom==='none'))return r.status(403).json({error:'أنت مقفل المتابعة الحين 🔒'});
 if(q.body.accept){fr.status='accepted';if(from){from.following=from.following||[];if(!from.following.includes(q.user.id))from.following.push(q.user.id);
   notify(from.id,q.user.name+' قبل طلب متابعتك ✅','follow');}}
 else{fr.status='rejected';fr.decidedAt468=Date.now();if(from)notify(from.id,'انرفض طلب متابعتك','follow');}
 save();r.json({ok:true,status:fr.status});});
app.post('/api/followers/remove',auth,(q,r)=>{const t=byId(+q.body.id);
 if(t){t.following=(t.following||[]).filter(x=>x!==q.user.id);
  db.followReqs=(db.followReqs||[]).filter(x=>!(x.from===t.id&&x.to===q.user.id&&x.status==='pending'));}
 save();r.json({ok:true});});
/* --- DM message requests --- */
app.post('/api/dm-requests',auth,(q,r)=>{if(!acctRate468('dmreq479:'+q.user.id,10,3600000))return r.status(429).json({error:'طلبات مراسلة كثيرة، انتظر شوي'}); /* 4.79 (9) */
 const _rt479=clean(q.body.text,300);const _rab479=abuseCheck(q.user.id,_rt479);if(_rab479)return r.status(400).json({error:_rab479});const _rlb479=linkBlock468(q.user,_rt479);if(_rlb479)return r.status(400).json({error:_rlb479});
 const t=byId(+q.body.toUserId);
 if(!t||t.id===q.user.id)return r.status(400).json({error:'مستخدم غير موجود'});
 if((t.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(t.id))return r.status(403).json({error:'فيه حظر بينكم'});
 const mode=(t.privacy&&t.privacy.dmFrom)||'follow';
 if(mode==='none')return r.status(403).json({error:'هذا الشخص مقفل الرسائل الخاصة'});
 if(agePairBlock482(q.user,t)||ageCat482(q.user)==='unknown'||ageCat482(t)==='unknown')return r.status(403).json({error:'ما تقدر تراسل هذا الشخص: اختلاف الفئة العمرية أو عمر غير مسجل'}); /* 4.82 (8/9) */
 if(typeof dmAllowed==='function'&&dmAllowed(q.user,t))return r.json({ok:true,alreadyAllowed:true});
 db.dmReqs=db.dmReqs||[];
 if(db.dmReqs.some(x=>x.from===q.user.id&&x.to===t.id&&x.status==='rejected'&&Date.now()-(x.decidedAt468||x.at)<86400000))
  return r.status(403).json({error:'انرفض طلبك، تقدر تحاول بعد يوم'});
 let ex=db.dmReqs.find(x=>x.from===q.user.id&&x.to===t.id&&x.status==='pending');
 if(!ex){ex={id:'dmr'+Date.now()+crypto.randomBytes(3).toString('hex'),from:q.user.id,fromName:q.user.name,to:t.id,
   text:_rt479,status:'pending',at:Date.now()};db.dmReqs.unshift(ex);
  notify(t.id,q.user.name+' طلب مراسلتك ✉️','dm');}
 save();r.json({ok:true,request:{id:ex.id,status:ex.status}});});
app.get('/api/dm-requests',auth,(q,r)=>r.json({requests:(db.dmReqs||[])
 .filter(x=>x.to===q.user.id&&x.status==='pending')
 .map(x=>{const u=byId(x.from);return{id:x.id,from:x.from,name:u?u.name:x.fromName,username:u?u.username:'',text:x.text,at:x.at};})}));
app.post('/api/dm-requests/decide',auth,(q,r)=>{
 const ex=(db.dmReqs||[]).find(x=>x.id===q.body.id&&x.to===q.user.id&&x.status==='pending');
 if(!ex)return r.status(404).json({error:'الطلب غير موجود'});
 if(q.body.block){ex.status='blocked';q.user.blocked=q.user.blocked||[];
  if(!q.user.blocked.includes(ex.from))q.user.blocked.push(ex.from);}
 else if(q.body.accept){const _from482=byId(ex.from);if(!_from482||agePairBlock482(_from482,q.user)||ageCat482(_from482)==='unknown'||ageCat482(q.user)==='unknown')return r.status(403).json({error:'لا يمكن قبول مراسلة اختلاف الفئة العمرية أو عمر غير مسجل'}); /* 4.82 (8) */
  ex.status='accepted';q.user.dmApproved=q.user.dmApproved||[];
  if(!q.user.dmApproved.includes(ex.from))q.user.dmApproved.push(ex.from);q.user.dmApprovedAt479=q.user.dmApprovedAt479||{};q.user.dmApprovedAt479[ex.from]=Date.now(); /* 4.79 */
  notify(ex.from,q.user.name+' قبل طلب مراسلتك ✅ تقدر تراسله الحين','dm');}
 else ex.status='rejected';ex.decidedAt468=Date.now();
 save();r.json({ok:true,status:ex.status});});
/* --- wallet reconciliation (owner): recompute every balance from ledger --- */
function ledgerDelta418(x){
 if(!x||typeof x!=='object')return null;
 if(Number.isFinite(x.coinsDelta)||Number.isFinite(x.diamondsDelta))
  return {coins:x.coinsDelta||0,diamonds:x.diamondsDelta||0};
 const amt=Number(x.amount||0);
 if(x.kind==='daily'||x.kind==='task'||x.kind==='event')
  return x.currency==='diamonds'?{coins:0,diamonds:amt}:{coins:amt,diamonds:0};
 if(x.kind==='daily-event')return {coins:0,diamonds:amt};
 if(x.kind==='convert'){
  if(x.dir==='dia2coins')return {coins:amt*10,diamonds:-amt};
  if(x.dir==='coins2dia')return {coins:-amt*12,diamonds:amt};
  return null;}
 if(x.kind==='shop')return x.currency==='diamonds'?{coins:0,diamonds:-(x.price||0)}:{coins:-(x.price||0),diamonds:0};
 if(x.kind==='vip-renew')return {coins:0,diamonds:-(x.price||0)};
 return null;}
function reconcile418(){
 const log=db.balanceLog||[];const seen={};let dupOps=0;
 const _arc481=(typeof ledgerArchive481==='function')?ledgerArchive481():null; /* 4.81 (10) */
 if(_arc481)dupOps+=_arc481.dupOps||0;
 for(const x of log){if(x.id){if(seen[x.id])dupOps++;seen[x.id]=1;
  if(_arc481&&_arc481.idHashes&&_arc481.idHashes[ledgerIdHash481(x.id)])dupOps++;}}
 const expected={};let inconsistent=_arc481?(_arc481.inconsistent||0):0;
 if(_arc481)for(const uid of Object.keys(_arc481.byUser||{})){const a=_arc481.byUser[uid];
  expected[uid]={coins:a.coins||0,diamonds:a.diamonds||0,entries:a.entries||0};}
 for(const x of log){const d=ledgerDelta418(x);
  if(!d){inconsistent++;continue;}
  const e=expected[x.userId]=expected[x.userId]||{coins:0,diamonds:0,entries:0};
  e.coins+=d.coins;e.diamonds+=d.diamonds;e.entries++;}
 const diffs=[];
 for(const u of db.users){const e=expected[u.id]||{coins:0,diamonds:0,entries:0};
  const dc=(u.coins||0)-e.coins,dd=(u.diamonds||0)-e.diamonds;
  if(dc||dd)diffs.push({id:u.id,username:u.username,actualCoins:u.coins||0,expectedCoins:e.coins,diffCoins:dc,
   actualDiamonds:u.diamonds||0,expectedDiamonds:e.diamonds,diffDiamonds:dd,ledgerEntries:e.entries});}
 diffs.sort((a,b)=>Math.abs(b.diffCoins)+Math.abs(b.diffDiamonds)*10-(Math.abs(a.diffCoins)+Math.abs(a.diffDiamonds)*10));
 const totalAbs=diffs.reduce((a,d)=>a+Math.abs(d.diffCoins)+Math.abs(d.diffDiamonds)*10,0);
 const bigUsers=diffs.filter(d=>Math.abs(d.diffCoins)>=10000||Math.abs(d.diffDiamonds)>=1000).length;
 const danger=totalAbs>=500000||bigUsers>=3||dupOps>=5;
 return {diffs,totalAbs,bigUsers,dupOps,inconsistent,danger,expected};}
app.get('/api/owner/wallet-reconcile',auth,ownerOnly,(q,r)=>{
 const rec=reconcile418();const log=db.balanceLog||[];const day=Date.now()-86400000;
 const bad=db.users.filter(u=>!Number.isInteger(u.coins||0)||(u.coins||0)<0||!Number.isInteger(u.diamonds||0)||(u.diamonds||0)<0)
  .map(u=>({id:u.id,username:u.username,coins:u.coins,diamonds:u.diamonds}));
 const large=log.filter(x=>(x.at||0)>day&&Math.abs(x.coinsDelta||0)>=10000).slice(0,50);
 let autoStopped=false;
 if(rec.danger&&!(db.killSwitches&&db.killSwitches.gifts)){
  db.killSwitches=db.killSwitches||{};db.killSwitches.gifts=true;autoStopped=true;
  secLog417('reconcile-danger',q.user.id,q.user.id,
   'تسوية: نمط خطر (فروق '+rec.totalAbs+'، مستخدمون كبار '+rec.bigUsers+'، عمليات مكررة '+rec.dupOps+') — أُوقفت الهدايا تلقائيًا',q.ip,'high');
 }else if(rec.totalAbs>=10000){
  secLog417('reconcile-anomaly',q.user.id,q.user.id,'تسوية: فروق كبيرة '+rec.totalAbs+' عند '+rec.diffs.length+' مستخدم',q.ip,'high');
}
 db.lastReconcile={at:Date.now(),totalAbs:rec.totalAbs,diffUsers:rec.diffs.length,danger:rec.danger,autoStopped};
 save();
 r.json({users:db.users.length,totalCoins:db.users.reduce((a,u)=>a+(u.coins||0),0),
  totalDiamonds:db.users.reduce((a,u)=>a+(u.diamonds||0),0),
  ledgerEntries:log.length,ledgerArchived481:(db.ledgerArchive481&&db.ledgerArchive481.count)||0,ledgerArchive481:ledgerArchivePub481(),duplicateOpIds:rec.dupOps,badBalances:bad,largeOps24h:large,
  diffs:rec.diffs.slice(0,100),diffUsers:rec.diffs.length,totalAbsDiff:rec.totalAbs,
  inconsistentEntries:rec.inconsistent,danger:rec.danger,giftsAutoStopped:autoStopped,
  giftsStopped:!!(db.killSwitches&&db.killSwitches.gifts),
  note:'الرصيد المتوقع = مجموع دلتا القيود المتسقة. فرق قد يعني رصيدًا قديمًا قبل السجل أو قيدًا ناقص الدلتا. التصحيح بتعديل محفظة بسبب وcorrectionOf يربطه بالقيد الأصلي، ولا يُمحى القيد. إعادة تشغيل الهدايا من مفاتيح الإيقاف بمركز الأمان.'});});
setInterval(()=>{try{const rec=reconcile418();
 db.lastReconcile={at:Date.now(),totalAbs:rec.totalAbs,diffUsers:rec.diffs.length,danger:rec.danger,auto:true};
 if(rec.danger&&!(db.killSwitches&&db.killSwitches.gifts)){
  db.killSwitches=db.killSwitches||{};db.killSwitches.gifts=true;
  secLog417('reconcile-danger',db.firstAdminId||0,db.firstAdminId||0,'تسوية دورية: نمط خطر (فروق '+rec.totalAbs+') — أُوقفت الهدايا تلقائيًا','','high');
}
 else if(rec.totalAbs>=10000){
  secLog417('reconcile-anomaly',db.firstAdminId||0,db.firstAdminId||0,'تسوية دورية: فروق كبيرة '+rec.totalAbs,'','high');
}
 save();}catch(e){}},3600000).unref();
/* --- owner gift reversal: linked correction, gift marked reversed --- */
app.post('/api/owner/gift-reverse',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;
 const reason=clean(q.body.reason,200);
 if(reason.length<2||q.body.confirm!==true)return r.status(400).json({error:'عكس الهدية يحتاج سببًا وتأكيدًا'});
 const g=(db.gifts||[]).find(x=>String(x.id)===String(q.body.giftId||q.body.id));
 if(!g)return r.status(404).json({error:'الهدية غير موجودة'});
 if(g.status==='reversed'||g.reversedAt)return r.status(409).json({error:'الهدية معكوسة أصلًا'});
 const from=byId(g.fromId),to=byId(g.toId),cost=g.cost||0;
 if(cost>0&&(!from||!to))return r.status(400).json({error:'أحد الطرفين محذوف — صحّح بتعديل محفظة موثق'});
 finSettings438();
 const earnEntry=(db.earnLog438||[]).find(e=>(g.earnId441&&e.id===g.earnId441)||(e.giftRecId441&&String(e.giftRecId441)===String(g.id)))||null; /* 4.63: ربط دقيق فقط، لا مطابقة تقريبية */
 if(earnEntry&&!['pending','approved'].includes(earnEntry.status))return r.status(409).json({error:'أرباح الهدية بحالة '+earnEntry.status+' — ما تنعكس مرتين، صحّح بتعديل محفظة موثق'});
 const earnAmt=earnEntry?Math.max(0,earnEntry.earn||0):(g.earnCoins||0),commAmt=earnEntry?Math.max(0,earnEntry.commission||0):(g.platformCoins||Math.max(0,cost-earnAmt));
 if(cost>0){from.coins=(from.coins||0)+cost;
  const _base441=g.earnBase441!==undefined?g.earnBase441:cost;
  finCredit438(from,_base441,'granted');finCredit438(from,cost-_base441,'free');
  const w=finWallet438(to);w.giftReceivedValue=Math.max(0,w.giftReceivedValue-cost);
  let left=earnAmt;
  if(earnEntry&&earnEntry.status==='pending'){const d=Math.min(w.earnPending,left);w.earnPending-=d;left-=d;}
  if(left>0){const d=Math.min(w.earnApproved,left);w.earnApproved-=d;left-=d;}
  if(left>0)w.earnDebt440=(w.earnDebt440||0)+left;
  if(earnEntry){earnEntry.status='reversed';earnEntry.reversedAt=Date.now();earnEntry.reverseReason=reason;}
  db.platform438.commissionCoins=Math.max(0,db.platform438.commissionCoins-commAmt);
  db.platform438.giftValueCoins=Math.max(0,db.platform438.giftValueCoins-cost);}
 g.status='reversed';g.reversedAt=Date.now();g.reverseReason=reason;g.reversedBy=q.user.id;
 const opId='op_'+crypto.randomBytes(8).toString('hex');
 db.balanceLog=db.balanceLog||[];
 if(cost>0){
  balLog439({id:opId+'-in',userId:from.id,kind:'gift-reversal',coinsDelta:cost,diamondsDelta:0,
   coins:from.coins,diamonds:from.diamonds||0,at:Date.now(),by:q.user.name,byId:q.user.id,reason,
   reversesOpId:g.opId||null,giftId:g.id,correction:true});
  balLog439({id:opId+'-out',userId:to.id,kind:'gift-reversal',coinsDelta:0,earnDelta:-earnAmt,diamondsDelta:0,
   coins:to.coins||0,diamonds:to.diamonds||0,at:Date.now(),by:q.user.name,byId:q.user.id,reason,
   reversesOpId:g.opId||null,giftId:g.id,correction:true});}
 secLog417('gift-reverse',q.user.id,to?to.id:null,'عكس هدية '+g.id+' بقيمة '+cost+' — '+reason,q.ip,'high');
 if(from)notify(from.id,'عكس المالك هدية أرسلتها ورجع لك '+cost+' كوينز — السبب: '+reason,'payment');
 if(to)notify(to.id,'عكس المالك هدية استلمتها وخُصمت أرباحها '+earnAmt+' كوينز — السبب: '+reason,'payment');
 save();r.json({ok:true,gift:g,opId,earnReversed:earnAmt,commissionReversed:commAmt});});
/* --- encrypted backup --- */
app.post('/api/owner/backup-encrypted',auth,ownerOnly,(q,r)=>{
 const pw=String(q.body.password||'');if(pw.length<12)return r.status(400).json({error:'عبارة تشفير النسخة 12 حرفًا على الأقل 🔐'});
 const copy=JSON.parse(JSON.stringify(db));delete copy.sessions;delete copy.sessionMeta;delete copy.secBackups455;delete copy.finEncKey440;delete copy.pushTokens467; /* 4.67 */
 const salt=crypto.randomBytes(16),iv=crypto.randomBytes(12);
 const key=crypto.scryptSync(pw,salt,32,{N:32768,r:8,p:1,maxmem:128*1024*1024}); /* 4.67 */
 const cipher=crypto.createCipheriv('aes-256-gcm',key,iv);
 const enc=Buffer.concat([cipher.update(JSON.stringify({app:'ملتقى الأحبة',exportedAt:new Date().toISOString(),data:copy}),'utf8'),cipher.final()]);
 secLog417('backup-encrypted',q.user.id,q.user.id,'تنزيل نسخة احتياطية مشفرة',q.ip,'high');
 r.set('Cache-Control','no-store');
 r.json({ok:true,format:'multaqa-backup-aes256gcm-v1',kdf:{N:32768,r:8,p:1},salt:salt.toString('base64'),iv:iv.toString('base64'),
  tag:cipher.getAuthTag().toString('base64'),data:enc.toString('base64')});});
app.post('/api/owner/backup-decrypt-check',auth,ownerOnly,(q,r)=>{
 try{const _kdf467=(q.body.kdf&&[16384,32768,65536].includes(+q.body.kdf.N))?{N:+q.body.kdf.N,r:8,p:1,maxmem:128*1024*1024}:undefined;const key=crypto.scryptSync(String(q.body.password||''),Buffer.from(q.body.salt||'','base64'),32,_kdf467); /* 4.67: معاملات مخزنة، القديم افتراضي */
  const d=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(q.body.iv||'','base64'));
  d.setAuthTag(Buffer.from(q.body.tag||'','base64'));
  const plain=Buffer.concat([d.update(Buffer.from(q.body.data||'','base64')),d.final()]).toString('utf8');
  const j=JSON.parse(plain);
  secLog417('backup-decrypt-check',q.user.id,q.user.id,'فحص فك نسخة مشفرة',q.ip,'warn');
  r.json({ok:true,exportedAt:j.exportedAt,users:(j.data&&j.data.users||[]).length,
   note:'النسخة سليمة. للاستعادة الفعلية استخدم مسار الاستعادة بسبب وتأكيد.'});
 }catch(e){r.status(400).json({error:'تعذر فك النسخة: عبارة التشفير أو الملف غلط'});}});
app.post('/api/owner/backup-restore',auth,ownerOnly,(q,r)=>{
 const reason=clean(q.body.reason,200);
 if(q.body.confirm!==true||reason.length<2)return r.status(400).json({error:'الاستعادة تحتاج سببًا وتأكيدًا'});
 let j;
 try{const _kdf467=(q.body.kdf&&[16384,32768,65536].includes(+q.body.kdf.N))?{N:+q.body.kdf.N,r:8,p:1,maxmem:128*1024*1024}:undefined;const key=crypto.scryptSync(String(q.body.password||''),Buffer.from(q.body.salt||'','base64'),32,_kdf467); /* 4.67: معاملات مخزنة، القديم افتراضي */
  const d=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(q.body.iv||'','base64'));
  d.setAuthTag(Buffer.from(q.body.tag||'','base64'));
  j=JSON.parse(Buffer.concat([d.update(Buffer.from(q.body.data||'','base64')),d.final()]).toString('utf8'));
 }catch(e){secLog417('backup-restore-fail',q.user.id,q.user.id,'فشل فك نسخة مشفرة للاستعادة',q.ip,'high');
  return r.status(400).json({error:'تعذر فك النسخة: عبارة التشفير أو الملف غلط'});}
 const data=j&&j.data;
 if(!data||!Array.isArray(data.users)||!data.users.length)return r.status(400).json({error:'ملف نسخة غير صالح'});
 if(!data.users.some(u=>u&&u.id===q.user.id))return r.status(400).json({error:'النسخة لا تحتوي حساب المالك الحالي — مرفوضة'});
 const ids=new Set(),names=new Set();
 for(const u of data.users){
  if(!u||!Number.isInteger(u.id)||u.id<=0||typeof u.username!=='string'||!/^[a-z0-9_.-]{3,30}$/.test(u.username)||typeof u.pass!=='string'||!(u.pass.includes(':')||u.pass.startsWith('sc2$')))
   return r.status(400).json({error:'ملف نسخة غير صالح: بيانات مستخدم ناقصة'});
  if(ids.has(u.id)||names.has(u.username))return r.status(400).json({error:'ملف نسخة غير صالح: تكرار'});
  if((u.coins!==undefined&&(!Number.isInteger(u.coins)||u.coins<0||u.coins>100000000))||(u.diamonds!==undefined&&(!Number.isInteger(u.diamonds)||u.diamonds<0||u.diamonds>10000000)))
   return r.status(400).json({error:'ملف نسخة غير صالح: أرصدة'});
  ids.add(u.id);names.add(u.username);}
 return doRestore485(q,r,data,{exportedAt:j.exportedAt||null}); /* 4.88 (8/9): نفس مسار الاستعادة الذرية بلقطة دائمة */});
/* --- owner security center + kill switches --- */
app.get('/api/owner/security-log471',auth,ownerOnly,(q,r)=>{ /* 4.71 (135): ترقيم/فلترة/تصدير سجل الأمان للمالك فقط */
 const offset=Math.max(0,Math.min(10000,+q.query.offset||0));
 const limit=Math.max(1,Math.min(1000,+q.query.limit||100));
 const type=clean(q.query.type||'',60),sev=clean(q.query.severity||'',10),txt=clean(q.query.q||'',80).toLowerCase();
 let log=(db.securityLog||[]).slice();
 const beforeId=clean(q.query.beforeId||'',60);
 if(beforeId){const _bi=log.findIndex(e=>e.id===beforeId);if(_bi>=0)log=log.slice(_bi+1);} /* 4.71-review: مؤشر ثابت لا ينزاح بقيد الاطلاع نفسه */
 if(type)log=log.filter(e=>e.type===type);
 if(sev)log=log.filter(e=>e.severity===sev);
 if(txt)log=log.filter(e=>String(e.detail||'').toLowerCase().includes(txt)||String(e.type||'').includes(txt));
 r.set('Cache-Control','no-store');
 r.json({total:log.length,offset,limit,chain:secChainInfo418(),entries:log.slice(offset,offset+limit)});});
app.get('/api/owner/security-center',auth,ownerOnly,(q,r)=>{
 const log=db.securityLog||[];const day=Date.now()-86400000;
 const byType=t=>log.filter(e=>e.type===t).slice(0,30);
 const largeOps=(db.balanceLog||[]).filter(x=>(x.at||0)>day&&Math.abs(x.coinsDelta||0)>=10000).slice(0,30);
 const reportCounts={};for(const x of db.reports||[])if(x.about)reportCounts[x.about]=(reportCounts[x.about]||0)+1;
 r.json({version:APP_VERSION,envWarnings480:envWarnings480(),chainOk:secChainOk417(),adminChainOk:adminChainOk471(),chain:secChainInfo418(),lastReconcile:db.lastReconcile||null,
  server:{uptimeSec:Math.floor(process.uptime()),memoryMB:Math.round(process.memoryUsage().rss/1048576),
   dbBytes:JSON.stringify(db).length,supabase:(typeof SUPA_ON!=='undefined'&&SUPA_ON)?'متصل/مضبوط':'غير مضبوط — حفظ محلي'},
  counts:{users:db.users.length,online:new Set([...io.sockets.sockets.values()].map(x=>x.data.userId).filter(Boolean)).size,
   securityEvents24h:log.filter(e=>e.at>day).length,failedLogins24h:log.filter(e=>e.type==='login-fail'&&e.at>day).length,
   openReports:(db.reports||[]).filter(x=>!x.done).length},
  failedLogins:log.filter(e=>/login-fail|login-2fa-fail|totp-lockout|recover/.test(e.type)).slice(0,50)
   .map(e=>Object.assign({},e,{username:e.targetId?(byId(e.targetId)||{}).username||null:null})),
  alerts:log.filter(e=>e.severity==='high').slice(0,30),
  permissionAttempts:log.filter(e=>/stepup|forbidden|recover|backup|2fa|sensitive-view/.test(e.type)).slice(0,50),
  suspiciousGifts:(db.gifts||[]).filter(g=>g.status==='reversed'||(g.cost||0)>=5000).slice(0,30),
  giftEffectLog:(db.giftEffectLog||[]).slice(0,30),
  backup:{encrypted:true,plainDisabled:true,lastBackupAt:(log.find(e=>/backup/.test(e.type))||{}).at||null,
   snapshotAvailable:!!global._preRestoreSnapshot},
  services:{supabase:(typeof SUPA_ON!=='undefined'&&SUPA_ON)?'مضبوط':'غير مضبوط — حفظ محلي',
   turn:process.env.TURN_URLS?'مضبوط (للمسجلين فقط)':'غير مضبوط — STUN فقط',
   moyasar:(typeof MOY_ON!=='undefined'&&MOY_ON)?'مفعّل':'غير مفعّل'},
  largeWalletOps24h:largeOps,
  suspiciousAccounts:Object.entries(reportCounts).filter(([,n])=>n>=3)
   .map(([id,n])=>({id:+id,name:(byId(+id)||{}).name||'محذوف',reports:n})),
  adminLog:(db.adminLog||[]).slice(0,50),securityLog:log.slice(0,100),
  privateRoomAttempts:log.filter(e=>/room-pass|private-room/.test(e.type)).slice(0,50),
  walletTamper:log.filter(e=>/forbidden|payment|large-financial|reconcile/.test(e.type)).slice(0,50),
  lastReconcile:db.lastReconcile||null,
  totpEncryption:(typeof totpEncKey418==='function'&&totpEncKey418())?'مشفّر بمفتاح خادم ✅':'غير مشفّر — اضبط TOTP_ENC_KEY في بيئة الخادم ⚠️',
  updateStatus:'الإصدار '+APP_VERSION+' • فحص تبعيات npm audit يحتاج تشغيله يدويًا عند كل تحديث (لا يُشغّل تلقائيًا)',
  killSwitches:db.killSwitches||{},
  external:{moyasar:(typeof MOY_ON!=='undefined'&&MOY_ON)?'مفعّل':'غير مفعّل — يحتاج حساب تاجر ومفاتيح',
   smsEmail:'غير مفعّل — يحتاج خدمة SMS/بريد',push:'غير مفعّل — يحتاج VAPID/FCM',
   biometric:'غير مفعّل — يحتاج WebAuthn على جهاز المستخدم',captcha:'غير مفعّل'}});});
app.post('/api/owner/security/kill',auth,ownerOnly,(q,r)=>{
 if(!stepUpOk417(q))
  return r.status(403).json({error:'مفاتيح الإيقاف تحتاج تأكيد كلمة السر أو رمز التحقق 🔐',needStepUp:true,needTotp:!!q.user.totpEnabled});
 const key=clean(q.body.key,30);if(!['registration','manualTopup','gifts','payments','store','login','rooms'].includes(key))
  return r.status(400).json({error:'مفتاح غير معروف'});
 db.killSwitches=db.killSwitches||{};db.killSwitches[key]=!!q.body.on;
 secLog417('kill-switch',q.user.id,q.user.id,(q.body.on?'إيقاف ':'تشغيل ')+key,q.ip,'high');
 save();r.json({ok:true,killSwitches:db.killSwitches});});
app.post('/api/owner/security/force-logout-user',auth,ownerOnly,(q,r)=>{
 const t=byId(+q.body.id);if(!t)return r.status(400).json({error:'مستخدم غير موجود'});
 let n=0;for(const k in db.sessions)if(db.sessions[k]===t.id){delete db.sessions[k];if(db.sessionMeta)delete db.sessionMeta[k];n++;}
 disconnectSessions417(t.id,null);
 secLog417('owner-force-logout',q.user.id,t.id,'إنهاء جلسات '+t.username+' ('+n+')',q.ip,'high');
 save();r.json({ok:true,revoked:n});});
/* --- mic control (4.18): lock by userId, ranks, owner-final, policy, micManage --- */
function micRole418(r,uid){
 if(!uid)return 'guest';
 if(uid===db.firstAdminId)return 'appOwner';
 if(r.ownerId===uid)return 'owner';
 const u=byId(uid);if(u&&u.isAdmin)return 'admin';
 if(r.mods&&r.mods[uid])return r.mods[uid];
 return 'member';}
function micRank418(r,uid){return {appOwner:8,owner:7,admin:6,manager:5,mod:4,host:3,member:2,guest:1}[micRole418(r,uid)]||2;} /* 4.70 (121-124) */
function canMicManage418(r,uid){return canPerm432(r,uid,'mic');} /* 4.78: إدارة المايك بمنح صاحب الروم فقط، لا افتراضي لأي دور ولا للمدير العام */
function micLock418(r,uid){return (uid&&r.micLocksByUser)?r.micLocksByUser[uid]||null:null;}
function canUnlock418(r,actorId,lock){
 if(!lock)return true;
 const role=micRole418(r,actorId);
 if(role==='appOwner')return true;
 if(actorId===lock.by)return true;
 if(lock.byRole==='appOwner')return false;
 if(lock.byRole==='owner')return role==='owner';
 if(lock.byRole==='admin')return ['owner','admin'].includes(role);
 return canPerm432(r,actorId,'micLock')&&micRank418(r,actorId)>=(lock.byRank||3);} /* 4.78 */
function canChangeMicPolicy418(r,actorId){
 const role=micRole418(r,actorId);
 if(role==='appOwner'||role==='owner')return true;
 if(!canPerm432(r,actorId,'micLock'))return false; /* 4.78 */
 if(!r.micPolicyByRank||r.micPolicyById===actorId)return true;
 return micRank418(r,actorId)>r.micPolicyByRank;} /* 4.69: لا عكس سياسة مساوٍ/أعلى، وصاحب السياسة يغيّر سياسته */
function setMicPolicyMeta418(r,s,bulk){
 r.micPolicyBulk=!!bulk;r.micPolicyById=s.data.userId;
 r.micPolicyByRole=micRole418(r,s.data.userId);
 r.micPolicyByRank=micRank418(r,s.data.userId);r.micPolicyByName=s.data.name;}
function micRateOk418(s,kind){
 const now=Date.now();s.data._micRate=s.data._micRate||{};
 const lim=kind==='ask'?10:30;
 const a=(s.data._micRate[kind]||[]).filter(x=>now-x<60000);
 if(a.length>=lim)return false;a.push(now);s.data._micRate[kind]=a;return true;}
function micState418(r,sid,u){
 const lock=micLock418(r,u.userId);
 if(lock)return lock.byRole==='owner'||lock.byRole==='appOwner'?'locked-owner':lock.byRole==='admin'?'locked-admin':'locked-mod';
 if(r.micOpenAllowed===false&&!canPerm432(r,u.userId,'micLock')&&!(r.micPolicyExceptions&&r.micPolicyExceptions[u.userId]))return 'denied';
 if(r.muted[sid])return 'admin-muted';
 if(u.selfMuted)return 'self';
 return 'open';}
function micCanSpeak418(r,s){
 const u=r.users[s.id];if(!u||u.seat===null||u.seat===undefined)return false;
 if(!s.data.userId)return false;
 if(micLock418(r,s.data.userId))return false;
 if(r.micOpenAllowed===false&&!canPerm432(r,s.data.userId,'micLock')&&!(r.micPolicyExceptions&&r.micPolicyExceptions[s.data.userId]))return false;
 if(r.muted[s.id]||u.selfMuted)return false;
 return true;}
function micLog418(r,s,action,target,reason,before,after){
 try{db.micLogs=db.micLogs||{};const arr=db.micLogs[r.id]=db.micLogs[r.id]||[];
  arr.unshift({id:'mic'+Date.now()+crypto.randomBytes(3).toString('hex'),roomId:r.id,roomName:r.name,
   action,byId:s?s.data.userId:null,byName:s?s.data.name:'النظام',
   byRole:s?micRole418(r,s.data.userId):'system',
   targetId:target?target.userId:null,targetName:target?target.name:'',
   reason:clean(reason,160),before:before||null,after:after||null,seq:r.micSeq||0,at:Date.now()});
  db.micLogs[r.id]=arr.slice(0,500);save();}catch(e){}}
function micLog417(r,s,action,target,reason){micLog418(r,s,action,target,reason);}
function applyMicState418(r,s){
 const u=r.users[s.id];if(!u)return;
 const lock=micLock418(r,s.data.userId);
 if(lock||(r.micOpenAllowed===false&&!canPerm432(r,s.data.userId,'micLock')&&!(r.micPolicyExceptions&&r.micPolicyExceptions[s.data.userId]))){ /* 4.75: استثناء السياسة يُحترم عند الصعود */
  r.muted[s.id]=true;u.selfMuted=true;u.speaking=false;
  io.to(s.id).emit('forceMute',true);
  io.to(s.id).emit('micState',{locked:!!lock,denied:!lock,reason:lock?lock.reason:'فتح المايك ممنوع حاليًا',
   byName:lock?lock.byName:'إدارة الروم',byRole:lock?lock.byRole:null,micOpenAllowed:r.micOpenAllowed!==false,seq:r.micSeq||0});
 }}
function applyMicLock418(r,targetUserId,actorSocket,reason,kind){
 if(targetUserId===db.firstAdminId)return null; /* 4.60: مايك مالك التطبيق لا يُقفل */
 r.micLocksByUser=r.micLocksByUser||{};
 const _existing=micLock418(r,targetUserId);
 if(_existing&&!canUnlock418(r,actorSocket.data.userId,_existing)){
  micLog418(r,actorSocket,'mic-relock-denied',{userId:targetUserId,name:(byId(targetUserId)||{}).name||''},'محاولة إعادة قفل فوق قفل '+_existing.byRole,'locked','locked');
  return null;}
 r.micSeq=(r.micSeq||0)+1;
 const before=micLock418(r,targetUserId)?'locked':'unlocked';
 r.micLocksByUser[targetUserId]={by:actorSocket.data.userId,byName:actorSocket.data.name,
  byRole:micRole418(r,actorSocket.data.userId),byRank:micRank418(r,actorSocket.data.userId),
  at:Date.now(),reason:clean(reason,160),kind:kind||'disciplinary',seq:r.micSeq};
 let target=null;
 for(const sid of Object.keys(r.users))if(r.users[sid].userId===targetUserId){
  target=r.users[sid];r.muted[sid]=true;target.selfMuted=true;target.speaking=false;
  const ts=io.sockets.sockets.get(sid);if(ts)ts.data._micOpenReq=null;
  io.to(sid).emit('forceMute',true);
  io.to(sid).emit('micState',{locked:true,reason:clean(reason,160),byName:actorSocket.data.name,
   byRole:micRole418(r,actorSocket.data.userId),seq:r.micSeq});}
 micLog418(r,actorSocket,'mic-lock',target||{userId:targetUserId,name:(byId(targetUserId)||{}).name||''},reason,before,'locked');
 persistRoomMeta(r);return r.micLocksByUser[targetUserId];}
function clearMicLock418(r,targetUserId,actorSocket,reason){
 const lock=micLock418(r,targetUserId);if(!lock)return false;
 r.micSeq=(r.micSeq||0)+1;delete r.micLocksByUser[targetUserId];
 let target=null;
 for(const sid of Object.keys(r.users))if(r.users[sid].userId===targetUserId){
  target=r.users[sid];
  const policyDenied=r.micOpenAllowed===false&&!canPerm432(r,targetUserId,'micLock')
   &&!(r.micPolicyExceptions&&r.micPolicyExceptions[targetUserId]);
  if(policyDenied||target.adminMuted){r.muted[sid]=true;}
  else r.muted[sid]=false;
  target.selfMuted=true;target.speaking=false;
  io.to(sid).emit('micState',{locked:false,denied:!!policyDenied,adminMuted:!!target.adminMuted,
   selfMuted:true,byName:actorSocket.data.name,
   micOpenAllowed:r.micOpenAllowed!==false,seq:r.micSeq,
   note:policyDenied?'انفك القفل لكن فتح المايك ممنوع بالسياسة':target.adminMuted?'انفك القفل لكن لسا مكتوم إداريًا':'انفك القفل، افتح مايكك بنفسك'});}
 micLog418(r,actorSocket,'mic-unlock',target||{userId:targetUserId,name:(byId(targetUserId)||{}).name||''},
  reason||'','locked','unlocked-self-muted');
 persistRoomMeta(r);return true;}
/* 4.25: one clear path for every admin mic layer. Owner/appOwner-final
   locks and higher-rank admin mutes/policy stay protected: a lower-rank
   mod gets a clear error naming the blocker instead of a silent no-op.
   Self-mute is never cleared for the member (consent to open). */
function clearAdminMic425(r,targetUserId,actorSocket,reason){
 const cleared=[];const actorId=actorSocket.data.userId;
 const actorRank=micRank418(r,actorId);
 const lock=micLock418(r,targetUserId);
 if(lock&&!canUnlock418(r,actorId,lock))
  return {ok:false,error:'مايكه مقفل من '+(lock.byName||'إدارة أعلى')+' 🔒 قراره ما ينفك بصلاحيتك',state:micState418(r,Object.keys(r.users).find(sid=>r.users[sid].userId===targetUserId)||'',Object.values(r.users).find(u=>u.userId===targetUserId)||{userId:targetUserId})};
 let target=null,targetSid=null;
 for(const sid of Object.keys(r.users))if(r.users[sid].userId===targetUserId){target=r.users[sid];targetSid=sid;}
 const _amRec480=r.adminMutedByUser480?r.adminMutedByUser480[targetUserId]:null; /* 4.80: فك كتم الغائب برتبته المحفوظة */
 const _amRank480=target&&target.adminMuted?(target.adminMutedByRank||0):(_amRec480?(_amRec480.byRank||0):0);
 if((target&&target.adminMuted||_amRec480)&&_amRank480>actorRank&&micRole418(r,actorId)!=='appOwner')
  return {ok:false,error:'مكتوم من إدارة أعلى 🔇 ما ينفك بصلاحيتك',state:'admin-muted'};
 const policyDenied=r.micOpenAllowed===false&&!canPerm432(r,targetUserId,'micLock')
  &&!(r.micPolicyExceptions&&r.micPolicyExceptions[targetUserId]);
 if(policyDenied&&!canChangeMicPolicy418(r,actorId)&&!lock&&!(target&&target.adminMuted))
  return {ok:false,error:'فتح المايك ممنوع بسياسة '+(r.micPolicyByName||'إدارة أعلى')+' 🚫 ما تنفك بصلاحيتك',state:'denied'};
 if(lock){clearMicLock418(r,targetUserId,actorSocket,reason||'فك قفل');cleared.push('lock');}
 if(policyDenied&&canChangeMicPolicy418(r,actorId)){
  r.micPolicyExceptions=r.micPolicyExceptions||{};r.micPolicyExceptions[targetUserId]=true;
  cleared.push('policy');persistRoomMeta(r);}
 if(_amRec480){delete r.adminMutedByUser480[targetUserId];persistRoomMeta(r);if(!target)cleared.push('adminMute');} /* 4.80 */
 if(target){
  if(target.adminMuted){target.adminMuted=false;target.adminMutedBy=null;target.adminMutedByRank=0;cleared.push('adminMute');}
  const stillDenied=r.micOpenAllowed===false&&!canPerm432(r,targetUserId,'micLock')
   &&!(r.micPolicyExceptions&&r.micPolicyExceptions[targetUserId]);
  r.muted[targetSid]=!!stillDenied;
  target.selfMuted=true;target.speaking=false;
  io.to(targetSid).emit('micState',{locked:false,denied:!!stillDenied,adminMuted:false,
   selfMuted:true,byName:actorSocket.data.name,micOpenAllowed:r.micOpenAllowed!==false,
   seq:r.micSeq||0,note:stillDenied?'انفك الكتم لكن فتح المايك ممنوع بالسياسة':'انفك الكتم 🔓 افتح مايكك بنفسك'});
  micLog418(r,actorSocket,'mic-unmute-all',target,(reason||'')+' ['+cleared.join(',')+']','muted',stillDenied?'denied':'self');}
 return {ok:true,cleared,state:target?micState418(r,targetSid,target):'self'};}
app.get('/api/rooms/mic-log',auth,(q,r)=>{
 const room=rooms.find(x=>x.id===clean(q.query.roomId,40));
 if(!room)return r.status(404).json({error:'الروم غير موجود'});
 if(!canPerm432(room,q.user.id,'mic'))
  return r.status(403).json({error:'سجل المايك لصاحب الروم أو مشرف منحه صاحب الروم صلاحية المايك'});
 r.json({roomId:room.id,micOpenAllowed:room.micOpenAllowed!==false,micSeq:room.micSeq||0,micPolicyByName:room.micPolicyByName||'',micPolicyByRole:room.micPolicyByRole||null,
  micManage:room.micManage||{},log:(db.micLogs&&db.micLogs[room.id])||[]});});
io.on('connection',s=>{
 const done417=(ack,v)=>{if(typeof ack==='function')ack(v);};
 const mgrRoom417=()=>{const r=findRoom(s);return (r&&canPerm432(r,s.data.userId,'micLock'))?r:null;}; /* 4.78: قفل/فتح المايكات مستقلة */
 s.on('micManageGrant',({userId,grant}={},ack)=>{
  if(!micRateOk418(s,'admin'))return done417(ack,{ok:false,error:'أوامر مايك كثيرة بسرعة، انتظر شوي'});
  const r=findRoom(s);if(!r)return done417(ack,{ok:false,error:'مو بالروم'});
  const role=micRole418(r,s.data.userId);
  if(!['owner','appOwner'].includes(role)) /* 4.78: لا استثناء للمدير العام في الغرف الرسمية */
   return done417(ack,{ok:false,error:'منح صلاحية المايك لصاحب الغرفة فقط'});
  const tid=+userId;if(!tid||!byId(tid))return done417(ack,{ok:false,error:'عضو غير موجود'});
  if(!['manager','mod','host'].includes(micRole418(r,tid)))
   return done417(ack,{ok:false,error:'صلاحية المايك تُمنح لمشرف/مدير الغرفة فقط'});
  r.micManage=r.micManage||{};
  if(grant)r.micManage[tid]=true;else delete r.micManage[tid];
  r.modPerms=r.modPerms||{};const _mp478=(r.modPerms[tid]&&typeof r.modPerms[tid]==='object')?r.modPerms[tid]:{};
  _mp478.mic=!!grant;_mp478.micReq=!!grant;_mp478.micLock=!!grant;r.modPerms[tid]=_mp478; /* 4.78: مصدر واحد — السحب يسري فورًا */
  micLog418(r,s,grant?'mic-manage-grant':'mic-manage-revoke',{userId:tid,name:byId(tid).name},'');if(typeof secLog417==='function')secLog417('perm-change',s.data.userId,tid,(grant?'منح':'سحب')+' صلاحية تحكم المايك في روم '+r.name,null,'warn'); /* 4.70 (128) */
  if(!grant)for(const sid of Object.keys(r.users))if(r.users[sid].userId===tid)
   io.to(sid).emit('micSessionRevoked',{reason:'انسحبت صلاحية تحكمك بالمايك 🎙️'});
  persistRoomMeta(r);sync(r);
  done417(ack,{ok:true,micManage:r.micManage});});
 s.on('micLock',({socketId,userId,locked,reason}={},ack)=>{
  if(!micRateOk418(s,'admin'))return done417(ack,{ok:false,error:'أوامر مايك كثيرة بسرعة، انتظر شوي'});
  const r=mgrRoom417();if(!r)return done417(ack,{ok:false,error:'ما عندك صلاحية تحكم بالمايك'});
  const t=socketId?r.users[socketId]:Object.values(r.users).find(u=>u.userId===+userId);
  const tid=t?t.userId:+userId;
  if(!tid||!byId(tid))return done417(ack,{ok:false,error:'العضو مو بالروم'});
  if(locked){
   if(micRank418(r,tid)>=micRank418(r,s.data.userId)&&tid!==s.data.userId)
    return done417(ack,{ok:false,error:'ما تقدر تقفل مايك صاحب صلاحية أعلى أو مساوية'});
   if(!applyMicLock418(r,tid,s,reason,'disciplinary'))
    return done417(ack,{ok:false,error:'هذا العضو مقفل من إدارة أعلى — ما تقدر تعيد قفله أو تفكه'});
  }else{
   const lock=micLock418(r,tid);
   if(lock&&!canUnlock418(r,s.data.userId,lock)){
    micLog418(r,s,'mic-unlock-denied',t||{userId:tid,name:byId(tid).name},'قفل '+lock.byRole);
    return done417(ack,{ok:false,error:'هذا القفل من '+(lock.byRole==='owner'?'صاحب الغرفة':'إدارة أعلى')+' — قراره نهائي، ما تقدر تفكه'});}
   const out=clearAdminMic425(r,tid,s,reason||'فك قفل المايك');
   if(!out.ok)return done417(ack,out);
   sync(r);return done417(ack,{ok:true,locked:false,cleared:out.cleared,state:out.state,seq:r.micSeq||0});
  }
  sync(r);done417(ack,{ok:true,locked:!!locked,seq:r.micSeq||0});});
 s.on('micLockAll',({locked,reason}={},ack)=>{
  if(!micRateOk418(s,'admin'))return done417(ack,{ok:false,error:'أوامر مايك كثيرة بسرعة، انتظر شوي'});
  const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'micLock'))return done417(ack,{ok:false,error:'قفل/فتح كل المايكات لصاحب الروم أو مشرف منحه صاحب الروم صلاحية المايك'});
  if(locked&&!canChangeMicPolicy418(r,s.data.userId))
   return done417(ack,{ok:false,error:'سياسة المايك وضعها '+(r.micPolicyByName||'إدارة أعلى')+' — قراره ما ينعكس بصلاحيتك'});
  let n=0;
  if(locked){
   r.micOpenAllowed=false;setMicPolicyMeta418(r,s,true);
   for(const sid of r.seats){if(!sid||!r.users[sid]||!r.users[sid].userId)continue;
    if(r.users[sid].userId===s.data.userId)continue;
    if(micRank418(r,r.users[sid].userId)>=micRank418(r,s.data.userId))continue;
    const ex=micLock418(r,r.users[sid].userId);
    if(ex&&ex.kind!=='bulk')continue;
    applyMicLock418(r,r.users[sid].userId,s,reason||'قفل جماعي','bulk');n++;}
   io.to(r.id).emit('micPolicy',{allowed:false,byName:s.data.name,bulk:true});
  }else{
   /* 4.25: «فتح كل المايكات» really frees everyone the actor may free:
      bulk + disciplinary locks they can unlock, admin mutes at/below
      their rank, and the deny policy when they may change it. Higher
      authority locks/mutes/policy stay (owner-final). */
   const seen=new Set();
   for(const uid of Object.keys(r.micLocksByUser||{})){
    const lock=r.micLocksByUser[uid];
    if(!canUnlock418(r,s.data.userId,lock))continue;
    const out=clearAdminMic425(r,+uid,s,'فتح كل المايكات');
    if(out.ok&&out.cleared.length){n++;seen.add(+uid);}}
   for(const sid of Object.keys(r.users)){
    const u=r.users[sid];if(!u.userId||seen.has(u.userId))continue;
    if(u.adminMuted&&(u.adminMutedByRank||0)<=micRank418(r,s.data.userId)){
     const out=clearAdminMic425(r,u.userId,s,'فتح كل المايكات');
     if(out.ok&&out.cleared.length)n++;}}
   if(r.micOpenAllowed===false&&canChangeMicPolicy418(r,s.data.userId)){
    r.micOpenAllowed=true;r.micPolicyBulk=false;r.micPolicyExceptions={};
    setMicPolicyMeta418(r,s,false);
    for(const sid of Object.keys(r.users)){
     if(micLock418(r,r.users[sid].userId))continue;
     if(!r.users[sid].adminMuted){r.muted[sid]=false;
      io.to(sid).emit('micState',{locked:false,denied:false,adminMuted:false,selfMuted:true,
       byName:s.data.name,micOpenAllowed:true,seq:r.micSeq||0,note:'انفتحت المايكات 🔓 افتح مايكك بنفسك'});}}
    io.to(r.id).emit('micPolicy',{allowed:true,byName:s.data.name,bulk:true});}
  }
  micLog418(r,s,locked?'mic-lock-all':'mic-unlock-all',null,(reason||'')+' ('+n+')');
  persistRoomMeta(r);sync(r);
  done417(ack,{ok:true,count:n,locked:!!locked,micOpenAllowed:r.micOpenAllowed!==false});});
 s.on('micOpenPolicy',({allowed}={},ack)=>{
  if(!micRateOk418(s,'admin'))return done417(ack,{ok:false,error:'أوامر مايك كثيرة بسرعة، انتظر شوي'});
  const r=findRoom(s);if(!r||!canPerm432(r,s.data.userId,'micLock'))return done417(ack,{ok:false,error:'منع/سماح فتح المايكات لصاحب الروم أو مشرف منحه صاحب الروم صلاحية المايك'});
  if(!canChangeMicPolicy418(r,s.data.userId))
   return done417(ack,{ok:false,error:'سياسة المايك وضعها '+(r.micPolicyByName||'إدارة أعلى')+' — قراره ما ينعكس بصلاحيتك'});
  const before=r.micOpenAllowed!==false;
  r.micOpenAllowed=!!allowed;setMicPolicyMeta418(r,s,false);r.micSeq=(r.micSeq||0)+1;
  if(!allowed){
   for(const sid of r.seats){if(!sid||!r.users[sid])continue;
    if(canPerm432(r,r.users[sid].userId,'micLock'))continue;
    r.muted[sid]=true;r.users[sid].selfMuted=true;r.users[sid].speaking=false;
    io.to(sid).emit('forceMute',true);
    io.to(sid).emit('micState',{locked:false,denied:true,byName:s.data.name,micOpenAllowed:false,seq:r.micSeq});}
  }else{
   r.micPolicyExceptions={};
   for(const sid of Object.keys(r.users)){
    if(micLock418(r,r.users[sid].userId))continue;
    if(!r.users[sid].adminMuted){r.muted[sid]=false;
     io.to(sid).emit('micState',{locked:false,denied:false,adminMuted:false,selfMuted:true,
      byName:s.data.name,micOpenAllowed:true,seq:r.micSeq,note:'سمحت الإدارة بفتح المايك 🔓 افتح مايكك بنفسك'});}
    r.users[sid].selfMuted=true;}
  }
  micLog418(r,s,allowed?'mic-open-allowed':'mic-open-denied',null,'',String(before),String(!!allowed));
  io.to(r.id).emit('micPolicy',{allowed:!!allowed,byName:s.data.name,seq:r.micSeq});
  persistRoomMeta(r);sync(r);
  done417(ack,{ok:true,allowed:!!allowed,seq:r.micSeq});});
 s.on('micSelf',({muted}={},ack)=>{const _n455=Date.now();s.data.ms455=(s.data.ms455||[]).filter(t=>_n455-t<10000);if(s.data.ms455.length>=20)return done417(ack,{ok:false,error:'تبديل مايك كثير بسرعة، انتظر شوي'});s.data.ms455.push(_n455);
  const r=findRoom(s);if(!r||!r.users[s.id])return done417(ack,{ok:false,error:'مو بالروم'});
  const u=r.users[s.id];const before=micState418(r,s.id,u);
  if(!muted){
   if(u.seat===null)return done417(ack,{ok:false,error:'اطلع على مقعد أول'});
   const lock=micLock418(r,s.data.userId);
   if(lock){io.to(s.id).emit('forceMute',true);
    micLog418(r,s,'mic-open-denied',u,'مقفل من '+lock.byRole,before,'locked');
    return done417(ack,{ok:false,error:'مايكك مقفل إداريًا 🔒 ما تقدر تفتحه بنفسك',state:'locked'});}
   if(r.micOpenAllowed===false&&!canPerm432(r,s.data.userId,'micLock')&&!(r.micPolicyExceptions&&r.micPolicyExceptions[s.data.userId])){
    r.muted[s.id]=true;io.to(s.id).emit('forceMute',true);
    micLog418(r,s,'mic-open-denied',u,'سياسة منع',before,'denied');
    return done417(ack,{ok:false,error:'فتح المايك ممنوع حاليًا من إدارة الروم 🔇',state:'denied'});}
   if(r.muted[s.id]&&u.adminMuted){
    micLog418(r,s,'mic-open-denied',u,'كتم إداري',before,'admin-muted');
    return done417(ack,{ok:false,error:'أنت مكتوم إداريًا، انتظر فك الكتم من إدارة الروم',state:'admin-muted'});}
   if(r.muted[s.id]&&!u.adminMuted)r.muted[s.id]=false; /* stale flag heal */
  }
  u.selfMuted=!!muted;if(muted)u.speaking=false;
  micLog418(r,s,muted?'mic-self-mute':'mic-self-open',u,'',before,muted?'self':'open');
  sync(r);done417(ack,{ok:true,muted:!!muted,state:micState418(r,s.id,u)});});
 s.on('micAskOpen',({socketId}={},ack)=>{
  if(!micRateOk418(s,'ask'))return done417(ack,{ok:false,error:'طلبات فتح مايك كثيرة، انتظر شوي'});
  const r=findRoom(s)&&canPerm432(findRoom(s),s.data.userId,'mic')?findRoom(s):null; /* 4.78 */if(!r)return done417(ack,{ok:false,error:'ما عندك صلاحية تحكم بالمايك'});
  const t=r.users[socketId];if(!t)return done417(ack,{ok:false,error:'العضو مو بالروم'});
  const ts=io.sockets.sockets.get(socketId);if(!ts)return done417(ack,{ok:false,error:'العضو غير متصل'});
  const lock=micLock418(r,t.userId);
  if(lock&&!canUnlock418(r,s.data.userId,lock))
   return done417(ack,{ok:false,error:'قفل صاحب الغرفة/إدارة أعلى — ما تقدر تطلب فتحه'});
  if(r.micOpenAllowed===false&&!canPerm432(r,t.userId,'micLock')&&micRole418(r,s.data.userId)!=='owner'&&micRole418(r,s.data.userId)!=='appOwner')
   return done417(ack,{ok:false,error:'فتح المايك ممنوع بالسياسة الحالية'});
  ts.data._micOpenReq={roomId:r.id,fromSocket:s.id,fromUserId:s.data.userId,fromName:s.data.name,
   lockSeq:lock?lock.seq:0,seq:r.micSeq||0,expiresAt:Date.now()+60000};
  ts.emit('micOpenRequest',{fromName:s.data.name,roomId:r.id,expiresAt:ts.data._micOpenReq.expiresAt});
  micLog418(r,s,'mic-ask-open',t,'');
  done417(ack,{ok:true});});
 s.on('micOpenRespond',({accept}={},ack)=>{
  const req=s.data._micOpenReq;s.data._micOpenReq=null;
  if(!req||Date.now()>req.expiresAt)return done417(ack,{ok:false,error:'انتهى طلب فتح المايك'});
  const r=findRoom(s);if(!r||r.id!==req.roomId||!r.users[s.id])return done417(ack,{ok:false,error:'مو بالروم'});
  const from=io.sockets.sockets.get(req.fromSocket);
  if(!from||from.data.roomId!==r.id||!canPerm432(r,from.data.userId,'mic')) /* 4.78 */
   return done417(ack,{ok:false,error:'طلب الفتح أُلغي (خرج الطالب أو سُحبت صلاحيته)'});
  const lock=micLock418(r,s.data.userId);
  if(lock&&(lock.seq||0)!==(req.lockSeq||0))
   return done417(ack,{ok:false,error:'صار قفل أحدث بعد الطلب — الطلب باطل'});
  if(accept){
   if(lock&&!canUnlock418(r,from.data.userId,lock))
    return done417(ack,{ok:false,error:'القفل من إدارة أعلى، ما ينفتح بهذا الطلب'});
   if(lock)clearMicLock418(r,s.data.userId,from,'موافقة العضو على طلب الفتح');
   if(r.micOpenAllowed===false&&['owner','appOwner'].includes(micRole418(r,from.data.userId))){
    r.micPolicyExceptions=r.micPolicyExceptions||{};r.micPolicyExceptions[s.data.userId]=true;}
   if(!r.users[s.id].adminMuted)r.muted[s.id]=false;r.users[s.id].selfMuted=true;
   io.to(s.id).emit('micState',{locked:false,selfMuted:true,byName:req.fromName,note:'وافقت — افتح مايكك للتأكيد'});
  }
  micLog418(r,s,accept?'mic-open-accepted-pending-confirm':'mic-open-declined',r.users[s.id],'طلب من '+req.fromName);
  if(from)from.emit('micOpenResult',{name:s.data.name,accept:!!accept,pendingConfirm:!!accept});
  sync(r);done417(ack,{ok:true,accept:!!accept,pendingConfirm:!!accept});});
});

/* periodic cleanup: expired/idle sessions, old login/totp fails, processed keys, guest bans */
setInterval(()=>{try{const now=Date.now();let changed=false;
 for(const t in db.sessions){const m=db.sessionMeta&&db.sessionMeta[t];
  const exp=m&&(m.expiresAt||((m.at||0)+SESSION_TTL_MS));
  const idle=m&&now-(m.lastActivity||m.at||0)>SESSION_IDLE_MS;
  if((exp&&now>exp)||idle){delete db.sessions[t];if(db.sessionMeta)delete db.sessionMeta[t];changed=true;}}
 if(db.loginFails)for(const k of Object.keys(db.loginFails)){
  const x=db.loginFails[k];if(!x||(x.until&&x.until<now-86400000)){delete db.loginFails[k];changed=true;}}
 if(db.totpFails)for(const k of Object.keys(db.totpFails)){
  const x=db.totpFails[k];if(!x||(x.until&&x.until<now-86400000)){delete db.totpFails[k];changed=true;}}
 if(db.guestBans)for(const k of Object.keys(db.guestBans))
  if(db.guestBans[k]&&db.guestBans[k].until<now){delete db.guestBans[k];changed=true;}
 pruneProcessed418();
 if(changed)save();}catch(e){}},3600000).unref?.();
app.use((err,q,r,n)=>{console.error('route error',err&&err.message);
 if(r.headersSent)return n(err);
 r.status(500).json({error:'صار خطأ بالخادم، حاول مرة ثانية'});});

/* ===== 4.32.0: camera permission system + owner-assigned mod perms =====
   Camera rules (server-enforced):
   - Nobody can switch another user's camera ON. Ever. Opening requires
     the user's own cameraSelf (their consent + browser permission).
   - The room owner controls whether cameras are allowed in the room at
     all (cameraPolicy) and per-user camera bans (cameraUser). A
     supervisor may do either ONLY with the explicit 'camera' permission
     granted by the owner, and never against the owner/app admin.
   - Disabling the policy force-closes every non-owner camera at once.
   - setModPerms is owner/app-admin only: a supervisor can never grant
     themselves or anyone else permissions (no privilege escalation). */
io.on('connection',s=>{
 const done432=(ack,v)=>{if(typeof ack==='function')ack(v);};
 const isOwner432=r=>canOwner(r,s.data.userId);
 s.on('cameraSelf',({on}={},ack)=>{
  const r=findRoom(s);if(!r||!r.users[s.id])return done432(ack,{ok:false,error:'مو بالروم'});
  const u=r.users[s.id];
  if(!on){u.cameraOn=false;if(typeof roomLog==='function')roomLog(r,'camera-off',s.data.name,'');
   sync(r);io.to(r.id).emit('cameraState',{socketId:s.id,userId:s.data.userId,on:false});
   return done432(ack,{ok:true,on:false});}
  if(!s.data.userId)return done432(ack,{ok:false,error:'الكاميرا للمسجلين فقط'});
  if(u.seat===null||u.seat===undefined)return done432(ack,{ok:false,error:'اطلع على مقعد أول عشان تفتح الكاميرا 📷'});
  if(r.cameraBanned&&r.cameraBanned[s.data.userId]&&!isOwner432(r))
   return done432(ack,{ok:false,error:'صاحب الروم منع كاميرتك في هذا الروم 🚫'});
  if(r.cameraAllowed===false&&!isOwner432(r))
   return done432(ack,{ok:false,error:'الكاميرا ممنوعة في هذا الروم من صاحب الروم 📷'});
  u.cameraOn=true;if(typeof roomLog==='function')roomLog(r,'camera-on',s.data.name,'');
  sync(r);io.to(r.id).emit('cameraState',{socketId:s.id,userId:s.data.userId,on:true});
  done432(ack,{ok:true,on:true});});
 s.on('cameraPolicy',({allowed}={},ack)=>{
  const r=findRoom(s);if(!r)return done432(ack,{ok:false,error:'مو بالروم'});
  if(!canPerm432(r,s.data.userId,'camera'))
   return done432(ack,{ok:false,error:'التحكم بالكاميرا لصاحب الروم فقط، أو مشرف منحه صاحب الروم صلاحية الكاميرا'});
  if(allowed&&r.cameraAllowed===false&&!canUndoDecision470(r,s.data.userId,r.cameraPolicyBy478))return done432(ack,{ok:false,error:'الكاميرا منعها صاحب صلاحية أعلى — السماح له أو لصاحب الروم 📷'}); /* 4.78 */
  r.cameraAllowed=!!allowed;r.cameraPolicyBy478=allowed?null:s.data.userId;
  let closed=0;
  if(!allowed)for(const sid of Object.keys(r.users)){
   const u=r.users[sid];if(!u.cameraOn)continue;
   if(['owner','admin'].includes(roomRole(r,u.userId)))continue;
   if(!canOwner(r,s.data.userId)&&typeof micRank418==='function'&&micRank418(r,u.userId)>=micRank418(r,s.data.userId))continue; /* 4.70 (122) */
   u.cameraOn=false;closed++;io.to(sid).emit('cameraForceOff',{byName:s.data.name,reason:'policy'});}
  if(typeof roomLog==='function')roomLog(r,allowed?'camera-allow':'camera-deny',s.data.name,closed?('أُغلقت '+closed+' كاميرا'):'');
  persistRoomMeta(r);sync(r);
  io.to(r.id).emit('cameraPolicy',{allowed:!!allowed,byName:s.data.name});
  done432(ack,{ok:true,allowed:!!allowed,closed});});
 s.on('cameraUser',({socketId,userId,action}={},ack)=>{
  const r=findRoom(s);if(!r)return done432(ack,{ok:false,error:'مو بالروم'});
  if(action==='on')return done432(ack,{ok:false,error:'ما أحد يقدر يفتح كاميرا غيره — الفتح بموافقة صاحب الكاميرا نفسه 📷'});
  if(!canPerm432(r,s.data.userId,'camera'))
   return done432(ack,{ok:false,error:'التحكم بكاميرات الأعضاء لصاحب الروم فقط، أو مشرف منحه صاحب الروم صلاحية الكاميرا'});
  const t=socketId?r.users[socketId]:Object.values(r.users).find(u=>u.userId===+userId);
  const tid=t?t.userId:+userId;
  if(!tid||!byId(tid))return done432(ack,{ok:false,error:'العضو مو بالروم'});
  if(tid===r.ownerId||byId(tid).isAdmin)
   return done432(ack,{ok:false,error:'ما تقدر تتحكم بكاميرا صاحب الروم أو إدارة التطبيق'});
  if(tid===s.data.userId)return done432(ack,{ok:false,error:'كاميرتك تتحكم فيها أنت من زر الكاميرا 📷'});
  if(!canOwner(r,s.data.userId)&&typeof micRank418==='function'&&micRank418(r,tid)>=micRank418(r,s.data.userId))return done432(ack,{ok:false,error:'ما تقدر تتحكم بكاميرا صاحب صلاحية أعلى أو مساوية'});
  r.cameraBanned=r.cameraBanned||{};r.cameraBannedBy486=r.cameraBannedBy486||{};
  if(action==='unban'&&!canUndoDecision470(r,s.data.userId,r.cameraBannedBy486[tid]))return done432(ack,{ok:false,error:'حظر الكاميرا فرضه صاحب صلاحية أعلى — فكه له أو لصاحب الروم 📷'}); /* 4.86 */
  if(action==='ban'){r.cameraBanned[tid]=true;r.cameraBannedBy486[tid]=s.data.userId;}
  else if(action==='unban'){delete r.cameraBanned[tid];delete r.cameraBannedBy486[tid];}
  else if(action!=='off')return done432(ack,{ok:false,error:'إجراء غير معروف'});
  if(action==='off'||action==='ban'){
   for(const sid of Object.keys(r.users))if(r.users[sid].userId===tid&&r.users[sid].cameraOn){
    r.users[sid].cameraOn=false;io.to(sid).emit('cameraForceOff',{byName:s.data.name,reason:action});}}
  if(typeof roomLog==='function')roomLog(r,'camera-'+action,s.data.name,byId(tid).name);
  persistRoomMeta(r);sync(r);
  done432(ack,{ok:true,action,banned:!!r.cameraBanned[tid]});});
 s.on('setModPerms',({userId,perms}={},ack)=>{
  const r=findRoom(s);if(!r)return done432(ack,{ok:false,error:'مو بالروم'});
  if(!isOwner432(r))
   return done432(ack,{ok:false,error:'تعيين صلاحيات المشرفين لصاحب الروم فقط — المشرف ما يقدر يمنح صلاحيات لنفسه أو غيره'});
  const tid=+userId;
  if(!tid||tid===r.ownerId||tid===db.firstAdminId||!byId(tid)||!(r.mods&&r.mods[tid])) /* 4.78 */
   return done432(ack,{ok:false,error:'عيّنه مشرفًا أول، بعدين حدّد صلاحياته'});
  r.modPerms=r.modPerms||{};
  const clean432=sanitizeModPerms432(perms);
  r.modPerms[tid]=clean432;
  /* keep the 4.18 mic grant in sync with the explicit mic permission */
  r.micManage=r.micManage||{};
  if(clean432.mic||clean432.micReq||clean432.micLock)r.micManage[tid]=true;else delete r.micManage[tid]; /* 4.78 */
  if(typeof roomLog==='function')roomLog(r,'mod-perms',s.data.name,byId(tid).name+': '+ROOM_PERMS432.filter(k=>clean432[k]).join(','));
  persistRoomMeta(r);sync(r);
  notify(tid,'حدّث صاحب الروم صلاحياتك في روم '+r.name,'invite');if(typeof secLog417==='function')secLog417('perm-change',s.data.userId,tid,'تحديث صلاحيات '+roomRole(r,tid)+' في روم '+r.name+': '+ROOM_PERMS432.filter(k=>clean432[k]).join(','),null,'warn'); /* 4.70 (128) */
  done432(ack,{ok:true,perms:roomPerms432(r,tid)});});
 s.on('roomPerms',(_p,ack)=>{
  const r=findRoom(s);if(!r)return done432(ack,{ok:false,error:'مو بالروم'});
  done432(ack,{ok:true,role:roomRole(r,s.data.userId),perms:roomPerms432(r,s.data.userId),
   cameraAllowed:r.cameraAllowed!==false,
   cameraBanned:!!(s.data.userId&&r.cameraBanned&&r.cameraBanned[s.data.userId])});});
});

app.post('/api/owner/manual-topup/reverse441',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;const reason=clean(q.body.reason,200);
 if(reason.length<2||q.body.confirm!==true)return r.status(400).json({error:'عكس الشحن اليدوي يحتاج سببًا وتأكيدًا'});
 const req=(db.manualTopupRequests||[]).find(x=>x.id===clean(q.body.id,60));
 if(!req)return r.status(404).json({error:'طلب الشحن غير موجود'});
 if(req.status!=='approved')return r.status(409).json({error:'العكس للطلبات المعتمدة فقط ('+req.status+')'});
 const u=byId(req.userId);const coins=req.coins||0;
 if(!u)return r.status(400).json({error:'المستخدم محذوف — ما انعكس الشحن، صحّح يدويًا بسجل موثق'}); /* 4.63 */
 if(coins>0||(req.diamonds||0)>0||req.vipGranted){finReconcile438(u);const dc=Math.min(u.coins||0,coins);u.coins-=dc;
  const w=finWallet438(u);const p=Math.min(w.purchased,dc);w.purchased-=p;let rest=dc-p;
  const g=Math.min(w.granted441||0,rest);w.granted441-=g;w.free-=g;rest-=g;w.free=Math.max(0,w.free-rest);
  const short=coins-dc;if(short>0){const clawed=finClawEarnings441(u,short,q.user.name);
   w.earnDebt440=(w.earnDebt440||0)+Math.max(0,short-clawed);}
  balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:u.id,kind:'manual-topup-reverse',title:'عكس شحن يدوي',coinsDelta:-dc,diamondsDelta:-Math.min(u.diamonds||0,req.diamonds||0),amount:coins,currency:'coins',coins:u.coins,diamonds:Math.max(0,(u.diamonds||0)-(req.diamonds||0)),at:Date.now(),by:q.user.name,ref:req.id,reason});
  /* 4.47: عكس الماسات وVIP أيضًا لا الكوينز فقط */
  const dia447=req.diamonds||0;
  if(dia447>0){finDiaWallet440(u);const dd447=Math.min(u.diamonds||0,dia447);u.diamonds-=dd447;
   const dp447=Math.min(w.diaPurchased,dd447);w.diaPurchased-=dp447;let dr447=dd447-dp447;
   const dg447=Math.min(w.diaGranted441||0,dr447);w.diaGranted441-=dg447;w.diaFree-=dg447;dr447-=dg447;w.diaFree=Math.max(0,w.diaFree-dr447);}
  if(req.vipGranted&&!u.isAdmin){const prev447=req.vipGranted.prevVip||0;
   if((u.vip||0)<=req.vipGranted.level)u.vip=prev447;
   u.vipExpiresAt=req.vipGranted.prevExpiresAt||null;
   if(typeof syncVipItems==='function')syncVipItems(u);
   if(typeof pushVipSockets==='function')pushVipSockets(u);}
  notify(u.id,'↩️ عكس المالك شحنًا يدويًا بقيمة '+coins+' كوينز'+(dia447?' و'+dia447+' ماسة':'')+(req.vip?' وVIP'+req.vip:'')+' — '+reason,'payment');}
 req.status='reversed';req.reversedAt=Date.now();req.reverseReason=reason;
 logAdmin(q.user,'manual-topup-reverse',req.id+' '+coins+' | '+reason);save();
 r.json({ok:true,request:req});});
/* ===== 4.38.0: integrated financial platform layer =====
   Separate balances: purchased coins / free coins (spendable, sum = coins),
   gift earnings pending -> approved -> held (withdrawal) -> paid out.
   Purchased coins are never withdrawable. All finals computed server-side,
   unique op ids, idempotent endpoints, append-only logs (balanceLog,
   earnLog438, withdrawals438, platform438). Storage stays the existing
   single-JSON document in Supabase (no relational tables yet). */
function finSettings438(){db.fin438=(db.fin438&&typeof db.fin438==='object'&&!Array.isArray(db.fin438))?db.fin438:{};
 const f=db.fin438;
 f.earnRatePct=Number.isFinite(f.earnRatePct)?Math.max(0,Math.min(100,Math.floor(f.earnRatePct))):50;
 f.minWithdrawCoins=Number.isFinite(f.minWithdrawCoins)?Math.max(1,Math.min(100000000,Math.floor(f.minWithdrawCoins))):100000;
 f.holdDays=Number.isFinite(f.holdDays)?Math.max(0,Math.min(365,Math.floor(f.holdDays))):7;
 f.diaToCoins=Number.isFinite(f.diaToCoins)?Math.max(1,Math.min(1000,Math.floor(f.diaToCoins))):10;
 f.coinsToDia=Number.isFinite(f.coinsToDia)?Math.max(1,Math.min(1000,Math.floor(f.coinsToDia))):12;
 if(f.diaToCoins>=f.coinsToDia){f.diaToCoins=10;f.coinsToDia=12;} /* 4.63: منع أسعار تحويل معكوسة تخلق عملات */
 if(f.withdrawEnabled===undefined)f.withdrawEnabled=true;
 if(f.requireKyc439===undefined)f.requireKyc439=true; /* 4.47: السحب بتوثيق افتراضيًا، المالك يقدر يطفيه من الإعدادات */
 db.earnLog438=Array.isArray(db.earnLog438)?db.earnLog438:[];
 db.withdrawals438=Array.isArray(db.withdrawals438)?db.withdrawals438:[];
 db.platform438=(db.platform438&&typeof db.platform438==='object')?db.platform438:{commissionCoins:0,giftValueCoins:0};
 return f;}
function finWallet438(u){finSettings438();
 if(!u.wallet438||typeof u.wallet438!=='object')u.wallet438={purchased:0,free:u.coins||0,giftReceivedValue:0,earnPending:0,earnApproved:0,earnHeld:0,earnPaidOut:0};
 const w=u.wallet438;
 for(const k of['purchased','free','granted441','giftReceivedValue','earnPending','earnApproved','earnHeld','earnPaidOut','earnDebt440','diaPurchased','diaFree','diaGranted441'])if(!Number.isFinite(w[k])||w[k]<0)w[k]=0;
 return w;}
function finReconcile438(u){const w=finWallet438(u);const coins=u.coins||0;let diff=coins-(w.purchased+w.free);
 if(diff>0)w.free+=diff; /* legacy credits (daily/tasks/level/bonus) = free, not earnings-eligible */
 else if(diff<0){let d=-diff;const ne=Math.min(Math.max(0,w.free-(w.granted441||0)),d);w.free-=ne;d-=ne;
  const g=Math.min(w.granted441||0,d);w.granted441-=g;w.free-=g;d-=g;w.purchased=Math.max(0,w.purchased-d);}
 if((w.granted441||0)>w.free)w.granted441=w.free;
 return w;}
function finDebit438(u,amount){const w=finWallet438(u);/* caller reconciles BEFORE decreasing coins; reconciling here would double-debit */let d=amount;
 const ne=Math.min(Math.max(0,w.free-(w.granted441||0)),d);w.free-=ne;d-=ne;
 const g=Math.min(w.granted441||0,d);w.granted441-=g;w.free-=g;d-=g;
 const p=Math.min(w.purchased,d);w.purchased-=p;
 return{free:ne+g,purchased:p,granted:g,eligible:g+p};}
function finDiaWallet440(u){const w=finWallet438(u);if(!Number.isFinite(w.diaPurchased))w.diaPurchased=0;if(!Number.isFinite(w.diaFree))w.diaFree=Math.max(0,(u.diamonds||0)-w.diaPurchased);
 let diff=(u.diamonds||0)-(w.diaPurchased+w.diaFree);if(diff>0)w.diaFree+=diff;
 else if(diff<0){let d=-diff;const ne=Math.min(Math.max(0,w.diaFree-(w.diaGranted441||0)),d);w.diaFree-=ne;d-=ne;
  const g=Math.min(w.diaGranted441||0,d);w.diaGranted441-=g;w.diaFree-=g;d-=g;w.diaPurchased=Math.max(0,w.diaPurchased-d);}
 if((w.diaGranted441||0)>w.diaFree)w.diaGranted441=w.diaFree;return w;}
function finDiaCredit440(u,amount,kind){if(!u||!(amount>0))return;const w=finDiaWallet440(u);
 if(kind==='purchased')w.diaPurchased+=amount;else{w.diaFree+=amount;if(kind==='granted')w.diaGranted441=(w.diaGranted441||0)+amount;}}
function finDiaDebit440(u,amount){const w=finWallet438(u);let d=amount;
 const ne=Math.min(Math.max(0,w.diaFree-(w.diaGranted441||0)),d);w.diaFree-=ne;d-=ne;
 const g=Math.min(w.diaGranted441||0,d);w.diaGranted441-=g;w.diaFree-=g;d-=g;
 const p=Math.min(w.diaPurchased,d);w.diaPurchased-=p;return{free:ne+g,purchased:p,granted:g,eligible:g+p};}
function finOwnerDebit447(u,coins,diamonds){/* 4.47: خصم المالك من المشتراة أولًا حتى لا تبقى مولّدة للأرباح */
 const w=finWallet438(u);let d=Math.max(0,coins||0);
 const p=Math.min(w.purchased,d);w.purchased-=p;d-=p;
 const g=Math.min(w.granted441||0,d);w.granted441-=g;w.free-=g;d-=g;w.free=Math.max(0,w.free-d);
 let dd=Math.max(0,diamonds||0);finDiaWallet440(u);
 const dp=Math.min(w.diaPurchased,dd);w.diaPurchased-=dp;dd-=dp;
 const dg=Math.min(w.diaGranted441||0,dd);w.diaGranted441-=dg;w.diaFree-=dg;dd-=dg;w.diaFree=Math.max(0,w.diaFree-dd);
 return w;}
function finCredit438(u,amount,kind){if(!u||!(amount>0))return;const w=finWallet438(u);
 if(kind==='purchased')w.purchased+=amount;else{w.free+=amount;if(kind==='granted')w.granted441=(w.granted441||0)+amount;}}
function finApproveEarn440(u,e,by){const w=finWallet438(u);e.status='approved';e.approvedAt=Date.now();
 w.earnPending=Math.max(0,w.earnPending-e.earn);let amt=e.earn;
 if(w.earnDebt440>0){const off=Math.min(w.earnDebt440,amt);w.earnDebt440-=off;amt-=off;}
 w.earnApproved+=amt;
 if(typeof balLog439==='function')balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:u.id,kind:'earn-approved',title:'اعتماد أرباح هدية',coinsDelta:0,earnDelta:amt,amount:e.earn,currency:'earnings',coins:u.coins||0,diamonds:u.diamonds||0,at:Date.now(),by:by||'system',ref:e.id});
 notify(u.id,'💰 اعتُمدت أرباح هدية '+e.earn+' كوينز وصارت قابلة للسحب','payment');}
function finMature438(u){const f=finSettings438();const now=Date.now();
 for(const e of db.earnLog438){if(e.userId===u.id&&e.status==='pending'&&now-(e.at||0)>=(f.holdDays||0)*86400000)finApproveEarn440(u,e,'system');}}
function finEarn438(from,to,amount,rec,base){const f=finSettings438();
 const rate=Math.max(0,Math.min(100,f.earnRatePct));
 /* 4.41.0: earnings only from purchased / owner-granted coins. Free coins
    (daily/tasks/level/package bonus) never become withdrawable money. */
 const _base=Math.max(0,Math.min(amount,base===undefined?amount:base));
 const earn=Math.floor(_base*rate/100);const commission=_base-earn;
 const w=finWallet438(to);w.giftReceivedValue+=amount;w.earnPending+=earn;
 db.platform438.commissionCoins+=commission;db.platform438.giftValueCoins+=amount;
 const _eid='earn_'+crypto.randomBytes(8).toString('hex');
 db.earnLog438.unshift({id:_eid,userId:to.id,toName:to.name,fromId:from.id,fromName:from.name,
  giftId:rec.giftId||'',giftRecId441:rec.id||'',title:rec.title||'',type:rec.type||'gift',roomId:rec.roomId||'',roomName:rec.roomName||'',value:amount,earnBase441:_base,rate,earn,commission,
  status:'pending',at:Date.now()});
 return{earn,commission,rate,base:_base,id:_eid};}
function finWalletPub438(u){finMature438(u);const w=finReconcile438(u);const f=finSettings438();
 const lvl=levelOf(u);const _d=(db.levelCfg439&&db.levelCfg439.xpDivisor)||100;const cur=_d*(lvl-1)*(lvl-1),next=_d*lvl*lvl;
 const sent=db.gifts.filter(g=>g.fromId===u.id);const recv=db.gifts.filter(g=>g.toId===u.id);
 return{uid:u.id,coins:u.coins||0,diamonds:u.diamonds||0,
  purchased:w.purchased,free:w.free,granted441:w.granted441||0,giftReceivedValue:w.giftReceivedValue,
  earnPending:w.earnPending,earnApproved:w.earnApproved,earnHeld:w.earnHeld,earnPaidOut:w.earnPaidOut,earnDebt:w.earnDebt440||0,diaPurchased:finDiaWallet440(u).diaPurchased,diaFree:finDiaWallet440(u).diaFree,
  earnRatePct:f.earnRatePct,minWithdrawCoins:f.minWithdrawCoins,holdDays:f.holdDays,withdrawEnabled:!!f.withdrawEnabled,
  withdrawable:w.earnApproved,withdrawableUsd:+(w.earnApproved/10000).toFixed(2),
  level:lvl,xp:u.xp||0,xpInLevel:(u.xp||0)-cur,xpForNext:next-cur,
  followers:db.users.filter(x=>(x.following||[]).includes(u.id)).length,following:(u.following||[]).length,
  visitors:u.profileViews||0,giftsReceived:recv.length,giftsSent:sent.length,
  giftsSentValue:sent.reduce((a,g)=>a+(g.cost||0),0),giftsReceivedValue:recv.reduce((a,g)=>a+(g.cost||0),0),
  earnings:db.earnLog438.filter(e=>e.userId===u.id).slice(0,50).map(e=>Object.assign({},e,{roomName:e.roomName||((rooms.find(x=>x.id===e.roomId)||{}).name)||(e.roomId?'غرفة محذوفة':'هدية مباشرة')})),
  hostEarningsByRoom481:hostEarnByRoom481(u.id), /* 4.81 (7): تفصيل أرباح المضيف لكل غرفة */
  withdrawals:db.withdrawals438.filter(x=>x.userId===u.id).slice(0,50).map(x=>Object.assign({},x,{accountRef:finDec440(x.accountRef)})),
  note:'العملات المشتراة للاستخدام داخل التطبيق وليست قابلة للسحب. الأرباح من الهدايا بنسبة '+f.earnRatePct+'% وتُسحب بعد اعتمادها.'};}
app.get('/api/fin/wallet438',auth,(q,r)=>{const out=finWalletPub438(q.user);save();r.json(out);});
app.post('/api/fin/withdraw438',auth,(q,r)=>{
 if(idem(q,r))return;
 const f=finSettings438();finMature438(q.user);const w=finReconcile438(q.user);
 if(!f.withdrawEnabled)return r.status(403).json({error:'السحب موقوف حاليًا من الإدارة'});
 if(q.body.amountCoins!==undefined&&!Number.isInteger(+q.body.amountCoins))return r.status(400).json({error:'مبلغ السحب عدد صحيح — الكسور مرفوضة'});
 const amount=Math.floor(+q.body.amountCoins||0);
 const method=clean(q.body.method,40),beneficiary=clean(q.body.beneficiary,80),accountRef=clean(q.body.accountRef,80);
 if(!(amount>0))return r.status(400).json({error:'اكتب مبلغ السحب بالكوينز'});
 if(amount<f.minWithdrawCoins)return r.status(400).json({error:'الحد الأدنى للسحب '+f.minWithdrawCoins+' كوينز'});
 if(amount>w.earnApproved)return r.status(402).json({error:'رصيد أرباحك المعتمد ما يكفي'});
 if(!method||!beneficiary||!accountRef)return r.status(400).json({error:'أكمل طريقة السحب واسم المستفيد ورقم الحساب/المحفظة'});
 if(!['تحويل بنكي','محفظة إلكترونية','حوالة','بنك','محفظة'].includes(method))return r.status(400).json({error:'طريقة السحب: تحويل بنكي أو محفظة إلكترونية أو حوالة'});
 if(!/^[A-Za-z0-9+\- \/_\u0600-\u06FF]{4,80}$/.test(accountRef))return r.status(400).json({error:'صيغة رقم الحساب/المحفظة غير صحيحة'});
 if(/^SA/i.test(accountRef.replace(/\s/g,''))&&!/^SA\d{22}$/i.test(accountRef.replace(/\s/g,'')))return r.status(400).json({error:'الآيبان السعودي لازم SA + 22 رقمًا'});
 const _dayWd=db.withdrawals438.filter(x=>x.userId===q.user.id&&x.at>Date.now()-86400000&&x.status!=='rejected').reduce((a,x)=>a+x.amountCoins,0);
 if(_dayWd+amount>(f.withdrawDailyMax441||1000000))return r.status(429).json({error:'وصلت حد السحب اليومي'});
 if(!checkWalletPin(q))return r.status(403).json({error:'رمز PIN للمحفظة مطلوب أو غلط'});
 if(f.requireKyc439&&!(q.user.kyc439&&q.user.kyc439.status==='approved'))return r.status(403).json({error:'لازم توثيق الهوية أولًا من قسم الأرباح والسحب'});
 const age=q.user.age||null;
 if(age!==null&&age<18)return r.status(403).json({error:'السحب للمؤهلين قانونيًا فقط (18+) — حسابك غير مؤهل'});
 if(age===null&&!(q.user.kyc439&&q.user.kyc439.status==='approved'))return r.status(403).json({error:'لازم عمرك مسجل 18+ أو توثيق هوية معتمد قبل السحب'});
 if(q.user.kyc439&&q.user.kyc439.status==='approved'&&beneficiary.trim()!==String(finDec440(q.user.kyc439.fullName)||'').trim())return r.status(400).json({error:'اسم المستفيد لازم يطابق اسم التوثيق'});
 if((w.earnDebt440||0)>0)return r.status(403).json({error:'عندك أرباح معكوسة مستحقة '+w.earnDebt440+' كوينز — تُخصم من أرباحك الجاية قبل السحب'});
 if(q.body.confirmAdult!==true)return r.status(400).json({error:'أكّد أنك بالغ وأن بيانات المستفيد باسمك'});
 if(db.withdrawals438.some(x=>x.userId===q.user.id&&['review','approved','transferring'].includes(x.status)))
  return r.status(409).json({error:'عندك طلب سحب جارٍ — انتظر اكتماله'});
 w.earnApproved-=amount;w.earnHeld+=amount;
 const wd={id:'wd_'+crypto.randomBytes(8).toString('hex'),userId:q.user.id,userName:q.user.name,amountCoins:amount,
  amountUsd:+(amount/10000).toFixed(2),method,beneficiary,accountRef:finEnc440(accountRef),status:'review',at:Date.now(),
  decidedAt:null,decisionReason:'',transferRef:''};
 db.withdrawals438.unshift(wd);
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:q.user.id,
  kind:'withdraw-request',title:'طلب سحب أرباح',coinsDelta:0,earnDelta:-amount,amount,currency:'earnings',
  coins:q.user.coins||0,diamonds:q.user.diamonds||0,at:Date.now(),by:'self',ref:wd.id});
 const owner=byId(db.firstAdminId);if(owner&&owner.id!==q.user.id)notify(owner.id,'💸 طلب سحب أرباح جديد من '+q.user.name+': '+amount+' كوينز ('+wd.amountUsd+'$)','payment');
 logAdmin(q.user,'withdraw-request',wd.id+' '+amount);save();
 r.json({ok:true,withdrawal:Object.assign({},wd,{accountRef}),wallet:finWalletPub438(q.user)});});
app.post('/api/fin/withdraw-cancel440',auth,(q,r)=>{
 if(idem(q,r))return;finSettings438();
 const wd=db.withdrawals438.find(x=>x.id===clean(q.body.id,60)&&x.userId===q.user.id);
 if(!wd)return r.status(404).json({error:'طلب السحب غير موجود'});
 if(wd.status!=='review')return r.status(409).json({error:'الإلغاء قبل الموافقة فقط — الحالة '+wd.status});
 const w=finWallet438(q.user);w.earnHeld=Math.max(0,w.earnHeld-wd.amountCoins);w.earnApproved+=wd.amountCoins;
 wd.status='rejected';wd.decisionReason='ألغاه المستخدم';wd.decidedAt=Date.now();
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:q.user.id,kind:'withdraw-cancel',title:'إلغاء طلب سحب',coinsDelta:0,earnDelta:wd.amountCoins,amount:wd.amountCoins,currency:'earnings',coins:q.user.coins||0,diamonds:q.user.diamonds||0,at:Date.now(),by:'self',ref:wd.id});
 save();r.json({ok:true,withdrawal:Object.assign({},wd,{accountRef:finDec440(wd.accountRef)}),wallet:finWalletPub438(q.user)});});
app.post('/api/fin/admin/settings438',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;const f=finSettings438();
 const _d2c=q.body.diaToCoins!==undefined?Math.max(1,Math.min(1000,Math.floor(+q.body.diaToCoins||10))):(f.diaToCoins||10);
 const _c2d=q.body.coinsToDia!==undefined?Math.max(1,Math.min(1000,Math.floor(+q.body.coinsToDia||12))):(f.coinsToDia||12);
 if(_d2c>=_c2d)return r.status(400).json({error:'سعر تحويل الماسة للكوينز لازم يكون أقل من سعر شرائها بالكوينز — ما انحفظ شي'});
 if(q.body.earnRatePct!==undefined)f.earnRatePct=Math.max(0,Math.min(100,Math.floor(+q.body.earnRatePct||0)));
 if(q.body.minWithdrawCoins!==undefined)f.minWithdrawCoins=Math.max(1,Math.floor(+q.body.minWithdrawCoins||1));
 if(q.body.holdDays!==undefined)f.holdDays=Math.max(0,Math.min(90,Math.floor(+q.body.holdDays||0)));
 if(q.body.withdrawEnabled!==undefined)f.withdrawEnabled=!!q.body.withdrawEnabled;
 if(q.body.requireKyc439!==undefined)f.requireKyc439=!!q.body.requireKyc439;
 if(q.body.transferEnabled439!==undefined)f.transferEnabled439=!!q.body.transferEnabled439;
 if(q.body.transferMax439!==undefined)f.transferMax439=Math.max(1,Math.min(10000000,Math.floor(+q.body.transferMax439||1)));
 if(q.body.diaToCoins!==undefined)f.diaToCoins=Math.max(1,Math.min(1000,Math.floor(+q.body.diaToCoins||10)));
 if(q.body.coinsToDia!==undefined)f.coinsToDia=Math.max(1,Math.min(1000,Math.floor(+q.body.coinsToDia||12)));
 if(q.body.withdrawDailyMax441!==undefined)f.withdrawDailyMax441=Math.max(1,Math.floor(+q.body.withdrawDailyMax441||1));
 if(q.body.transferDailyMax441!==undefined)f.transferDailyMax441=Math.max(1,Math.floor(+q.body.transferDailyMax441||1));
 logAdmin(q.user,'fin-settings','rate '+f.earnRatePct+'% min '+f.minWithdrawCoins+' hold '+f.holdDays+'d wd '+(f.withdrawEnabled?'on':'off'));
 save();r.json({ok:true,settings:f});});
app.post('/api/fin/admin/earnings-approve438',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;finSettings438();let n=0,total=0;const only=+q.body.userId||0;
 for(const e of db.earnLog438){if(e.status==='pending'&&(!only||e.userId===only)){
  const u=byId(e.userId);if(!u)continue;finApproveEarn440(u,e,q.user.name);n++;total+=e.earn;}}
 logAdmin(q.user,'earnings-approve',n+' عملية / '+total+' كوينز');save();r.json({ok:true,approved:n,total});});
app.post('/api/fin/admin/withdraw-decide438',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;finSettings438();
 const wd=db.withdrawals438.find(x=>x.id===clean(q.body.id,60));
 if(!wd)return r.status(404).json({error:'طلب السحب غير موجود'});
 const action=clean(q.body.action,20),reason=clean(q.body.reason,200);
 const u=byId(wd.userId);const w=u?finWallet438(u):null;
 const flow={review:['approved','rejected'],approved:['transferring','rejected'],transferring:['completed','rejected'],completed:[],rejected:[]};
 if(!(flow[wd.status]||[]).includes(action))return r.status(409).json({error:'انتقال حالة غير مسموح من '+wd.status+' إلى '+action});
 if(action==='rejected'&&reason.length<2)return r.status(400).json({error:'اكتب سبب الرفض'});
 if(action==='rejected'&&wd.status==='transferring'&&q.body.confirmNotTransferred!==true)return r.status(400).json({error:'الطلب قيد التحويل — أكّد أن المبلغ لم يُحوّل فعليًا قبل الرفض'});
 if(action==='completed'&&clean(q.body.transferRef,80).length<3)return r.status(400).json({error:'اكتب رقم/مرجع التحويل الفعلي قبل الإكمال'});
 wd.status=action;wd.decidedAt=Date.now();wd.decisionReason=reason;
 if(action==='completed'){wd.transferRef=clean(q.body.transferRef,80);
  if(w){w.earnHeld=Math.max(0,w.earnHeld-wd.amountCoins);w.earnPaidOut+=wd.amountCoins;}}
 if(action==='rejected'&&w){w.earnHeld=Math.max(0,w.earnHeld-wd.amountCoins);w.earnApproved+=wd.amountCoins;}
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:wd.userId,
  kind:'withdraw-'+action,title:'سحب أرباح: '+action,coinsDelta:0,earnDelta:action==='rejected'?wd.amountCoins:0,
  amount:wd.amountCoins,currency:'earnings',coins:u?(u.coins||0):0,diamonds:u?(u.diamonds||0):0,at:Date.now(),by:q.user.name,ref:wd.id,reason});
 if(u)notify(u.id,'💸 طلب سحبك '+wd.id+': '+({approved:'تمت الموافقة',transferring:'قيد التحويل',completed:'اكتمل ✅',rejected:'مرفوض — '+reason}[action]||action),'payment');
 logAdmin(q.user,'withdraw-'+action,wd.id+' '+wd.amountCoins+(reason?' | '+reason:''));save();
 r.json({ok:true,withdrawal:Object.assign({},wd,{accountRef:finDec440(wd.accountRef)})});});
app.get('/api/fin/admin/overview438',auth,ownerOnly,(q,r)=>{
 const f=finSettings438();logAdmin(q.user,'fin-overview-view','اطّلاع مالك على اللوحة المالية وبيانات السحب');
 for(const u of db.users){finMature438(u);finReconcile438(u);} save(); /* 4.47: اعتماد الناضج يُحفظ صراحة */
 const sum=k=>db.users.reduce((a,u)=>a+(finWallet438(u)[k]||0),0);
 const paidOrders=db.orders.filter(o=>o.status==='paid');
 const manualOk=(db.manualTopupRequests||[]).filter(x=>x.status==='approved');
 r.json({settings:f,users:db.users.length,
  activeUsers:db.users.filter(u=>(u.lastSeen||0)>Date.now()-7*86400000).length,
  rooms:rooms.length,online:[...io.sockets.sockets.values()].filter(s=>s.data.userId).length,
  topupOrders:paidOrders.length,topupAmountSar:paidOrders.reduce((a,o)=>a+(o.amount||0),0)/100,
  manualTopups:manualOk.length,manualTopupCoins:manualOk.reduce((a,x)=>a+(x.coins||x.amountCoins||0),0),manualTopupAmount:manualOk.reduce((a,x)=>a+(+x.amountUsd||+x.usd||+x.amount||0),0),
  pendingEarnings:db.earnLog438.filter(e=>e.status==='pending').slice(0,50).map(e=>Object.assign({},e,{toName:(byId(e.userId)||{}).name||'محذوف'})),
  giftValue:db.platform438.giftValueCoins,platformCommission:db.platform438.commissionCoins,
  earnPending:sum('earnPending'),earnApproved:sum('earnApproved'),earnHeld:sum('earnHeld'),earnPaidOut:sum('earnPaidOut'),
  purchasedOutstanding:sum('purchased'),freeOutstanding:sum('free'),
  families:(db.families||[]).length,openReports:db.reports.filter(x=>!x.done).length,
  withdrawals:db.withdrawals438.slice(0,100).map(x=>Object.assign({},x,{accountRef:finDec440(x.accountRef)})),dau:db.users.filter(u=>(u.lastSeen||0)>Date.now()-86400000).length,mau:db.users.filter(u=>(u.lastSeen||0)>Date.now()-30*86400000).length,
  recentTx:(db.balanceLog||[]).slice(0,50),
  paymentEnabled:MOY_ON,
  note:'التحويل البنكي الفعلي يتم يدويًا من المالك ثم يُعلَّم الطلب مكتملًا برقم التحويل.'});});


/* ===== 4.40.0: completing audited gaps of the financial-platform spec =====
   User activity log, allowed user-to-user transfers, KYC request flow,
   single-earning approve/reject, base-gift overrides (enable/level/effect),
   admin-editable tasks/levels, pinned featured rooms, family activity +
   level + multiple rooms, granular staff finance-view, financial report
   with CSV, hash-chained balance log verification, relational schema text.
   Still external: real payment gateway activation, real bank transfer,
   relational DB migration, third-party identity verification. */
function famAct439(f,user,action,detail){if(!f)return;f.activity439=Array.isArray(f.activity439)?f.activity439:[];
 f.activity439.unshift({id:'fa_'+crypto.randomBytes(6).toString('hex'),userId:user?user.id:0,name:user?user.name:'',action,detail:clean(detail||'',160),at:Date.now()});
 f.activity439=f.activity439.slice(0,300);}
function staffPerm439(u,perm){if(!u)return false;if(u.id===db.firstAdminId)return true;if((db.staffRoles||{})[u.id]==='viewer'&&!u.isAdmin)return false; /* 4.85 (3): العارض لا يرى المالية */
 const p=(db.staffPerms439&&db.staffPerms439[u.id])||[];return p.includes(perm);}
function finHash439(entry){const prev=(db.balanceLog&&db.balanceLog[0]&&db.balanceLog[0].hash439)||'genesis';
 entry.prevHash439=prev;entry.hashV440=2;
 entry.hash439=crypto.createHash('sha256').update([prev,entry.id,entry.userId,entry.kind,entry.coinsDelta||0,entry.diamondsDelta||0,entry.earnDelta||0,entry.amount||0,entry.title||'',entry.by||'',entry.reason||'',entry.ref||'',entry.otherName||'',entry.at].join('|')).digest('hex');
 return entry;}
function finEnc440(v){try{const key=crypto.createHash('sha256').update(process.env.FIN_ENC_KEY||process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.MOYASAR_SECRET_KEY||(db.finEncKey440=db.finEncKey440||crypto.randomBytes(32).toString('hex'))).digest();
 const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',key,iv);
 const enc=Buffer.concat([c.update(String(v||''),'utf8'),c.final()]);
 return 'enc440:'+iv.toString('base64')+':'+c.getAuthTag().toString('base64')+':'+enc.toString('base64');}catch(e){throw new Error('fin encrypt failed');}} /* 4.65: فشل التشفير لا يحفظ نصًا صريحًا */
function finDec440(v){const s=String(v||'');if(!s.startsWith('enc440:'))return s;
 try{const key=crypto.createHash('sha256').update(process.env.FIN_ENC_KEY||process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.MOYASAR_SECRET_KEY||db.finEncKey440||'').digest();
 const p=s.split(':');const d=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(p[1],'base64'));
 d.setAuthTag(Buffer.from(p[2],'base64'));return Buffer.concat([d.update(Buffer.from(p[3],'base64')),d.final()]).toString('utf8');}catch(e){return '****';}}
function balLog439(entry){db.balanceLog=db.balanceLog||[];
 if(entry.reason)entry.reason=clean(String(entry.reason).replace(/Bearer\s+[A-Za-z0-9._-]+/gi,'Bearer [محذوف]').replace(/(password|token|secret|code|pin|otp)\s*[:=]\s*\S+/gi,'$1=[محذوف]').replace(/[a-f0-9]{48,}/gi,'[محذوف]'),200); /* 4.70 (130) */
 finHash439(entry);db.balanceLog.unshift(entry);
 if(db.balanceLog.length>4000&&typeof archiveLedger481==='function'){try{archiveLedger481(3000,null).catch(()=>{});}catch(e){}} /* 4.81 (9): أرشفة دورية عند تجاوز الحد */
 return entry;}
/* 4.70 (130): تجهيل حذف الحساب يمس حقولًا مهشّشة — إعادة ربط موثقة بقيد أمان */
function rehashBalanceLog470(actorId){
 try{const log=db.balanceLog||[];let prev=(db.ledgerArchive481&&db.ledgerArchive481.count&&db.ledgerArchive481.boundaryHash)||'genesis'; /* 4.81 (10): إعادة الربط تحفظ مرساة الأرشيف */
  for(let i=log.length-1;i>=0;i--){const e=log[i];e.prevHash439=prev;e.hashV440=2;
   e.hash439=crypto.createHash('sha256').update([prev,e.id,e.userId,e.kind,e.coinsDelta||0,e.diamondsDelta||0,e.earnDelta||0,e.amount||0,e.title||'',e.by||'',e.reason||'',e.ref||'',e.otherName||'',e.at].join('|')).digest('hex');
   prev=e.hash439;}
  if(typeof secLog417==='function')secLog417('ledger-rehash',actorId||null,null,'إعادة ربط سلسلة دفتر المحفظة بعد تجهيل حساب محذوف ('+log.length+' قيد)',null,'high');
 }catch(e){}}
/* --- user activity log (derived from real records) --- */
app.get('/api/fin/activity439',auth,(q,r)=>{
 const uid=q.user.id;const out=[];
 for(const x of (db.balanceLog||[]))if(x.userId===uid)out.push({at:x.at||0,icon:'🧾',text:(WALLET_KIND_AR[x.kind]||x.title||x.kind||'عملية')+(x.amount?' • '+x.amount:'')});
 for(const g of db.gifts){if(g.fromId===uid)out.push({at:g.at||0,icon:'🎁',text:'أرسلت '+(g.title||'هدية')+' إلى '+(g.toName||'')});
  if(g.toId===uid)out.push({at:g.at||0,icon:'🎁',text:'استلمت '+(g.title||'هدية')+' من '+(g.fromName||'')});}
 for(const e of (db.earnLog438||[]))if(e.userId===uid)out.push({at:e.at||0,icon:'💰',text:'أرباح هدية '+e.earn+' كوينز ('+e.status+')'});
 for(const w of (db.withdrawals438||[]))if(w.userId===uid)out.push({at:w.at||0,icon:'💸',text:'طلب سحب '+w.amountCoins+' كوينز ('+w.status+')'});
 for(const n of (q.user.notifs||[]).slice(0,50))out.push({at:n.at||0,icon:'🔔',text:n.text||n.title||'إشعار'});
 out.sort((a,b)=>b.at-a.at);
 const _seen440=new Set(),_dedup440=[];
 for(const x of out){const k=Math.floor((x.at||0)/60000)+'|'+String(x.text||'').replace(/\d+/g,'#');if(_seen440.has(k))continue;_seen440.add(k);_dedup440.push(x);}
 r.json({activity:_dedup440.slice(0,100),visitors:q.user.profileViews||0});});
/* --- allowed user-to-user coin transfers --- */
app.post('/api/fin/transfer439',auth,(q,r)=>{
 if(idem(q,r))return;const f=finSettings438();
 if(f.transferEnabled439===false)return r.status(403).json({error:'التحويل بين المستخدمين موقوف من الإدارة'});
 if(q.body.amount!==undefined&&!Number.isInteger(+q.body.amount))return r.status(400).json({error:'مبلغ التحويل عدد صحيح — الكسور مرفوضة'});
 const to=byId(+q.body.toId);const amount=Math.floor(+q.body.amount||0);
 if(!to||to.id===q.user.id)return r.status(400).json({error:'اختر مستخدمًا ثانيًا'});
 if((to.blocked||[]).includes(q.user.id)||(q.user.blocked||[]).includes(to.id))return r.status(403).json({error:'لا يمكن التحويل مع الحظر'});
 const max=f.transferMax439||100000;
 const _dayTr=(db.balanceLog||[]).filter(x=>x.userId===q.user.id&&x.kind==='transfer-out'&&x.at>Date.now()-86400000).reduce((a,x)=>a+(x.amount||0),0);
 if(_dayTr+amount>(f.transferDailyMax441||1000000))return r.status(429).json({error:'وصلت حد التحويل اليومي'});
 if(!(amount>=1&&amount<=max))return r.status(400).json({error:'مبلغ التحويل من 1 إلى '+max+' كوينز'});
 if(!checkWalletPin(q))return r.status(403).json({error:'رمز PIN للمحفظة مطلوب أو غلط'});
 if((q.user.coins||0)<amount)return r.status(402).json({error:'رصيدك ما يكفي'});
 finReconcile438(q.user);q.user.coins-=amount;const _split440=finDebit438(q.user,amount);
 to.coins=(to.coins||0)+amount;finCredit438(to,_split440.purchased,'purchased');finCredit438(to,_split440.granted||0,'granted');finCredit438(to,(_split440.free||0)-(_split440.granted||0),'free');
 const ref='tr_'+crypto.randomBytes(8).toString('hex');
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:q.user.id,kind:'transfer-out',title:'تحويل إلى '+to.name,coinsDelta:-amount,amount,currency:'coins',coins:q.user.coins,diamonds:q.user.diamonds||0,at:Date.now(),by:'self',ref,otherName:to.name});
 balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:to.id,kind:'transfer-in',title:'تحويل من '+q.user.name,coinsDelta:amount,amount,currency:'coins',coins:to.coins,diamonds:to.diamonds||0,at:Date.now(),by:q.user.name,ref,otherName:q.user.name});
 notify(to.id,'↩️ وصلك تحويل '+amount+' كوينز من '+q.user.name,'payment');
 save();r.json({ok:true,ref,coins:q.user.coins});});
/* --- KYC request flow (in-app review; third-party verification stays external) --- */
app.post('/api/fin/kyc439',auth,(q,r)=>{
 if(idem(q,r))return;
 if(q.user.kyc439&&q.user.kyc439.status==='approved')return r.status(409).json({error:'هويتك موثقة أصلًا ✅'});
 const fullName=clean(q.body.fullName,80),dob=clean(q.body.dob,20),idType=clean(q.body.idType,30),idLast4=clean(q.body.idLast4,10);
 if(fullName.length<5||!/^\d{4}-\d{2}-\d{2}$/.test(dob)||!idType||!/^\d{4}$/.test(idLast4))
  return r.status(400).json({error:'أكمل الاسم الكامل وتاريخ الميلاد ونوع الهوية وآخر 4 أرقام منها فقط'});
 const age=Math.floor((Date.now()-new Date(dob+'T00:00:00Z').getTime())/(365.25*86400000));
 if(!(age>=18&&age<=120))return r.status(403).json({error:'توثيق السحب للبالغين 18+ فقط'});
 if(db.users.some(u=>u.id!==q.user.id&&u.kyc439&&['review','approved'].includes(u.kyc439.status)&&u.kyc439.idLast4===idLast4&&finDec440(u.kyc439.dob)===dob&&finDec440(u.kyc439.fullName)===fullName))
  return r.status(409).json({error:'هذه الهوية مسجلة على حساب آخر — تواصل مع الدعم'});
 q.user.kyc439={status:'review',fullName:finEnc440(fullName),dob:finEnc440(dob),idType,idLast4,at:Date.now(),decidedAt:null,reason:''};
 if(typeof secLog417==='function')secLog417('kyc-submit',q.user.id,q.user.id,'تقديم طلب توثيق هوية للسحب (بلا بيانات هوية في السجل)',q.ip,'warn'); /* 4.71 (135) */
 const owner=byId(db.firstAdminId);if(owner&&owner.id!==q.user.id)notify(owner.id,'🪪 طلب توثيق هوية جديد من '+q.user.name,'payment');
 save();r.json({ok:true,kyc:{status:'review',idType,idLast4}});});
app.get('/api/fin/kyc439',auth,(q,r)=>{
 const k=q.user.kyc439||null;
 r.json({kyc:k?{status:k.status,idType:k.idType,idLast4:k.idLast4,reason:k.reason||''}:null,
  requireKyc:!!finSettings438().requireKyc439});});
app.post('/api/fin/admin/kyc-decide439',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;const u=byId(+q.body.userId);
 if(!u||!u.kyc439||u.kyc439.status!=='review')return r.status(404).json({error:'طلب توثيق غير موجود'});
 const ok=q.body.approve===true;const reason=clean(q.body.reason,200);
 if(!ok&&reason.length<2)return r.status(400).json({error:'اكتب سبب الرفض'});
 u.kyc439.status=ok?'approved':'rejected';u.kyc439.decidedAt=Date.now();u.kyc439.reason=reason;
 if(ok){u.birthdate=finDec440(u.kyc439.dob);u.age=Math.floor((Date.now()-new Date(finDec440(u.kyc439.dob)+'T00:00:00Z').getTime())/(365.25*86400000));} /* 4.47: الرفض لا يغيّر العمر المسجل */
 notify(u.id,ok?'🪪 تم توثيق هويتك ✅':'🪪 رُفض توثيق الهوية — '+reason,'payment');
 logAdmin(q.user,'kyc-'+u.kyc439.status,u.name+' (#'+u.id+')');save();
 r.json({ok:true,status:u.kyc439.status});});
app.get('/api/fin/admin/kyc-list439',auth,ownerOnly,(q,r)=>{
 r.json({requests:db.users.filter(u=>u.kyc439&&u.kyc439.status==='review')
  .map(u=>({userId:u.id,name:u.name,username:u.username,fullName:finDec440(u.kyc439.fullName),dob:finDec440(u.kyc439.dob),idType:u.kyc439.idType,idLast4:u.kyc439.idLast4,at:u.kyc439.at}))});});
/* --- single earning approve/reject --- */
app.post('/api/fin/admin/earn-decide439',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;finSettings438();
 const e=db.earnLog438.find(x=>x.id===clean(q.body.id,60));
 if(!e)return r.status(404).json({error:'عملية الأرباح غير موجودة'});
 if(e.status!=='pending')return r.status(409).json({error:'العملية ليست معلقة ('+e.status+')'});
 const u=byId(e.userId);const w=u?finWallet438(u):null;
 if(q.body.approve===true){if(u)finApproveEarn440(u,e,q.user.name);else{e.status='approved';e.approvedAt=Date.now();}}
 else{const reason=clean(q.body.reason,200);if(reason.length<2)return r.status(400).json({error:'اكتب سبب رفض الأرباح'});
  e.status='rejected';e.decisionReason=reason;e.decidedAt=Date.now();
  if(w)w.earnPending=Math.max(0,w.earnPending-e.earn);
  if(u){balLog439({id:'op_'+crypto.randomBytes(8).toString('hex'),userId:u.id,kind:'earn-rejected',title:'رفض أرباح هدية',coinsDelta:0,earnDelta:-e.earn,amount:e.earn,currency:'earnings',coins:u.coins||0,diamonds:u.diamonds||0,at:Date.now(),by:q.user.name,ref:e.id,reason});
   notify(u.id,'💰 رُفضت أرباح هدية بقيمة '+e.earn+' كوينز — '+reason,'payment');}}
 logAdmin(q.user,'earn-'+e.status,e.id+' '+e.earn);save();r.json({ok:true,earning:e});});
/* --- base gift overrides: enable/disable, level, effect, price, title --- */
/* --- 4.50.0: إحصائيات الهدايا للمالك فقط + كل الهدايا (حتى الموقوفة) للإدارة --- */
app.get('/api/owner/gift-stats450',auth,ownerOnly,(q,r)=>{
 const recs=(db.gifts||[]).filter(g=>g.type==='gift'&&g.status!=='reversed');
 const byGift={};
 for(const g of recs){const k=g.giftId||'support';byGift[k]=byGift[k]||{giftId:k,sent:0,qty:0,value:0,received:0};
  byGift[k].sent++;byGift[k].received++;byGift[k].qty+=(g.qty||1);byGift[k].value+=(g.cost||0);}
 const top=(key,nameKey)=>{const m={};for(const g of recs){m[g[key]]=m[g[key]]||{id:g[key],name:g[nameKey],count:0,value:0};
   m[g[key]].count++;m[g[key]].value+=(g.cost||0);}
  return Object.values(m).sort((a,b)=>b.value-a.value).slice(0,10);};
 const _del451=(db.customGifts||[]).filter(g=>g.deleted).map(g=>({id:g.id,icon:g.icon,title:g.title,cost:g.cost,cat:g.cat||'premium',animated:!!g.animated,image:g.image||'',custom:true,deleted:true,enabled:false,minLevel:g.minLevel||0,minVip:g.minVip||0,effect:g.effect||'',rarity:g.rarity||'',featured:!!g.featured,sortOrder:g.sortOrder}));
 const _sup451=(db.gifts||[]).filter(g=>g.type==='support'&&g.status!=='reversed');
 r.json({ok:true,gifts:allGifts(true).concat(_del451),stats:Object.values(byGift),
  supportTotals:{sent:_sup451.length,received:_sup451.length,value:_sup451.reduce((a,g)=>a+(g.cost||0),0)},
  totals:{sent:recs.length,received:recs.length,qty:recs.reduce((a,g)=>a+(g.qty||1),0),
   value:recs.reduce((a,g)=>a+(g.cost||0),0)},
  topSenders:top('fromId','fromName'),topReceivers:top('toId','toName')});});
app.post('/api/admin/gift-override439',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;db.giftOverrides=db.giftOverrides||{};
 const id=clean(q.body.id,40);if(!id)return r.status(400).json({error:'معرف الهدية مطلوب'});
 if(!allGifts(true).some(g=>g.id===id))return r.status(404).json({error:'هدية غير موجودة'});
 if(q.body.image!==undefined&&!(typeof q.body.image==='string'&&(q.body.image===''||validGiftMedia451(q.body.image))))
  return r.status(400).json({error:'صورة/ملف حركة غير صالح أو كبير'});
 const o=db.giftOverrides[id]||{};
 if(q.body.enabled!==undefined)o.enabled=!!q.body.enabled;
 if(q.body.hidden!==undefined)o.hidden=!!q.body.hidden;
 if(q.body.minLevel!==undefined)o.minLevel=Math.max(0,Math.min(100,Math.floor(+q.body.minLevel||0)));
 if(q.body.effect!==undefined)o.effect=clean(q.body.effect,30);
 if(q.body.cost!==undefined){const c=Number(q.body.cost);if(!Number.isInteger(c)||c<0||c>100000)return r.status(400).json({error:'سعر صحيح حتى 100,000 — الكسور مرفوضة'});o.cost=c;}
 if(q.body.title!==undefined)o.title=clean(q.body.title,40);
 if(q.body.icon!==undefined)o.icon=clean(q.body.icon,8);
 if(q.body.image!==undefined&&(q.body.image===''||validGiftMedia451(q.body.image)))o.image=q.body.image;
 if(q.body.cat!==undefined&&['daily','simple','medium','premium','animated','seasonal','rare','legendary','vip','group','room'].includes(clean(q.body.cat,20)))o.cat=clean(q.body.cat,20);
 if(q.body.rarity!==undefined&&GIFT_RARITY450.includes(clean(q.body.rarity,20)))o.rarity=clean(q.body.rarity,20);
 if(q.body.featured!==undefined)o.featured=!!q.body.featured;
 if(q.body.animated!==undefined)o.animated=!!q.body.animated;
 if(q.body.minVip!==undefined)o.minVip=Math.max(0,Math.min(10,Math.floor(+q.body.minVip||0)));
 if(q.body.sortOrder!==undefined&&Number.isFinite(+q.body.sortOrder))o.sortOrder=Math.max(-100000,Math.min(100000,Math.floor(+q.body.sortOrder)));
 db.giftOverrides[id]=o;logAdmin(q.user,'gift-override',id);save();
 r.json({ok:true,gifts:allGifts()});});
/* --- 4.55.0: استرجاع هدية محذوفة + نقل ترتيب ذرّي (مالك فقط) --- */
app.post('/api/admin/gift-restore451',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;const g=(db.customGifts||[]).find(x=>x.id===q.body.id);
 if(!g)return r.status(404).json({error:'هدية غير موجودة'});
 g.deleted=false;g.enabled=true;logAdmin(q.user,'gift-restore',g.title);save();
 r.json({ok:true,gifts:allGifts(true)});});
app.post('/api/admin/gift-move451',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;
 const list=allGifts(true);
 const a=list.find(g=>g.id===clean(q.body.id,40)),b=list.find(g=>g.id===clean(q.body.otherId,40));
 if(!a||!b)return r.status(404).json({error:'هدية غير موجودة'});
 let oa=a.sortOrder,ob=b.sortOrder;
 if(oa===ob){oa=list.indexOf(a)*10;ob=list.indexOf(b)*10;}
 const setOrd=(g,v)=>{if(g.custom){const c=(db.customGifts||[]).find(x=>x.id===g.id);if(c)c.sortOrder=v;}
  else{db.giftOverrides=db.giftOverrides||{};db.giftOverrides[g.id]=db.giftOverrides[g.id]||{};db.giftOverrides[g.id].sortOrder=v;}};
 setOrd(a,ob);setOrd(b,oa);
 logAdmin(q.user,'gift-move',a.title+' <-> '+b.title);save();
 r.json({ok:true,gifts:allGifts(true)});});
/* --- admin-editable tasks & levels --- */
app.post('/api/admin/task-cfg439',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;db.taskCfg439=db.taskCfg439||{};
 const t=TASKS.find(x=>x.id===clean(q.body.id,30));if(!t)return r.status(404).json({error:'المهمة غير موجودة'});
 const o=db.taskCfg439[t.id]||{};
 if(q.body.rewardCoins!==undefined)o.rewardCoins=Math.max(0,Math.min(100000,Math.floor(+q.body.rewardCoins||0)));
 if(q.body.rewardXp!==undefined)o.rewardXp=Math.max(0,Math.min(100000,Math.floor(+q.body.rewardXp||0)));
 if(q.body.goal!==undefined)o.goal=Math.max(1,Math.min(10000,Math.floor(+q.body.goal||1)));
 if(q.body.enabled!==undefined)o.enabled=!!q.body.enabled;
 db.taskCfg439[t.id]=o;logAdmin(q.user,'task-cfg',t.id+' rewardCoins='+(o.rewardCoins!==undefined?o.rewardCoins:'-')+' goal='+(o.goal!==undefined?o.goal:'-')+' enabled='+(o.enabled!==undefined?o.enabled:'-')); /* 4.64 */save();
 r.json({ok:true,tasks:taskState(q.user)});});
app.post('/api/admin/level-cfg439',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;db.levelCfg439=db.levelCfg439||{};
 if(q.body.xpDivisor!==undefined)db.levelCfg439.xpDivisor=Math.max(10,Math.min(10000,Math.floor(+q.body.xpDivisor||100)));
 logAdmin(q.user,'level-cfg','divisor '+db.levelCfg439.xpDivisor);save();
 r.json({ok:true,levelCfg:db.levelCfg439});});
app.get('/api/fin/perks439',auth,(q,r)=>{
 const lvl=levelOf(q.user);
 r.json({level:lvl,perks:[
  {level:1,title:'إرسال الهدايا العادية والمميزة',unlocked:lvl>=1},
  {level:3,title:'هدايا الغرف الخاصة',unlocked:lvl>=3},
  {level:5,title:'الهدايا النادرة 🌟',unlocked:lvl>=5},
  {level:10,title:'جوهرة نادرة 🔮 وإطارات متقدمة',unlocked:lvl>=10}],
  levelRewardCoins:(lvl+1)*10});});
/* --- pinned featured rooms (admin) --- */
app.post('/api/admin/pin-room439',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;db.pinnedRooms439=Array.isArray(db.pinnedRooms439)?db.pinnedRooms439:[];
 const id=clean(q.body.roomId,60);if(!id)return r.status(400).json({error:'معرف الغرفة مطلوب'});
 if(q.body.pin!==false&&!rooms.some(x=>x.id===id))return r.status(404).json({error:'الغرفة غير موجودة — ما انثبّت شي'});
 if(q.body.pin===false)db.pinnedRooms439=db.pinnedRooms439.filter(x=>x!==id);
 else if(!db.pinnedRooms439.includes(id))db.pinnedRooms439.push(id);
 logAdmin(q.user,'pin-room',id+' '+(q.body.pin===false?'unpin':'pin'));save();
 r.json({ok:true,pinned:db.pinnedRooms439});});
/* --- family activity + multiple rooms --- */
app.get('/api/families/:id/activity439',auth,(q,r)=>{
 const f=famById(q.params.id);if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(f.privacy==='private'&&!f.members.some(m=>m.userId===q.user.id)&&!isOwnerUser(q.user))return r.status(403).json({error:'عائلة خاصة'}); /* 4.69 */
 const derived=(f.activity439&&f.activity439.length)?[]:(f.members||[]).map(m=>{const u=byId(m.userId);return{at:m.joinedAt||f.createdAt||0,name:u?u.name:'',action:'join',detail:'انضم للعائلة'};});
 const all=(f.activity439||[]).concat(derived).sort((a,b)=>b.at-a.at).slice(0,100);
 r.json({activity:all,level:Math.floor(Math.sqrt(Math.max(0,famScore(f))/500))+1,score:famScore(f),
  roomIds:f.roomIds||(f.roomId?[f.roomId]:[])});});
app.post('/api/families/room-add439',auth,(q,r)=>{
 if(idem(q,r))return;const f=famById(q.body.familyId);
 if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(famRank(famRole(f,q.user.id))<3)return r.status(403).json({error:'غرف العائلة للقائد والنائب فقط'});
 const room=rooms.find(x=>x.id===clean(q.body.roomId,60));
 if(!room)return r.status(404).json({error:'الغرفة غير موجودة'});
 if(room.fixed||(room.ownerId!==q.user.id&&!q.user.isAdmin))return r.status(403).json({error:'تربط غرفتك أنت فقط بعائلتك'});
 f.roomIds=Array.isArray(f.roomIds)?f.roomIds:(f.roomId?[f.roomId]:[]);
 if(q.body.mode==='unlink'){f.roomIds=f.roomIds.filter(x=>x!==room.id);
  if(f.roomId===room.id)f.roomId=f.roomIds[0]||null;
  if(room.familyId===f.id)room.familyId=null;}
 else{if(room.familyId&&room.familyId!==f.id)return r.status(409).json({error:'الغرفة مرتبطة بعائلة ثانية'});
  if(!f.roomIds.includes(room.id))f.roomIds.push(room.id);
  if(!f.roomId)f.roomId=room.id;room.familyId=f.id;
  const meta=db.rooms.find(x=>x.id===room.id);if(meta)meta.familyId=f.id;}
 famAct439(f,q.user,'room','ربط/فك غرفة «'+room.name+'»');save();
 r.json({ok:true,roomIds:f.roomIds,family:famDetail(f,q.user)});});
/* --- admin family edit (points / leader) --- */
app.post('/api/admin/family-edit439',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;const f=famById(q.body.familyId);
 if(!f)return r.status(404).json({error:'العائلة غير موجودة'});
 if(q.body.bonusPoints!==undefined)f.bonusPoints439=Math.max(-1000000,Math.min(1000000,Math.floor(+q.body.bonusPoints||0)));
 if(q.body.leaderId!==undefined){const t=famMember(f,+q.body.leaderId);
  if(!t)return r.status(400).json({error:'القائد الجديد لازم يكون عضوًا بالعائلة'});
  const old=famMember(f,f.leaderId);if(old&&old.userId!==t.userId)old.role='deputy';
  t.role='leader';f.leaderId=t.userId;}
 famAct439(f,q.user,'admin-edit','تعديل إداري');logAdmin(q.user,'family-edit',f.name);save();
 r.json({ok:true,family:famPub(f,q.user.id)});});
/* --- granular staff permissions + finance view delegate --- */
app.post('/api/admin/staff-perms439',auth,ownerOnly,(q,r)=>{
 if(idem(q,r))return;db.staffPerms439=db.staffPerms439||{};
 const u=byId(+q.body.userId);if(!u)return r.status(404).json({error:'المستخدم غير موجود'});
 if(u.id===db.firstAdminId||u.id===q.user.id)return r.status(403).json({error:'صلاحيات المالك لا تُعدَّل من لوحة الإدارة'}); /* 4.76 */
 if(u.isAdmin)return r.status(403).json({error:'المالك/المدير العام لا تُمنح له صلاحيات موظف — حدوده ثابتة بالمصفوفة'}); /* 4.69 */
 const allowed=['finance-view','support','moderation','reports'];
 const perms=(Array.isArray(q.body.perms)?q.body.perms:[]).filter(p=>allowed.includes(p));
 db.staffPerms439[u.id]=perms;for(const sk of io.sockets.sockets.values())if(sk.data.userId===u.id)sk.emit('vipUpdated',{vip:vipLevel(u)});logAdmin(q.user,'staff-perms',u.name+': '+perms.join(','));if(typeof secLog417==='function')secLog417('perm-change',q.user.id,u.id,'صلاحيات موظف دقيقة @'+u.username+': '+(perms.join(',')||'لا شيء'),q.ip,'warn');notify(u.id,'حدّث مالك التطبيق صلاحياتك الإدارية 🛡️','security'); /* 4.70 (128) */save();
 r.json({ok:true,userId:u.id,perms});});
app.get('/api/fin/admin/overview-delegate439',auth,(q,r)=>{
 if(!staffPerm439(q.user,'finance-view'))return r.status(403).json({error:'ما عندك صلاحية عرض المالية'});
 const f=finSettings438();
 r.json({readOnly:true,users:db.users.length,rooms:rooms.length,
  giftValue:db.platform438.giftValueCoins,platformCommission:db.platform438.commissionCoins,
  earnRatePct:f.earnRatePct,
  withdrawalsPending:db.withdrawals438.filter(x=>x.status==='review').length});});
/* --- financial report with range + CSV --- */
app.get('/api/fin/admin/report439',auth,ownerOnly,(q,r)=>{
 const from=+q.query.from||0,to=+q.query.to||Date.now();
 const inR=at=>(at||0)>=from&&(at||0)<=to;
 const earns=(db.earnLog438||[]).filter(e=>inR(e.at));
 const wds=(db.withdrawals438||[]).filter(w=>inR(w.at));
 const logs=(db.balanceLog||[]).filter(x=>inR(x.at));
 const manual=(db.manualTopupRequests||[]).filter(x=>x.status==='approved'&&inR(x.decidedAt||x.created));
 const paid=db.orders.filter(o=>o.status==='paid'&&inR(o.paidAt||o.createdAt||o.at));
 const rep={from,to,
  giftValue:earns.filter(e=>!['rejected','reversed'].includes(e.status)).reduce((a,e)=>a+e.value,0),
  platformCommission:earns.filter(e=>!['rejected','reversed'].includes(e.status)).reduce((a,e)=>a+e.commission,0),
  earningsPending:earns.filter(e=>e.status==='pending').reduce((a,e)=>a+e.earn,0),
  earningsApproved:earns.filter(e=>e.status==='approved').reduce((a,e)=>a+e.earn,0),
  earningsRejected:earns.filter(e=>e.status==='rejected').reduce((a,e)=>a+e.earn,0),
  withdrawalsCompleted:wds.filter(w=>w.status==='completed').reduce((a,w)=>a+w.amountCoins,0),
  withdrawalsCount:wds.length,
  topupOrders:paid.length,topupAmountSar:paid.reduce((a,o)=>a+(o.amount||0),0)/100,
  manualTopups:manual.length,manualCoins:manual.reduce((a,x)=>a+(x.coins||0),0),
  transactions:logs.length,transactionsArchived481:(db.ledgerArchive481&&db.ledgerArchive481.count)||0,
  csvTruncated481:logs.length>5000}; /* 4.81: لا اقتطاع صامت */
 if(q.query.format==='csv'){
  const esc447=v=>{let t=String(v==null?'':v);if(/^[=+\-@\t\r]/.test(t))t="'"+t;return '"'+t.replace(/"/g,'""')+'"';}; /* 4.64 */
  const rows=[['metric','value']].concat(Object.entries(rep).map(([k,v])=>[k,v]))
   .concat([[],['id','userId','kind','coinsDelta','diamondsDelta','earnDelta','amount','title','by','at']])
   .concat(logs.slice(0,5000).map(x=>[x.id,x.userId,x.kind,x.coinsDelta||0,x.diamondsDelta||0,x.earnDelta||0,x.amount||0,esc447(x.title||''),esc447(x.by||''),x.at||0])); /* 4.47: معاملات في CSV */
  r.setHeader('Content-Type','text/csv; charset=utf-8');
  r.setHeader('Content-Disposition','attachment; filename="finance-report.csv"');
  return r.send(rows.map(x=>x.join(',')).join('\n'));}
 r.json({report:rep});});
/* --- balance log hash-chain verification --- */
app.get('/api/fin/admin/verify-log439',auth,ownerOnly,(q,r)=>{
 const logs=db.balanceLog||[];let chained=0,broken=0;
 for(let i=0;i<logs.length;i++){const e=logs[i];if(!e.hash439)continue;chained++;
  const expect=e.hashV440===2?crypto.createHash('sha256').update([(e.prevHash439||'genesis'),e.id,e.userId,e.kind,e.coinsDelta||0,e.diamondsDelta||0,e.earnDelta||0,e.amount||0,e.title||'',e.by||'',e.reason||'',e.ref||'',e.otherName||'',e.at].join('|')).digest('hex')
   :crypto.createHash('sha256').update((e.prevHash439||'genesis')+'|'+e.id+'|'+e.userId+'|'+e.kind+'|'+(e.coinsDelta||0)+'|'+(e.earnDelta||0)+'|'+e.at).digest('hex');
  if(expect!==e.hash439)broken++;
  const older=logs.slice(i+1).find(x=>x.hash439);
  if(older&&e.prevHash439&&e.prevHash439!=='genesis'&&e.prevHash439!==older.hash439)broken++;}
 r.json({total:logs.length,chained,broken,note:'القيود الجديدة من 4.40.0 مربوطة بسلسلة هاش؛ القيود الأقدم بلا هاش.'});});
/* --- 4.50.0: ملخص خانة «إدارة التطبيق» في حسابي — عدّادات فقط، للمالك/الأدمن --- */
app.get('/api/owner/console448',auth,(q,r)=>{
 if(!isOwnerUser(q.user))return r.status(403).json({error:'إدارة التطبيق للمالك فقط 👑'});
 const pend=(a,f)=>(Array.isArray(a)?a:[]).filter(f).length;
 r.json({ok:true,isOwner:isOwnerUser(q.user),
  users:db.users.length,rooms:rooms.length,
  online:[...io.sockets.sockets.values()].filter(x=>x.data.userId).length,
  manualPending:pend(db.manualTopupRequests,x=>x.status==='pending'),
  withdrawPending:pend(db.withdrawals438,x=>['review','approved','transferring'].includes(x.status)),
  earnPending:pend(db.earnLog438,x=>x.status==='pending'),
  kycPending:db.users.filter(u=>u.kyc439&&u.kyc439.status==='review').length,
  verifyPending:pend(db.verifyReqs,x=>x.status==='pending'),
  reportsOpen:pend(db.reports,x=>!x.done),
  ticketsOpen:pend(db.tickets,x=>x.status!=='مغلقة'),
  paidOrders:pend(db.orders,x=>x.status==='paid')});});
/* --- relational schema (prepared text; migration itself is external) --- */
app.get('/api/fin/admin/schema439',auth,ownerOnly,(q,r)=>{
 const tables=['Users','UserProfiles','Wallets','WalletTransactions','CoinPackages','PaymentOrders','Gifts','GiftTransactions','Earnings','Withdrawals','Rooms','RoomSeats','RoomMembers','RoomModerators','Messages','Notifications','UserLevels','Families','Tasks','AdminRoles','AuditLogs'];
 const cols441={Users:'id BIGINT PRIMARY KEY, username TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL, name TEXT, age INT, created_at TIMESTAMPTZ DEFAULT now()',
  UserProfiles:'user_id BIGINT PRIMARY KEY REFERENCES "Users"(id), avatar TEXT, bio TEXT, frame TEXT, vip INT DEFAULT 0',
  Wallets:'user_id BIGINT PRIMARY KEY REFERENCES "Users"(id), purchased BIGINT DEFAULT 0, free BIGINT DEFAULT 0, granted BIGINT DEFAULT 0, earn_pending BIGINT DEFAULT 0, earn_approved BIGINT DEFAULT 0, earn_held BIGINT DEFAULT 0, earn_paid BIGINT DEFAULT 0',
  WalletTransactions:'id TEXT PRIMARY KEY, user_id BIGINT REFERENCES "Users"(id), kind TEXT, coins_delta BIGINT, diamonds_delta BIGINT, earn_delta BIGINT, ref TEXT, idempotency_key TEXT UNIQUE, prev_hash TEXT, hash TEXT, created_at TIMESTAMPTZ DEFAULT now()',
  CoinPackages:'id TEXT PRIMARY KEY, title TEXT, price_halalas BIGINT, coins BIGINT, bonus_coins BIGINT DEFAULT 0, active BOOLEAN DEFAULT true, offer_from TIMESTAMPTZ, offer_to TIMESTAMPTZ',
  PaymentOrders:'id TEXT PRIMARY KEY, user_id BIGINT REFERENCES "Users"(id), package_id TEXT REFERENCES "CoinPackages"(id), amount_halalas BIGINT, status TEXT, payment_id TEXT UNIQUE, created_at TIMESTAMPTZ DEFAULT now()',
  Gifts:'id TEXT PRIMARY KEY, title TEXT, icon TEXT, cost BIGINT, category TEXT, min_level INT DEFAULT 0, effect TEXT, enabled BOOLEAN DEFAULT true',
  GiftTransactions:'id TEXT PRIMARY KEY, from_id BIGINT REFERENCES "Users"(id), to_id BIGINT REFERENCES "Users"(id), gift_id TEXT REFERENCES "Gifts"(id), cost BIGINT, earn_base BIGINT, status TEXT, created_at TIMESTAMPTZ DEFAULT now()',
  Earnings:'id TEXT PRIMARY KEY, user_id BIGINT REFERENCES "Users"(id), from_id BIGINT REFERENCES "Users"(id), gift_tx_id TEXT REFERENCES "GiftTransactions"(id), value BIGINT, earn BIGINT, commission BIGINT, status TEXT, created_at TIMESTAMPTZ DEFAULT now()',
  Withdrawals:'id TEXT PRIMARY KEY, user_id BIGINT REFERENCES "Users"(id), amount_coins BIGINT, amount_usd NUMERIC, method TEXT, beneficiary TEXT, account_ref_enc TEXT, status TEXT, transfer_ref TEXT, created_at TIMESTAMPTZ DEFAULT now()',
  Rooms:'id TEXT PRIMARY KEY, owner_id BIGINT REFERENCES "Users"(id), name TEXT, seats_count INT DEFAULT 12, family_id TEXT, created_at TIMESTAMPTZ DEFAULT now()',
  RoomSeats:'room_id TEXT REFERENCES "Rooms"(id), seat_index INT, user_id BIGINT REFERENCES "Users"(id), locked BOOLEAN DEFAULT false, PRIMARY KEY(room_id,seat_index)',
  RoomMembers:'room_id TEXT REFERENCES "Rooms"(id), user_id BIGINT REFERENCES "Users"(id), joined_at TIMESTAMPTZ DEFAULT now(), PRIMARY KEY(room_id,user_id)',
  RoomModerators:'room_id TEXT REFERENCES "Rooms"(id), user_id BIGINT REFERENCES "Users"(id), perms JSONB DEFAULT \'{}\', PRIMARY KEY(room_id,user_id)',
  Messages:'id TEXT PRIMARY KEY, from_id BIGINT REFERENCES "Users"(id), to_id BIGINT REFERENCES "Users"(id), room_id TEXT, body TEXT, created_at TIMESTAMPTZ DEFAULT now()',
  Notifications:'id TEXT PRIMARY KEY, user_id BIGINT REFERENCES "Users"(id), type TEXT, text TEXT, read BOOLEAN DEFAULT false, created_at TIMESTAMPTZ DEFAULT now()',
  UserLevels:'user_id BIGINT PRIMARY KEY REFERENCES "Users"(id), xp BIGINT DEFAULT 0, level INT DEFAULT 1',
  Families:'id TEXT PRIMARY KEY, name TEXT, leader_id BIGINT REFERENCES "Users"(id), points BIGINT DEFAULT 0, created_at TIMESTAMPTZ DEFAULT now()',
  Tasks:'id TEXT PRIMARY KEY, title TEXT, goal INT, reward_coins BIGINT, reward_xp BIGINT, enabled BOOLEAN DEFAULT true',
  AdminRoles:'user_id BIGINT PRIMARY KEY REFERENCES "Users"(id), perms JSONB DEFAULT \'[]\'',
  AuditLogs:'id TEXT PRIMARY KEY, actor_id BIGINT REFERENCES "Users"(id), action TEXT, detail TEXT, created_at TIMESTAMPTZ DEFAULT now()'};
 const sql=tables.map(t=>'CREATE TABLE IF NOT EXISTS "'+t+'" ('+(cols441[t]||'id TEXT PRIMARY KEY')+');').join('\n')
  +'\nCREATE INDEX IF NOT EXISTS idx_wallet_tx_user ON "WalletTransactions"(user_id,created_at);'
  +'\nCREATE INDEX IF NOT EXISTS idx_earnings_user_status ON "Earnings"(user_id,status);'
  +'\nCREATE INDEX IF NOT EXISTS idx_withdrawals_status ON "Withdrawals"(status,created_at);'+'\n'+tables.map(t=>'ALTER TABLE "'+t+'" ENABLE ROW LEVEL SECURITY; ALTER TABLE "'+t+'" FORCE ROW LEVEL SECURITY; REVOKE ALL ON "'+t+'" FROM anon, authenticated;').join('\n');
 r.json({tables,sql,note:'مخطط جاهز للترحيل؛ التخزين الحالي ما زال مستند JSON واحدًا في Supabase حتى يتم الترحيل فعليًا.'});});

/* 4.50.0: افتح المنفذ فورًا (Render يفحص المنفذ) وحمّل Supabase بالخلفية؛ بوابة /api أعلاه تمنع خدمة بيانات فارغة أثناء التحميل */

/* ===== 4.55.0: comprehensive security layer (spec sections 4-14) =====
   Roles: owner(firstAdmin) > admin/staff(perms) > room manager/mod(host,
   owner-granted perms) > user > guest. All checks server-side (existing
   auth/admin/ownerOnly/canPerm432); this layer adds monitoring/report,
   session cap, follow rate, periodic integrity check, data sanitisation. */
const _followHits454=new Map();
function followRate454(uid){const now=Date.now();const a=(_followHits454.get(uid)||[]).filter(t=>now-t<60000);
 if(a.length>=30)return false;a.push(now);_followHits454.set(uid,a);
 if(_followHits454.size>5000)for(const k of _followHits454.keys()){if(_followHits454.size<=4000)break;_followHits454.delete(k);}return true;}
function capSessions454(uid,keepHash){try{const mine=Object.entries(db.sessionMeta||{})
  .filter(([t,m])=>m.userId===uid&&db.sessions[t]===uid).sort((a,b)=>(b[1].at||0)-(a[1].at||0));
 const MAX=10;if(mine.length<=MAX)return 0;let n=0;
 for(const[t]of mine.slice(MAX)){if(t===keepHash)continue;if(typeof tombstone477==='function')tombstone477(t,uid,'cap',null);delete db.sessions[t];delete db.sessionMeta[t];n++;} /* 4.86 */
 if(n&&typeof disconnectSessions417==='function')disconnectSessions417(uid,keepHash);
 if(n)secLog417('sessions-capped',uid,uid,'أُنهيت '+n+' جلسة قديمة (سقف '+MAX+' جلسات للحساب)',null,'warn');
 return n;}catch(e){return 0;}}
function sanitizeUsers454(){try{let changed=0;
 for(const u of db.users||[]){
  if(u.avatar&&!(typeof validImg==='function'&&validImg(u.avatar)&&u.avatar.length<900000)){u.avatar='';changed++;}
  if(u.cover&&!(typeof validImg==='function'&&validImg(u.cover))){u.cover='';changed++;}
  if(u.color&&typeof COLORS!=='undefined'&&!COLORS.includes(u.color)){u.color=COLORS[0];changed++;}
  if(u.name&&u.name!==clean(u.name,30)){u.name=clean(u.name,30);changed++;}}
 if(changed){secLog417('data-sanitized',null,null,'تنظيف بيانات مستخدمين غير صالحة: '+changed+' حقل',null,'warn');save();}
 return changed;}catch(e){return 0;}}
function secIntegrity454(){try{const chainOk=typeof secChainOk417==='function'?secChainOk417():null;
 const bad=(db.users||[]).filter(u=>!Number.isInteger(u.coins||0)||(u.coins||0)<0||!Number.isInteger(u.diamonds||0)||(u.diamonds||0)<0).length;
 const dupOps=(()=>{const seen=new Set();let d=0;for(const x of db.balanceLog||[]){if(x.id&&seen.has(x.id))d++;seen.add(x.id);}return d;})();
 db.secCheck454={at:Date.now(),chainOk,badBalances:bad,duplicateOpIds:dupOps,users:(db.users||[]).length};
 if(chainOk===false||bad||dupOps)secLog417('integrity-alert',null,null,
  'فحص سلامة: سلسلة '+(chainOk?'سليمة':'مكسورة ⚠️')+' • أرصدة فاسدة '+bad+' • عمليات مكررة '+dupOps,null,'high');
 save();return db.secCheck454;}catch(e){return null;}}
setTimeout(()=>{sanitizeUsers454();secIntegrity454();},8000).unref?.();
setInterval(()=>{sanitizeUsers454();secIntegrity454();},6*3600000).unref?.();
function envWarnings480(){ /* 4.80: تحذير مالك عند غياب مفاتيح البيئة — أسماء وحالات فقط، لا قيم أبدًا، ولا تفعيل لأي مفتاح */
 const dbk=(process.env.DB_ENC_KEY||'').trim(),fin=(process.env.FIN_ENC_KEY||'').trim(),totp=(process.env.TOTP_ENC_KEY||'').trim(),turn=(process.env.TURN_SECRET||'').trim();
 const ownRaw=String(process.env.APP_OWNER_USERNAME||process.env.OWNER_USERNAME||'').trim(),own=ownerEnv476();
 const ownUser=own?(db.users||[]).find(u=>u.username===own):null;
 return [
  {key:'DB_ENC_REQUIRED',ok:!DB_ENC_REQUIRED488||dbk.length>=16,text:DB_ENC_REQUIRED488?(dbk.length>=16?'مفعّل والمفتاح مضبوط — التشفير إلزامي ✅':'مفعّل والمفتاح غائب/قصير — الخادم يرفض الإقلاع 🔴'):'غير مفعّل — التشفير اختياري؛ فعّله DB_ENC_REQUIRED=1 بعد ضبط المفتاح وحفظه بأمان'},
  {key:'DB_CAS484',ok:true,text:process.env.DB_CAS484==='1'?'مفعّل — حفظ مشروط بالمراجعة ويعمل مع التشفير (غلاف v2) ✅':'غير مفعّل — آخر كاتب يفوز عند تعدد النسخ ⚠️ فعّله DB_CAS484=1 بعد التحقق'},
  {key:'DB_ENC_KEY',ok:dbk.length>=16,text:dbk.length>=16?'مضبوط — القاعدة مشفرة عند التخزين ✅':dbk?'قصير (أقل من 16) — التشفير متوقف ⚠️ اضبطه 16+ حرفًا في Render Environment':'غير مضبوط — القاعدة JSON صريح ⚠️ اضبطه في Render Environment واحفظه بأمان أولًا: فقدانه بعد التفعيل يعني فقدان البيانات'},
  {key:'FIN_ENC_KEY',ok:!!fin,text:fin?'مضبوط ✅':'غير مضبوط ⚠️ تشفير المالية يقع على بديل/مفتاح داخل القاعدة — اضبطه في Render Environment'},
  {key:'TOTP_ENC_KEY',ok:!!totp,text:totp?'مضبوط ✅':'غير مضبوط ⚠️ سر التحقق بخطوتين يقع على مفتاح بديل — اضبطه في Render Environment'},
  {key:'TURN_SECRET',ok:!!turn,text:turn?'مضبوط — بيانات TURN مؤقتة ✅':(process.env.TURN_URLS?'غير مضبوط ⚠️ بيانات TURN ثابتة مشتركة — اضبطه لبيانات مؤقتة بساعة':'غير مضبوط ولا TURN_URLS ⚠️ الصوت بلا TURN عبر الشبكات المختلفة')},
  {key:'APP_OWNER_USERNAME',ok:!!(own&&ownUser),text:own&&ownUser?'مضبوط ويطابق حساب المالك ✅':own?'مضبوط لكن لا يطابق حسابًا موجودًا بعد ⚠️ المالك المخزّن يبقى كما هو':ownRaw?'مضبوط بصيغة غير صالحة ⚠️ اسم مستخدم إنجليزي 3-30':'غير مضبوط ⚠️ المالك المخزّن الحالي يبقى، ويُنصح بضبطه على اسم حسابك في Render Environment'}];}
app.get('/api/owner/security-report454',auth,ownerOnly,(q,r)=>{
 const log=db.securityLog||[],day=Date.now()-86400000;
 const sess=Object.entries(db.sessionMeta||{}).filter(([t,m])=>db.sessions[t]===m.userId);
 const devices=new Set(sess.map(([,m])=>(m.ua||'')+'|'+(m.ip||'')));
 const permChanges=[...(db.securityLog||[]).filter(e=>e.type==='perm-change').map(e=>({action:'perm-change',detail:e.detail,at:e.at,actorId:e.actorId,targetId:e.targetId})),...(db.adminLog||[]).filter(e=>/staff|set-admin|mod|perm|verify|suspend|delete-user/i.test(e.action||''))].sort((a,b)=>(b.at||0)-(a.at||0)).slice(0,50); /* 4.70 (128) */
 const denied=log.filter(e=>/forbidden|stepup-fail|csrf|room-pass-fail|login-fail|login-lockout/.test(e.type)).slice(0,50);
 const adminIds=new Set(db.users.filter(u=>u.isAdmin).map(u=>u.id));
 const adminLogins=log.filter(e=>e.type==='login-ok'&&adminIds.has(e.actorId)).slice(0,30);
 const largeOps=(db.balanceLog||[]).filter(x=>(x.at||0)>day&&Math.abs(x.coinsDelta||0)>=10000).slice(0,30);
 r.json({version:APP_VERSION,at:Date.now(),envWarnings480:envWarnings480(),
  roles:{owner:1,admins:adminIds.size,
   staff:Object.keys(db.staffRoles||{}).length,
   staffPerms:Object.keys(db.staffPerms439||{}).length,
   roomMods:rooms.reduce((a,x)=>a+Object.keys(x.mods||{}).length,0),
   users:db.users.length,
   matrix:['مالك التطبيق: كل الصلاحيات','المدير العام/مشرف الإدارة: ضمن مصفوفة المالك بلا مال/أدوار','مالك الغرفة: كل صلاحيات غرفته وقراره نهائي','مدير/مشرف الغرفة: ضمن منح صاحب الغرفة','المضيف: مايك ومقاعد فقط','المستخدم العادي: استخدام عادي بلا أوامر إدارة','الضيف: مشاهدة وشات محدود بلا مايك'] /* 4.70 (121-124) */},
  sessions:{active:sess.length,devices:devices.size,online:new Set([...io.sockets.sockets.values()].map(x=>x.data.userId).filter(Boolean)).size,capPerUser:10},
  failedLogins24h:log.filter(e=>/login-fail|login-2fa-fail/.test(e.type)&&e.at>day).length,
  permissionChanges:permChanges,deniedAttempts:denied,adminLogins,
  securityErrors:log.filter(e=>e.severity==='high').slice(0,30),
  abnormalFinancial:largeOps,
  server:{uptimeSec:Math.floor(process.uptime()),memoryMB:Math.round(process.memoryUsage().rss/1048576),
   dbBytes:JSON.stringify(db).length,supabase:SUPA_ON?(supaLoaded?'متصل':'تعذر التحميل'):'غير مفعّل',
   turn:process.env.TURN_SECRET?'بيانات مؤقتة ساعة ✅':(process.env.TURN_URLS?'ثابتة — اضبط TURN_SECRET لبيانات مؤقتة ⚠️':'غير مضبوط'),
   finKey:process.env.FIN_ENC_KEY?'من البيئة ✅':'يُشتق/يُخزّن محليًا — اضبط FIN_ENC_KEY في البيئة ⚠️',dbEnc:_dbEncOn465?'القاعدة مشفرة عند التخزين بمفتاح بيئة ✅':'القاعدة غير مشفرة كاملة — اضبط DB_ENC_KEY (16+ حرف) في بيئة Render لتشفيرها ⚠️',webhookSecret:process.env.MOYASAR_WEBHOOK_SECRET?'مضبوط ✅':'غير مضبوط — الويبهوك مغلق حتى ضبط MOYASAR_WEBHOOK_SECRET ⚠️',
   totpKey:process.env.TOTP_ENC_KEY?'من البيئة ✅':'مشتق — اضبط TOTP_ENC_KEY في البيئة ⚠️'},
  integrity:db.secCheck454||null,chain:typeof secChainInfo418==='function'?secChainInfo418():null,
  backup:{encryptedOnly:true,lastBackupAt:(log.find(e=>/backup/.test(e.type))||{}).at||null,
   note:'نسخة مشفرة يدوية من مركز الأمان؛ النسخ التلقائي الخارجي يحتاج تخزينًا منفصلًا'},
  findings:[
   {sev:'عالية/بنيوية',text:'توكن جلسة طويل في localStorage + CSP unsafe-inline (الواجهة أحادية الملف) — خفّف بسقف جلسات وخمول 14 يوم وخطوة تأكيد للحساس'},
   {sev:'عالية/بنيوية',text:'رسائل خاصة نصية في JSON واحد بلا تشفير طرف-لطرف'},
   {sev:'متوسطة',text:'لا CAPTCHA/تحقق بريد عند التسجيل (حد 10/ساعة/IP فقط)'},
   {sev:'متوسطة',text:'قاعدة JSON واحدة في Supabase لا جداول علائقية بمعاملات ذرية'},
   {sev:'منخفضة',text:'اسم العرض غير فريد (المعرّف فريد)'}],
  external:['جداول علائقية حقيقية + ترحيل','تشفير طرف-لطرف للرسائل','CAPTCHA وتحقق بريد/SMS','نسخ احتياطية تلقائية بتخزين منفصل','بوابة دفع مفعّلة ومطابقة مزود','TURN ببيانات مؤقتة (يحتاج TURN_SECRET)','مفاتيح FIN_ENC_KEY/TOTP_ENC_KEY في بيئة Render'],
  finalReport473:{ /* 4.73 (151-159): التقرير الختامي لأمر الأمان والخصوصية — بلا ادعاء حماية كاملة */
   points:'159 بندًا في دفعات عشرية (1-159)، آخرها اختبارات الأمان والتقرير الختامي',
   existed:['كلمات سر وجلسات مجزأة، /data.json مغلق (404)','TOTP ورموز استعادة ومركز خصوصية ومركز أمان بسجل سلسلة','نسخة احتياطية مشفرة ومفاتيح إيقاف وstep-up للعمليات الحساسة','صلاحيات غرف دقيقة وكاميرا بموافقة صاحبها ونظام مالي بسجل'],
   added:['حساب: scrypt قوي وقفل تصاعدي وتدوير جلسة عند تغيير كلمة السر','خصوصية: خاص/مجموعات/ملفات/غرف خاصة لا تتسرب لغير أصحابها ولا للمدير العادي','غرف/مايك/كاميرا: لا تشغيل تلقائي، مؤشر بث، كاميرا تقف بالخلفية','محفظة/دفع: idempotency ومنع تكرار شحن وويبهوك بسر إلزامي وبلا ثقة بالجسم','قاعدة/خادم: CSP ضيقة وRLS وتشفير قاعدة اختياري بمفتاح بيئة وfail-closed','إشعارات/بلاغات/سبام: معاينة مخفية وحدود معدل على الحساب وروابط جديدة محظورة','أدوار: مصفوفة مالك/مدير/مشرف/مضيف ومفوَّض لا يتجاوز مفوِّضه','سجلات: سلسلة HMAC بمرساة وكشف عبث وتجهيل بعد الحذف','اختبارات هجوم: جلسة مزورة وIDOR وتصعيد وXSS وCSRF وحقن ورفع خبيث وتلاعب مالي'],
   files:['server.js','index.html','package.json (لا يُرفع)','test/sec458-sec473.test.js','supabase-setup.sql'],
   tests:'كل ملفات sec والحزمة الكاملة خضراء في آخر تشغيل معزول (العدد الفعلي في تقرير التسليم)',
   remaining:['لا تشفير طرف-لطرف للرسائل الخاصة','توكن في localStorage + CSP unsafe-inline (واجهة ملف واحد)','قاعدة JSON واحدة بلا معاملات ذرية/جداول علائقية','لا CAPTCHA ولا تحقق بريد/SMS ولا Push فعلي ولا WebAuthn','الدفع الحقيقي غير مفعّل (حساب تاجر)','صوت/كاميرا باتجاهين على جهازين حقيقيين لم يؤكدهما المالك بعد'],
   hosting:['SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY (موجودة)','DB_ENC_KEY وFIN_ENC_KEY وTOTP_ENC_KEY وTURN_SECRET في Render Environment','MOYASAR_WEBHOOK_SECRET عند تفعيل الدفع','تخزين خارجي منفصل للنسخ الاحتياطية المشفرة'],
   disclaimer:'هذا تقرير ما فُحص واختُبر، لا ادعاء أن التطبيق خالٍ من الثغرات.'}});});

/* ===== 4.55.0: مراجعة الحماية — نسخ دورية مشفرة + فحص استعادة + معالج أخير ===== */
function autoBackup455(){try{
 const _bk466=Object.assign({},db);delete _bk466.secBackups455;delete _bk466.sessions;delete _bk466.sessionMeta;delete _bk466.finEncKey440;delete _bk466.pushTokens467;const plain=JSON.stringify(_bk466);if(plain.length>8000000){try{secLog417('auto-backup-skip',null,null,'النسخة الدورية أكبر من 8MB — استخدم النسخة اليدوية المشفرة وخزّنها خارجيًا',null,'high');}catch(e){}return false;}
 const _bkKey467=process.env.FIN_ENC_KEY||process.env.DB_ENC_KEY||'';if(_bkKey467.length<16){try{secLog417('auto-backup-skip',null,null,'لا نسخة دورية: اضبط FIN_ENC_KEY أو DB_ENC_KEY في بيئة Render (المفتاح لا يسكن القاعدة)',null,'high');}catch(e){}return false;}const key=crypto.createHash('sha256').update(_bkKey467).digest(); /* 4.67 */
 const iv=crypto.randomBytes(12),cip=crypto.createCipheriv('aes-256-gcm',key,iv);
 const enc=Buffer.concat([cip.update(plain,'utf8'),cip.final()]);const tag=cip.getAuthTag();
 const dec=crypto.createDecipheriv('aes-256-gcm',key,iv);dec.setAuthTag(tag);
 const back=Buffer.concat([dec.update(enc),dec.final()]).toString('utf8');
 const ok=back===plain&&!!JSON.parse(back).users;
 db.secBackups455=db.secBackups455||[];
 db.secBackups455.unshift({at:Date.now(),bytes:plain.length,encBytes:enc.length,iv:iv.toString('base64'),tag:tag.toString('base64'),data:enc.toString('base64'),restoreChecked:ok});
 db.secBackups455=db.secBackups455.slice(0,3);
 if(typeof secLog417==='function')secLog417('auto-backup',null,null,'نسخة احتياطية مشفرة دورية + فحص استعادة: '+(ok?'سليم ✅':'فشل ⚠️'),null,ok?'info':'high');
 save();return ok;}catch(e){try{secLog417('auto-backup-fail',null,null,'فشلت النسخة الدورية: '+e.message,null,'high');}catch(_){}return false;}}
setTimeout(()=>{try{const _tot466=(db.secBackups455||[]).reduce((a,b)=>a+String(b.data||'').length,0);if(_tot466>3000000){db.secBackups455=[];save();try{secLog417('auto-backup-prune',null,null,'حُذفت نسخ دورية منتفخة داخل القاعدة ('+Math.round(_tot466/1048576)+'MB) لحماية القاعدة',null,'high');}catch(e){}}}catch(e){}},15000).unref?.();
setTimeout(()=>{try{const last=(db.secBackups455||[])[0];if(!last||Date.now()-last.at>86400000)autoBackup455();}catch(e){}},20000).unref?.();
setInterval(()=>autoBackup455(),86400000).unref?.();

/* ===== 4.67.0: نقاط 91-100 — رموز أجهزة الإشعار: ملكية + إلغاء مع الجلسة =====
   لا خدمة Push خارجية مفعّلة بعد (لا VAPID/مرسِل)؛ السجل هنا يربط أي رمز جهاز
   بحسابه وجلسته فقط، ويُخزَّن مجزّأً، ويموت تلقائيًا بموت الجلسة (خروج/حذف/إيقاف).
   رمز مربوط بحساب آخر لا يُسرق بإعادة تسجيله. */
function pushTokHash467(ep){return crypto.createHash('sha256').update(String(ep||'')).digest('hex');}
function prunePushTokens467(){db.pushTokens467=(db.pushTokens467&&typeof db.pushTokens467==='object')?db.pushTokens467:{};
 for(const k of Object.keys(db.pushTokens467)){const t=db.pushTokens467[k];
  if(!t||!db.sessions[t.sessionHash]||db.sessions[t.sessionHash]!==t.userId)delete db.pushTokens467[k];}}
app.post('/api/notif-device',auth,(q,r)=>{
 const ep=String((q.body&&q.body.endpoint)||'');
 if(ep.length<20||ep.length>2000||!/^https:\/\//.test(ep))return r.status(400).json({error:'رمز جهاز غير صالح'});
 prunePushTokens467();const h=pushTokHash467(ep),ex=db.pushTokens467[h];
 if(ex&&ex.userId!==q.user.id)return r.status(409).json({error:'هذا الجهاز مربوط بحساب آخر — سجل خروجك منه أول'});
 const mine=Object.values(db.pushTokens467).filter(t=>t.userId===q.user.id);
 if(!ex&&mine.length>=10)return r.status(400).json({error:'وصلت حد الأجهزة (10) — احذف جهازًا قديمًا'});
 db.pushTokens467[h]={userId:q.user.id,sessionHash:tokHash(q.token),at:Date.now()};
 save();r.json({ok:true,devices:Object.values(db.pushTokens467).filter(t=>t.userId===q.user.id).length,pushService:false});});
app.post('/api/notif-device/remove',auth,(q,r)=>{
 const ep=String((q.body&&q.body.endpoint)||'');prunePushTokens467();
 if(ep){const h=pushTokHash467(ep),ex=db.pushTokens467[h];
  if(ex&&ex.userId!==q.user.id)return r.status(403).json({error:'هذا الجهاز مو لك'});
  delete db.pushTokens467[h];}
 else for(const k of Object.keys(db.pushTokens467))if(db.pushTokens467[k].sessionHash===tokHash(q.token))delete db.pushTokens467[k];
 save();r.json({ok:true});});
app.get('/api/notif-device',auth,(q,r)=>{prunePushTokens467();
 r.json({devices:Object.values(db.pushTokens467).filter(t=>t.userId===q.user.id).map(t=>({at:t.at,thisDevice:t.sessionHash===tokHash(q.token)})),pushService:false});});

app.get('/api/owner/auto-backup-check',auth,ownerOnly,(q,r)=>{ /* 4.67: فحص استعادة فعلي للنسخة الدورية */
 const b=(db.secBackups455||[])[0];
 if(!b)return r.json({ok:false,note:'لا نسخة دورية بعد — تحتاج FIN_ENC_KEY أو DB_ENC_KEY في البيئة'});
 const k=process.env.FIN_ENC_KEY||process.env.DB_ENC_KEY||'';
 if(k.length<16)return r.json({ok:false,at:b.at,note:'مفتاح البيئة غير مضبوط — ما تنفك النسخة'});
 try{const key=crypto.createHash('sha256').update(k).digest();
  const d=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(b.iv,'base64'));d.setAuthTag(Buffer.from(b.tag,'base64'));
  const plain=Buffer.concat([d.update(Buffer.from(b.data,'base64')),d.final()]).toString('utf8');
  const j=JSON.parse(plain);
  r.json({ok:Array.isArray(j.users)&&j.users.length>0,at:b.at,bytes:b.bytes,users:(j.users||[]).length,note:'النسخة الدورية تنفك وسليمة — لكنها داخل نفس القاعدة؛ نزّل نسخة مشفرة وخزّنها خارجيًا'});
 }catch(e){r.json({ok:false,at:b.at,note:'تعذر فك النسخة الدورية — المفتاح تغيّر أو النسخة تالفة'});}});

app.post('/api/owner/auto-backup-now488',auth,ownerOnly,(q,r)=>{ /* 4.88 (10): تشغيل النسخة الدورية الآن وفحصها */
 if(!stepUpOk417(q))return r.status(403).json({error:'تأكيد حساس مطلوب',needStepUp:true});
 const ok=autoBackup455();
 const b=(db.secBackups455||[])[0];
 r.status(ok?200:400).json({ok:!!ok,at:b?b.at:null,restoreChecked:!!(b&&b.restoreChecked),
  note:ok?'نسخة دورية مشفرة أُنشئت وفُحص فكها — داخل نفس القاعدة':'تعذرت النسخة الدورية — غالبًا مفتاح بيئة غائب (FIN_ENC_KEY/DB_ENC_KEY)'});});
/* ===== 4.82.0 الدفعة الثانية: أرشفة الدفتر + أرباح المضيف لكل غرفة ===== */
function ledgerArchive481(){
 if(!db.ledgerArchive481||typeof db.ledgerArchive481!=='object')
  db.ledgerArchive481={v:1,count:0,fromAt:null,toAt:null,boundaryHash:null,byUser:{},idHashes:{},dupOps:0,inconsistent:0,lastAt:0};
 const a=db.ledgerArchive481;
 if(!a.byUser||typeof a.byUser!=='object')a.byUser={};
 if(!a.idHashes||typeof a.idHashes!=='object')a.idHashes={};
 return a;}
function ledgerIdHash481(id){return crypto.createHash('sha256').update(String(id)).digest('hex').slice(0,16);}
function ledgerEntryHash481(e,prev){return crypto.createHash('sha256').update([prev,e.id,e.userId,e.kind,e.coinsDelta||0,e.diamondsDelta||0,e.earnDelta||0,e.amount||0,e.title||'',e.by||'',e.reason||'',e.ref||'',e.otherName||'',e.at].join('|')).digest('hex');}
/* 4.81 (9): أرشفة أقدم القيود خارج وثيقة الحالة النشطة: تبقى مجاميع
   لكل مستخدم + مرساة سلسلة hash + بصمات المعرفات، فالتسوية لا تتغير
   ولا تُمحى عملية مالية من الحساب. الأرشيف داخل نفس قاعدة JSON حاليًا
   (لا ترحيل قاعدة في هذه الدفعة) لكنه خارج balanceLog النشط الذي
   يُقرأ في كل عملية، فيخف حجم القراءة/الكتابة اليومية. */
let _arcBusy481=false;
async function ledgerSegmentWrite481(seg){
 if(SUPA_ON&&(!Number.isInteger(seg.rowId)||seg.rowId<1000001||seg.rowId>2000000))throw new Error('archive row id invalid'); /* 4.81: معرف صف داخلي صحيح فقط، لا مدخل مستخدم */
 const payload=dbEnc465(seg);
 if(SUPA_ON){
  const res=await supaFetch(SUPA_URL+'/rest/v1/app_state',{method:'POST',
   headers:supaHeaders({Prefer:'resolution=merge-duplicates,return=minimal'}),
   body:JSON.stringify([{id:seg.rowId,data:payload}])});
  if(!res.ok)throw new Error('archive row HTTP '+res.status);
  const back=await supaFetch(SUPA_URL+'/rest/v1/app_state?id=eq.'+seg.rowId+'&select=data',{headers:supaHeaders()});
  if(!back.ok)throw new Error('archive readback HTTP '+back.status);
  const rows=await back.json();const got=dbDec465(rows&&rows[0]&&rows[0].data);
  if(!got||got.segmentId!==seg.segmentId||got.count!==seg.count||got.segmentHash!==seg.segmentHash)
   throw new Error('archive readback mismatch');
  return{rowId:seg.rowId};}
 const file=path.join(path.dirname(DBF),'ledger-archive-'+seg.segmentId+'.json');
 const tmp=file+'.tmp';fs.writeFileSync(tmp,JSON.stringify(payload),{mode:0o600});fs.renameSync(tmp,file);
 try{fs.chmodSync(file,0o600);}catch(e){}
 const got=dbDec465(JSON.parse(fs.readFileSync(file,'utf8')));
 if(!got||got.segmentId!==seg.segmentId||got.count!==seg.count||got.segmentHash!==seg.segmentHash)
  throw new Error('archive file readback mismatch');
 return{file:path.basename(file)};}
async function ledgerSegmentRead481(meta){
 if(SUPA_ON&&Number.isInteger(meta.rowId)&&meta.rowId>=1000001&&meta.rowId<=2000000){
  const res=await supaFetch(SUPA_URL+'/rest/v1/app_state?id=eq.'+meta.rowId+'&select=data',{headers:supaHeaders()});
  if(!res.ok)throw new Error('archive read HTTP '+res.status);
  const rows=await res.json();return dbDec465(rows&&rows[0]&&rows[0].data);}
 const file=path.join(path.dirname(DBF),'ledger-archive-'+meta.segmentId+'.json');
 return dbDec465(JSON.parse(fs.readFileSync(file,'utf8')));}
/* 4.81 (9): قطعة أرشيف خارج وثيقة الحالة (صف app_state إضافي في
   Supabase بلا أي تغيير مخطط، أو ملف محلي ذري بلا Supabase) تُكتب
   وتُقرأ راجعًا ويُتحقق من بصمتها قبل قصّ أي قيد من السجل النشط.
   داخل الوثيقة تبقى مرساة فقط: تجميعات لكل مستخدم + بصمات معرفات
   + قائمة القطع + مرساة سلسلة hash، فالتسوية وإجماليات المحفظة
   لا تتغير قبل الأرشفة وبعدها. */
async function archiveLedger481(keep,actorId){
 keep=Math.max(100,Math.min(20000,Math.floor(+keep||3000)));
 const log=db.balanceLog||[];if(log.length<=keep)return{archived:0,kept:log.length};
 if(_arcBusy481)return{archived:0,kept:log.length,busy:true};
 _arcBusy481=true;
 try{
 const old=log.slice(keep);
 for(let i=old.length-1;i>=0;i--){const e=old[i];
  if(e.hash439&&ledgerEntryHash481(e,e.prevHash439||'genesis')!==e.hash439){
   if(typeof secLog417==='function')secLog417('ledger-archive-abort',actorId||null,null,'أُوقفت أرشفة الدفتر: سلسلة hash غير سليمة عند قيد قديم',null,'high');
   return{archived:0,kept:log.length,aborted:true};}}
 const a=ledgerArchive481();a.segments=Array.isArray(a.segments)?a.segments:[];
 const headHash=old[0].hash439||'nohash';
 const segmentHash=crypto.createHash('sha256').update(JSON.stringify(old)).digest('hex');
 const segmentId=crypto.createHash('sha256').update(headHash+'|'+old.length+'|'+(old[old.length-1].at||0)).digest('hex').slice(0,24);
 if(a.segments.some(x=>x.segmentId===segmentId))return{archived:0,kept:log.length,duplicate:true};
 const seg={v:1,kind:'ledger-archive481',segmentId,count:old.length,
  fromAt:Math.min(...old.map(e=>e.at||0)),toAt:Math.max(...old.map(e=>e.at||0)),
  headHash,segmentHash,entries:old,at:Date.now()};
 if(SUPA_ON)seg.rowId=1000000+a.segments.length+1;
 let where;
 try{where=await ledgerSegmentWrite481(seg);}
 catch(e){
  if(typeof secLog417==='function')secLog417('ledger-archive-fail',actorId||null,null,'فشلت كتابة قطعة أرشيف الدفتر — لم يُقصّ أي قيد',null,'high');
  return{archived:0,kept:log.length,failed:true,error:String(e&&e.message||e).slice(0,120)};}
 /* تأكدت القطعة خارجيًا — الآن فقط التجميعات والقصّ */
 for(const e of old){
  const d=ledgerDelta418(e);
  const u=a.byUser[e.userId]=a.byUser[e.userId]||{coins:0,diamonds:0,earn:0,entries:0,
   totals:{coinsEarned:0,coinsSpent:0,diamondsEarned:0,diamondsSpent:0,refundedCoins:0,refundedDiamonds:0,purchaseCoins:0,purchaseDiamonds:0}};
  if(!u.totals)u.totals={coinsEarned:0,coinsSpent:0,diamondsEarned:0,diamondsSpent:0,refundedCoins:0,refundedDiamonds:0,purchaseCoins:0,purchaseDiamonds:0};
  if(d){u.coins+=d.coins;u.diamonds+=d.diamonds;}else a.inconsistent=(a.inconsistent||0)+1;
  const dl=walletDelta(e);
  if(e.kind==='refund'){u.totals.refundedCoins+=-dl.coins;u.totals.refundedDiamonds+=-dl.diamonds;}
  else if(e.kind==='purchase'){u.totals.purchaseCoins+=dl.coins;u.totals.purchaseDiamonds+=dl.diamonds;
   u.totals.coinsEarned+=dl.coins;u.totals.diamondsEarned+=dl.diamonds;}
  else if(e.kind!=='convert'){if(dl.coins>0)u.totals.coinsEarned+=dl.coins;else u.totals.coinsSpent+=-dl.coins;
   if(dl.diamonds>0)u.totals.diamondsEarned+=dl.diamonds;else u.totals.diamondsSpent+=-dl.diamonds;}
  u.earn+=(e.earnDelta||0);u.entries++;
  if(e.id){const h=ledgerIdHash481(e.id);if(a.idHashes[h])a.dupOps=(a.dupOps||0)+1;a.idHashes[h]=(a.idHashes[h]||0)+1;}
  if(a.fromAt===null||(e.at||0)<a.fromAt)a.fromAt=e.at||0;
  if(a.toAt===null||(e.at||0)>a.toAt)a.toAt=e.at||0;}
 a.count=(a.count||0)+old.length;
 a.boundaryHash=headHash;a.lastAt=Date.now();
 a.segments.push({segmentId,count:seg.count,fromAt:seg.fromAt,toAt:seg.toAt,headHash,segmentHash,...where});
 db.balanceLog=log.slice(0,keep);
 if(typeof secLog417==='function')secLog417('ledger-archive',actorId||null,null,
  'أُرشف '+old.length+' قيد دفتر لقطعة خارجية (المجموع '+a.count+'، النشط '+db.balanceLog.length+')',null,'warn');
 flushSync(); /* 4.81: مرساة الأرشيف تُحفظ فورًا قبل الرد — قتل الخادم لا يفقدها */
 return{archived:old.length,kept:db.balanceLog.length,totalArchived:a.count,segmentId};
 }finally{_arcBusy481=false;}}
function ledgerArchivePub481(){const a=db.ledgerArchive481;
 if(!a||!a.count)return{count:0,kept:(db.balanceLog||[]).length};
 return{count:a.count,kept:(db.balanceLog||[]).length,fromAt:a.fromAt,toAt:a.toAt,lastAt:a.lastAt||0,segments:(a.segments||[]).length,
  boundaryOk:ledgerArchiveVerify481().boundaryOk};}
/* 4.81 (15): تحقق مرساة الأرشيف وسلسلة المحفوظ */
function ledgerArchiveVerify481(){
 const log=db.balanceLog||[];const a=db.ledgerArchive481;
 let chainOk=true;
 for(let i=log.length-1;i>=0;i--){const e=log[i];
  if(e.hash439&&ledgerEntryHash481(e,e.prevHash439||'genesis')!==e.hash439){chainOk=false;break;}}
 const boundaryOk=!a||!a.count||!log.length||log[log.length-1].prevHash439===a.boundaryHash;
 return{chainOk,boundaryOk,kept:log.length,archived:(a&&a.count)||0};}
function ledgerArchiveAnonymize481(did){
 const a=db.ledgerArchive481;if(!a||!a.byUser||!a.byUser[did])return;
 const src=a.byUser[did];const dst=a.byUser[0]=a.byUser[0]||{coins:0,diamonds:0,earn:0,entries:0};
 dst.coins+=src.coins||0;dst.diamonds+=src.diamonds||0;dst.earn+=src.earn||0;dst.entries+=src.entries||0;
 if(src.totals){dst.totals=dst.totals||{};for(const k of Object.keys(src.totals))dst.totals[k]=(dst.totals[k]||0)+src.totals[k];}
 delete a.byUser[did];}
app.post('/api/owner/ledger-archive481',auth,ownerOnly,async(q,r)=>{ /* 4.81 (11): أرشفة يدوية للمالك بتأكيد إضافي */
 if(idem(q,r))return;
 const keep=q.body&&q.body.keep!==undefined?+q.body.keep:3000;
 if(!Number.isInteger(keep)||keep<100||keep>20000)return r.status(400).json({error:'keep عدد صحيح من 100 إلى 20000'});
 const before=(db.balanceLog||[]).length;
 const out=await archiveLedger481(keep,q.user.id);
 if(out.aborted)return r.status(409).json({error:'سلسلة الدفتر غير سليمة — أُوقفت الأرشفة',verify:ledgerArchiveVerify481()});
 logAdmin(q.user,'ledger-archive481','أُرشف '+out.archived+' من '+before);
 save();r.json({ok:true,...out,archive:ledgerArchivePub481(),verify:ledgerArchiveVerify481()});});
app.get('/api/owner/ledger-archive481',auth,ownerOnly,(q,r)=>{
 r.json({ok:true,archive:ledgerArchivePub481(),verify:ledgerArchiveVerify481()});});
setInterval(()=>{try{if((db.balanceLog||[]).length>4000)archiveLedger481(3000,null).catch(()=>{});}catch(e){}},3600000).unref?.(); /* 4.81 (9): دوري كل ساعة */
/* 4.81 (7): أرباح المضيف/المستلم مفصلة لكل غرفة من سجل الأرباح نفسه */
function hostEarnByRoom481(uid){
 const m={};
 for(const e of (db.earnLog438||[])){if(e.userId!==uid)continue;
  const key=e.roomId||'direct';
  const x=m[key]=m[key]||{roomId:e.roomId||'',roomName:e.roomName||((rooms.find(r=>r.id===e.roomId)||{}).name)||(e.roomId?'غرفة محذوفة':'هدية مباشرة'),
   count:0,value:0,earn:0,pending:0,approved:0,paid:0,rejected:0,reversed:0,lastAt:0};
  if(e.roomName)x.roomName=e.roomName;
  x.count++;x.value+=e.value||0;x.earn+=e.earn||0;x.lastAt=Math.max(x.lastAt,e.at||0);
  if(e.status==='pending')x.pending+=e.earn||0;
  else if(e.status==='approved')x.approved+=e.earn||0;
  else if(e.status==='paid')x.paid+=e.earn||0;
  else if(e.status==='rejected')x.rejected+=e.earn||0;
  else if(e.status==='reversed')x.reversed+=e.earn||0;}
 return Object.values(m).sort((a,b)=>b.earn-a.earn||b.lastAt-a.lastAt).slice(0,50);}

/* ===== الدفعة البنيوية: تحضير معزول، لا تفعيل خارجي تلقائي ===== */
/* (3) محوّل ظلّي: وثيقة الحالة -> صفوف جداول، تحقق أعداد/مجاميع/بصمة دون أي كتابة */
function shadowExport484(){
 const arr=k=>Array.isArray(db[k])?db[k]:[];
 const tables={users:arr('users'),rooms:arr('rooms'),wallet_ledger:arr('balanceLog'),
  earnings:arr('earnLog438'),withdrawals:arr('withdrawals438'),orders:arr('orders'),
  gifts_log:arr('gifts'),dms:arr('dms'),reports:arr('reports'),security_log:arr('securityLog')};
 const counts={},idsHash={};
 for(const[k,v]of Object.entries(tables)){counts[k]=v.length;
  idsHash[k]=crypto.createHash('sha256').update(v.map(x=>String(x&&x.id)).join(',')).digest('hex').slice(0,16);}
 const coins=tables.users.reduce((a,u)=>a+(Number(u.coins)||0),0);
 const diamonds=tables.users.reduce((a,u)=>a+(Number(u.diamonds)||0),0);
 const checksum=crypto.createHash('sha256').update(JSON.stringify({counts,idsHash,coins,diamonds})).digest('hex');
 return {phase:'prepared',rev484:db._rev484||0,counts,idsHash,totals:{coins,diamonds},checksum,
  note:'تجربة جافة فقط — لم يُكتب شيء في أي جدول. التفعيل: SQL ثم مراحل لاحقة بقرار المالك.'};}
app.get('/api/owner/migration484/dry-run',auth,ownerOnly,(q,r)=>r.json({ok:true,...shadowExport484(),
 cas:{enabled:CAS484,conflict:supaCasConflict484,rev:_casRev484,dbEncrypted:_dbEncOn465},
 externalBackup:{configured:!!(process.env.BACKUP484_URL||'').trim()},
 sfu:{configured:!!((process.env.LIVEKIT_URL||'').trim()&&(process.env.LIVEKIT_API_KEY||'').trim()&&(process.env.LIVEKIT_API_SECRET||'').trim())}}));
/* (5) نسخة مشفرة إلى وجهة خارجية من البيئة فقط — معطّلة حتى يضبطها المالك */
async function externalBackup484(){
 const url=(process.env.BACKUP484_URL||'').trim();
 if(!url)return {ok:false,note:'BACKUP484_URL غير مضبوط — النسخ الخارجي معطّل'};
 let u;try{u=new URL(url);}catch(e){return {ok:false,note:'BACKUP484_URL غير صالح'};}
 if(u.protocol!=='https:'&&!['localhost','127.0.0.1','::1'].includes(u.hostname))
  return {ok:false,note:'BACKUP484_URL يجب أن يكون https'};
 const k=process.env.FIN_ENC_KEY||process.env.DB_ENC_KEY||'';
 if(k.length<16)return {ok:false,note:'يحتاج FIN_ENC_KEY أو DB_ENC_KEY (16+) في البيئة'};
 const copy=Object.assign({},db);delete copy.secBackups455;delete copy.sessions;
 delete copy.sessionMeta;delete copy.finEncKey440;delete copy.pushTokens467;
 const plain=JSON.stringify(copy);
 const key=crypto.createHash('sha256').update(k).digest();
 const iv=crypto.randomBytes(12),cip=crypto.createCipheriv('aes-256-gcm',key,iv);
 const enc=Buffer.concat([cip.update(plain,'utf8'),cip.final()]);
 const payload={app:'multaqa-alahiba',version:APP_VERSION,at:Date.now(),bytes:plain.length,
  sha256:crypto.createHash('sha256').update(plain).digest('hex'),
  iv:iv.toString('base64'),tag:cip.getAuthTag().toString('base64'),data:enc.toString('base64')};
 const ctl=new AbortController();const t=setTimeout(()=>ctl.abort(),30000);if(t.unref)t.unref();
 try{const res=await fetch(url,{method:'POST',signal:ctl.signal,
   headers:Object.assign({'Content-Type':'application/json'},
    (process.env.BACKUP484_TOKEN||'').trim()?{Authorization:'Bearer '+(process.env.BACKUP484_TOKEN||'').trim()}:{}),
   body:JSON.stringify(payload)});
  clearTimeout(t);
  if(!res.ok)return {ok:false,note:'الوجهة الخارجية ردت HTTP '+res.status};
  try{secLog417('external-backup',null,null,'نسخة مشفرة أُرسلت لوجهة خارجية ('+plain.length+' بايت)',null,'info');}catch(e){}
  return {ok:true,bytes:plain.length,sha256:payload.sha256};
 }catch(e){clearTimeout(t);return {ok:false,note:'فشل الإرسال الخارجي: '+e.message};}}
app.post('/api/owner/migration484/external-backup',auth,ownerOnly,async(q,r)=>{
 if(!stepUpOk417(q))return r.status(403).json({error:'تأكيد حساس مطلوب'});
 const out=await externalBackup484();r.status(out.ok?200:400).json(out);});
app.post('/api/owner/external-backup-restore488',auth,ownerOnly,async(q,r)=>{ /* 4.88 (10): استعادة حمولة النسخة الخارجية نفسها */
 if(!stepUpOk417(q))return r.status(403).json({error:'تأكيد حساس مطلوب',needStepUp:true});
 const k=process.env.FIN_ENC_KEY||process.env.DB_ENC_KEY||'';
 if(k.length<16)return r.status(400).json({error:'مفتاح البيئة غير مضبوط — ما تنفك النسخة الخارجية'});
 let plain;try{const key=crypto.createHash('sha256').update(k).digest();
  const d=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(q.body.iv||'','base64'));
  d.setAuthTag(Buffer.from(q.body.tag||'','base64'));
  plain=Buffer.concat([d.update(Buffer.from(q.body.data||'','base64')),d.final()]).toString('utf8');
 }catch(e){return r.status(400).json({error:'تعذر فك النسخة الخارجية — المفتاح أو الملف غلط'});}
 if(q.body.sha256&&crypto.createHash('sha256').update(plain).digest('hex')!==String(q.body.sha256))
  return r.status(400).json({error:'بصمة النسخة الخارجية غير مطابقة — مرفوضة'});
 let data;try{data=JSON.parse(plain);}catch(e){return r.status(400).json({error:'ملف نسخة خارجية غير صالح'});}
 return doRestore485(q,r,data,{external:true});});
if((process.env.BACKUP484_URL||'').trim())
 setInterval(()=>{externalBackup484().catch(()=>{});},24*3600*1000).unref?.();
/* (8) محوّل SFU (LiveKit) بمفاتيح البيئة فقط — معطّل افتراضيًا وMesh يبقى كما هو */
function sfuCfg484(){const url=(process.env.LIVEKIT_URL||'').trim(),
 key=(process.env.LIVEKIT_API_KEY||'').trim(),secret=(process.env.LIVEKIT_API_SECRET||'').trim();
 return {url,key,secret,enabled:!!(url&&key&&secret)};}
app.get('/api/voice/sfu-config',auth,(q,r)=>{const c=sfuCfg484();
 r.json({enabled:c.enabled,mode:c.enabled?'sfu':'mesh',url:c.enabled?c.url:null});});
app.post('/api/voice/sfu-token',auth,(q,r)=>{const c=sfuCfg484();
 if(!c.enabled)return r.status(503).json({error:'SFU غير مفعّل — الصوت الحالي Mesh'});
 const roomId=String((q.body||{}).roomId||'').slice(0,64);
 if(!roomId)return r.status(400).json({error:'roomId مطلوب'});
 const b64=o=>Buffer.from(JSON.stringify(o)).toString('base64url');
 const now=Math.floor(Date.now()/1000);
 const head=b64({alg:'HS256',typ:'JWT'});
 const body=b64({iss:c.key,sub:String(q.user.id),nbf:now,exp:now+3600,
  video:{roomJoin:true,room:'room-'+roomId,canPublish:true,canSubscribe:true}});
 const sig=crypto.createHmac('sha256',c.secret).update(head+'.'+body).digest('base64url');
 r.json({url:c.url,token:head+'.'+body+'.'+sig,expiresIn:3600});});
app.use('/api',(q,r)=>r.status(404).json({error:'غير موجود'}));
app.use((q,r)=>r.status(404).type('text/plain').send('غير موجود')); /* 4.67: لا بصمة Express */
app.use((err,q,r,n)=>{console.error('route error',err&&err.message);
 try{db.errorLog=db.errorLog||[];db.errorLog.unshift({msg:clean(redact471((err&&err.message)||''),300),path:clean(redact471(String(q.path||'').split('?')[0]),120),at:Date.now()});db.errorLog=db.errorLog.slice(0,200);save();}catch(e){} /* 4.71 (135): أخطاء المسارات المتأخرة تُحفظ أيضًا */
 if(r.headersSent)return n(err);
 r.status(err&&(err.status===413||err.type==='entity.too.large')?413:500).json({error:'صار خطأ بالخادم، حاول مرة ثانية'});});

/* 4.56.0: مسح دوري لتكست الغرف المنتهي (ساعة) من الخادم والشاشات */
setInterval(()=>{try{pruneAllRoomChat456();}catch(e){}},5000).unref?.();
setTimeout(()=>{try{pruneAllRoomChat456();}catch(e){}},3000).unref?.();
/* 4.71 (136-140): جلسة السوكت تُعاد مصادقتها دوريًا — انتهاء/إلغاء الجلسة يقطع الاتصال القائم */
setInterval(()=>{try{let changed=false;for(const sk of io.sockets.sockets.values()){
 if(!sk.data.userId||!sk.data.tokenHash)continue;
 const m=(db.sessionMeta||{})[sk.data.tokenHash];
 const exp=m?(m.expiresAt||((m.at||0)+SESSION_TTL_MS)):0;
  if(db.sessions[sk.data.tokenHash]!==sk.data.userId||!m||Date.now()>exp||Date.now()-((m&&m.lastActivity)||(m&&m.at)||0)>SESSION_IDLE_MS){ /* 4.71-review: خمول الجلسة يسري على السوكت */
  delete db.sessions[sk.data.tokenHash];if(db.sessionMeta)delete db.sessionMeta[sk.data.tokenHash];changed=true;
  try{sk.emit('forceLogout',{reason:'انتهت جلستك، سجّل دخولك مرة ثانية 🔐'});}catch(e){}
  try{sk.disconnect(true);}catch(e){}}
} /* 4.71-review: سوكت مفتوح لا يجدد خمول الجلسة */
 if(changed)save();}catch(e){}},60000).unref?.();

server.on('error',e=>console.error('server error',e&&e.message)); /* 4.86 */
server.listen(process.env.PORT||3000,()=>console.log('Listening on '+(process.env.PORT||3000))).on('error',e=>console.error('listen error',e&&e.message));
supaLoad().catch(e=>console.error('startup load',e&&e.message));
