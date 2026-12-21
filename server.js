const express=require('express');const http=require('http');const {Server}=require('socket.io');
const app=express();const server=http.createServer(app);const io=new Server(server);
app.use(express.static('.'));
const rooms=['ملتقى الأحبة','عمار شهد نتالي','ملتقى الأحبة عمار شهد نتالي'].map((name,i)=>({id:'room'+(i+1),name,seats:Array(9).fill(null),users:{}}));
io.on('connection',s=>{
 s.emit('rooms',rooms.map(r=>({id:r.id,name:r.name,count:Object.keys(r.users).length})));
 s.on('join',({roomId,name})=>{const r=rooms.find(x=>x.id===roomId);if(!r)return;s.data={roomId,name};r.users[s.id]={name,seat:null};s.join(roomId);sync(r);});
 s.on('seat',n=>{const r=room(s);if(!r)return;const u=r.users[s.id];
  if(n===null){if(u.seat!==null)r.seats[u.seat]=null;u.seat=null;}
  else if(r.seats[n]===null){if(u.seat!==null)r.seats[u.seat]=null;r.seats[n]=s.id;u.seat=n;}
  sync(r);});
 s.on('signal',({to,data})=>io.to(to).emit('signal',{from:s.id,data}));
 s.on('chat',text=>{const r=room(s);if(r)io.to(r.id).emit('chat',{name:s.data.name,text:String(text).slice(0,300)});});
 s.on('dm',({to,text})=>io.to(to).emit('dm',{from:s.id,name:s.data.name,text:String(text).slice(0,300)}));
 s.on('disconnect',()=>{const r=room(s);if(!r)return;const u=r.users[s.id];if(u&&u.seat!==null)r.seats[u.seat]=null;delete r.users[s.id];sync(r);});
 function room(s){return rooms.find(x=>x.id===s.data.roomId)}
 function sync(r){io.to(r.id).emit('sync',{seats:r.seats.map(id=>id?r.users[id].name:null),seatIds:r.seats,users:Object.entries(r.users).map(([id,u])=>({id,...u}))});}
});
server.listen(process.env.PORT||3000,()=>console.log('Listening on '+(process.env.PORT||3000)));
