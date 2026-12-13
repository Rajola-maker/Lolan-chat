import express from 'express';
import { ObjectId } from 'mongodb';
import { randomBytes } from 'node:crypto';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { v2 as cloudinary } from 'cloudinary';
import webpush from 'web-push';
import sharp from 'sharp';
import { fail, text, id, limiter } from './policy.js';

// Accept big originals, then compress before storing: images (sharp) and videos (Cloudinary) are shrunk to save storage.
export const MAX_UPLOAD = 60 * 1024 * 1024;
export const MAX_IMAGE_IN = 40 * 1024 * 1024;
export const MAX_NON_MEDIA = 10 * 1024 * 1024;
export function locationValue(value) {
  if (!value) return null;
  const { latitude, longitude } = value;
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude) || Math.abs(latitude) > 90 || Math.abs(longitude) > 180) fail(422, 'invalid_location', 'Invalid location.');
  return { latitude, longitude };
}
export async function featureIndexes(db) {
  await Promise.all([
    db.collection('signalLikes').createIndex({ signalId: 1, userId: 1 }, { unique: true }),
    db.collection('signalLikes').createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
    db.collection('signals').createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
    db.collection('uploads').createIndex({ expiresAt: 1 }),
    db.collection('calls').createIndex({ memberIds: 1, createdAt: -1 }),
    db.collection('rooms').createIndex({ token: 1 }, { unique: true }),
    db.collection('rooms').createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
    db.collection('push').createIndex({ endpoint: 1 }, { unique: true })
  ]);
}
export function installFeatures({ app, db, member, broadcast, sessions }) {
  const uploads = db.collection('uploads'), signals = db.collection('signals'), calls = db.collection('calls'), rooms = db.collection('rooms');
  const likes = db.collection('signalLikes');
  const blocks = db.collection('blocks'), mutes = db.collection('mutes');
  const users = db.collection('users'), contacts = db.collection('contacts');
  const uploadLimit = limiter(12, 60000), callLimit = limiter(10, 60000), likeLimit = limiter(60, 60000);
  cloudinary.config({ cloud_name: process.env.CLOUDINARY_CLOUD_NAME, api_key: process.env.CLOUDINARY_API_KEY, api_secret: process.env.CLOUDINARY_API_SECRET, secure: true });
  const pushReady = Boolean(process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_KEY && process.env.VAPID_SUBJECT);
  if (pushReady) webpush.setVapidDetails(process.env.VAPID_SUBJECT, process.env.VAPID_PUBLIC_KEY, process.env.VAPID_PRIVATE_KEY);
  async function push(ids, payload) {
    if (!pushReady) return;
    const list = await db.collection('push').find({ userId: { $in: ids } }).limit(100).toArray();
    await Promise.allSettled(list.map(async sub => {
      try { await webpush.sendNotification(sub.subscription, JSON.stringify(payload), { TTL: payload.kind==='call'?45:86400, urgency: 'high', timeout: 8000 }); }
      catch (e) { if ([404,410].includes(e.statusCode)) await db.collection('push').deleteOne({ _id: sub._id }); }
    }));
  }
  app.get('/api/v1/features', (req,res) => res.json({ uploads: Boolean(process.env.CLOUDINARY_API_SECRET), turn: Boolean(process.env.TURN_URLS && process.env.TURN_USERNAME && process.env.TURN_CREDENTIAL), push: pushReady, vapidPublicKey: process.env.VAPID_PUBLIC_KEY || null }));
  app.get('/api/v1/ice', (req,res) => {
    const urls = (process.env.TURN_URLS || '').split(',').map(s=>s.trim()).filter(s=>/^turns?:[^\s]+$/.test(s));
    if (!urls.length || !process.env.TURN_USERNAME || !process.env.TURN_CREDENTIAL) fail(503,'turn_unavailable','Calling relay is not configured.');
    res.json({ iceServers: [{ urls:'stun:stun.relay.metered.ca:80' }, { urls, username:process.env.TURN_USERNAME, credential:process.env.TURN_CREDENTIAL }] });
  });
  app.post('/api/v1/push', async(req,res)=> {
    if (!pushReady) fail(503,'push_unavailable','Background notifications are not configured.');
    const sub=req.body; let url; try {url=new URL(sub.endpoint);}catch {fail(422,'invalid_subscription','Invalid subscription.');}
    // Browser push endpoints only: never let a subscription become an SSRF proxy.
    if (url.protocol!=='https:' || url.port || !['fcm.googleapis.com','updates.push.services.mozilla.com','web.push.apple.com'].includes(url.hostname)) fail(422,'invalid_subscription','Unsupported push service.');
    text(sub.keys?.p256dh,'Push key',200); text(sub.keys?.auth,'Push auth',100);
    await db.collection('push').updateOne({endpoint:sub.endpoint},{$set:{userId:req.uid,subscription:{endpoint:sub.endpoint,keys:sub.keys}}},{upsert:true});res.json({ok:true});
  });
  app.delete('/api/v1/push', async(req,res)=>{await db.collection('push').deleteMany({userId:req.uid,endpoint:req.body?.endpoint});res.json({ok:true});});
  app.get('/api/v1/presence',async(req,res)=>{
    const chats=await db.collection('chats').find({memberIds:req.uid}).limit(100).toArray();
    const peers=[...new Set(chats.flatMap(c=>c.memberIds))];res.json({online:peers.filter(uid=>sessions.get(uid)?.size)});
  });
  app.post('/api/v1/uploads', express.raw({type:()=>true,limit:MAX_UPLOAD}),async(req,res)=>{
    if(!uploadLimit(req.uid)) fail(429,'upload_limit','Please wait before another upload.');
    if(!process.env.CLOUDINARY_API_SECRET) fail(503,'storage_unavailable','File storage is not configured.');
    if(!Buffer.isBuffer(req.body)||!req.body.length||req.body.length>MAX_UPLOAD) fail(413,'too_large','Choose a photo up to 40 MB, a video up to 60 MB, or other files up to 10 MB.');
    const name=text(req.query.name,'Filename',150).replace(/[\r\n/\\]/g,'_');
    const mime=text(req.query.mime||'application/octet-stream','File type',100).split(';')[0];
    const kind=mime.startsWith('image/')?'image':mime.startsWith('video/')?'video':mime.startsWith('audio/')?'audio':'file';
    if(kind==='image' && !['image/jpeg','image/png','image/webp','image/gif'].includes(mime)) fail(422,'unsupported_image','Use JPEG, PNG, WebP or GIF.');
    if(kind==='image'&&req.body.length>MAX_IMAGE_IN) fail(413,'too_large','Photos can be up to 40 MB.');
    if((kind==='audio'||kind==='file')&&req.body.length>MAX_NON_MEDIA) fail(413,'too_large','Audio and files can be up to 10 MB.');
    let body=req.body;
    if(kind==='image'&&mime!=='image/gif'){
      try{
        const out=await sharp(body,{limitInputPixels:100e6}).rotate().resize({width:1920,height:1920,fit:'inside',withoutEnlargement:true}).webp({quality:78}).toBuffer();
        if(out.length<body.length||body.length>MAX_NON_MEDIA)body=out;
      }catch{fail(422,'unsupported_image','That image could not be read.');}
      if(body.length>MAX_NON_MEDIA)fail(413,'too_large','That photo is still over 10 MB after compression.');
    }else if(kind==='image'&&body.length>MAX_NON_MEDIA)fail(413,'too_large','GIFs can be up to 10 MB.');
    const resource_type=['audio','video'].includes(kind)?'video':kind==='image'?'image':'raw';
    const public_id=`lolan/${randomBytes(20).toString('hex')}`;
    const result=await new Promise((resolve,reject)=>cloudinary.uploader.upload_stream({resource_type,type:'authenticated',public_id,...(kind==='video'?{format:'mp4',transformation:[{width:960,height:960,crop:'limit'},{quality:'auto:low'}]}:{}),timeout:120000},(e,r)=>e?reject(e):resolve(r)).end(body));
    const row={_id:new ObjectId(),ownerId:req.uid,publicId:result.public_id,resourceType:result.resource_type,format:result.format||'',kind,name,size:result.bytes||body.length,createdAt:new Date(),expiresAt:new Date(Date.now()+86400000)};
    await uploads.insertOne(row);res.status(201).json({attachment:{id:String(row._id),name,kind,size:row.size}});
  });
  async function attachment(uid,value) {
    if(!value) return null;
    const row=await uploads.findOne({_id:new ObjectId(id(value)),ownerId:uid,expiresAt:{$gt:new Date()},bound:{$ne:true}});
    if(!row) fail(422,'upload_missing','Upload expired or unavailable.');
    return {id:String(row._id),name:row.name,kind:row.kind,size:row.size};
  }
  async function retain(value,signalExpiry) {
    if(!value) return;
    await uploads.updateOne({_id:new ObjectId(value.id)},signalExpiry?{$set:{expiresAt:signalExpiry,bound:true}}:{$set:{bound:true},$unset:{expiresAt:''}});
  }
  async function mediaAllowed(row,uid){
    if(row.expiresAt && row.expiresAt<=new Date()) return false;
    if(row.ownerId===uid)return true;
    const msg=await db.collection('messages').findOne({'attachment.id':String(row._id),deleted:{$ne:true},hiddenFor:{$ne:uid}});
    if(msg && await db.collection('chats').findOne({_id:msg.chatId,memberIds:uid}))return true;
    return Boolean(await signals.findOne({'attachment.id':String(row._id),viewerIds:uid,expiresAt:{$gt:new Date()}}));
  }
  app.get('/api/v1/uploads/:uploadId',async(req,res)=>{
    const row=await uploads.findOne({_id:new ObjectId(id(req.params.uploadId))});
    if(!row || !await mediaAllowed(row,req.uid)) fail(404,'media_unavailable','Media unavailable.');
    const download=req.query.download==='1';
    const options={secure:true,sign_url:true,type:'authenticated',resource_type:row.resourceType,format:row.format||undefined};
    if(!download && row.kind==='image')options.transformation=[{width:1000,crop:'limit',quality:'auto'}];
    const url=cloudinary.url(row.publicId,options);
    const streamable=!download&&(row.kind==='video'||row.kind==='audio');
    const upstream=await fetch(url,{signal:AbortSignal.timeout(45000),headers:streamable&&req.headers.range?{Range:req.headers.range}:{}});
    if(!upstream.ok&&upstream.status!==206)fail(502,'media_failed','Media could not be loaded.');
    if(streamable){res.status(upstream.status===206?206:200);res.set('Accept-Ranges','bytes');for(const h of ['content-range','content-length']){const v=upstream.headers.get(h);if(v)res.set(h,v);}}
    res.set('Content-Type',row.kind==='file'?'application/octet-stream':upstream.headers.get('content-type')||'application/octet-stream');
    if(download||row.kind==='file')res.set('Content-Disposition',`attachment; filename*=UTF-8''${encodeURIComponent(row.name)}`);
    await pipeline(Readable.fromWeb(upstream.body),res);
  });
  app.get('/api/v1/signals',async(req,res)=>{
    const rows=await signals.find({viewerIds:req.uid,expiresAt:{$gt:new Date()}}).sort({createdAt:-1}).limit(100).toArray();
    const ids=rows.map(r=>String(r._id));
    const counts=ids.length?await likes.aggregate([{$match:{signalId:{$in:ids}}},{$group:{_id:'$signalId',count:{$sum:1}}}]).toArray():[];
    const own=ids.length?await likes.find({signalId:{$in:ids},userId:req.uid}).toArray():[];
    res.json({signals:rows.map(r=>({...r,id:String(r._id),_id:undefined,viewerIds:undefined,seenBy:undefined,viewCount:r.ownerId===req.uid?(r.seenBy||[]).length:undefined,likeCount:counts.find(c=>c._id===String(r._id))?.count||0,liked:own.some(c=>c.signalId===String(r._id))})),users:(await users.find({_id:{$in:rows.map(r=>r.ownerId)}}).toArray()).map(u=>({id:u._id,username:u.username,name:u.name}))});
  });

  app.put('/api/v1/signals/:signalId/seen',async(req,res)=>{
    const r=await signals.updateOne({_id:new ObjectId(id(req.params.signalId)),viewerIds:req.uid,ownerId:{$ne:req.uid},expiresAt:{$gt:new Date()}},{$addToSet:{seenBy:req.uid}});
    if(r.modifiedCount){const row=await signals.findOne({_id:new ObjectId(id(req.params.signalId))});if(row)broadcast([row.ownerId],{type:'signals.changed'});}
    res.json({ok:true});
  });
  app.put('/api/v1/signals/:signalId/like',async(req,res)=>{
    if(!likeLimit(req.uid))fail(429,'slow_down','Please wait a moment.');
    if(typeof req.body?.liked!=='boolean')fail(422,'invalid_like','Choose a reaction.');
    const signalId=id(req.params.signalId);
    const row=await signals.findOne({_id:new ObjectId(signalId),viewerIds:req.uid,expiresAt:{$gt:new Date()}});
    if(!row)fail(404,'signal_unavailable','This Signal is unavailable.');
    if(row.ownerId===req.uid)fail(422,'own_signal','You cannot like your own Signal.');
    if(req.body.liked){
      try{await likes.updateOne({signalId,userId:req.uid},{$setOnInsert:{signalId,userId:req.uid,expiresAt:row.expiresAt}},{upsert:true});}
      catch(e){if(e.code!==11000)throw e;}
    }else await likes.deleteOne({signalId,userId:req.uid});
    const likeCount=await likes.countDocuments({signalId});
    const liked=Boolean(await likes.findOne({signalId,userId:req.uid}));
    broadcast(row.viewerIds,{type:'signals.reaction',signalId,likeCount});
    broadcast([req.uid],{type:'signals.reaction',signalId,likeCount,liked});
    res.json({signalId,likeCount,liked});
  });
  async function signalContext(uid,value,chat){
    if(!value)return null;
    const row=await signals.findOne({_id:new ObjectId(id(value)),viewerIds:uid,expiresAt:{$gt:new Date()}});
    if(!row)fail(404,'signal_unavailable','This Signal is unavailable.');
    if(chat.kind!=='direct'||row.ownerId===uid||!chat.memberIds.includes(row.ownerId))fail(403,'forbidden','Reply to the Signal owner.');
    return {id:String(row._id),ownerId:row.ownerId,text:row.text.slice(0,140),kind:row.attachment?.kind||'text',createdAt:row.createdAt.toISOString(),expiresAt:row.expiresAt.toISOString()};
  }
  app.post('/api/v1/signals',async(req,res)=>{
    const content=text(req.body?.text||'','Signal',2000,0), media=await attachment(req.uid,req.body?.attachmentId);
    if(!content&&!media)fail(422,'empty_signal','Add text or media.');
    const saved=await contacts.find({ownerId:req.uid}).limit(500).toArray();
    const MOODS=['watch-night','gaming','chill','music','food','hype'];const mood=MOODS.includes(req.body?.mood)?req.body.mood:'';const bg=/^g[0-9]{1,2}$/.test(req.body?.bg||'')?req.body.bg:'';
    const row={_id:new ObjectId(),ownerId:req.uid,text:content,mood,bg,attachment:media,viewerIds:[req.uid,...saved.map(c=>c.userId)],createdAt:new Date(),expiresAt:new Date(Date.now()+86400000)};
    await signals.insertOne(row);await retain(media,row.expiresAt);broadcast(row.viewerIds,{type:'signals.changed'});res.status(201).json({id:String(row._id)});
  });
  app.delete('/api/v1/signals/:signalId',async(req,res)=>{
    const row=await signals.findOneAndDelete({_id:new ObjectId(id(req.params.signalId)),ownerId:req.uid});
    if(!row)fail(404,'not_found','Signal unavailable.');
    if(row.attachment)await uploads.updateOne({_id:new ObjectId(row.attachment.id)},{$set:{expiresAt:new Date()}});
    broadcast(row.viewerIds,{type:'signals.changed'});res.json({ok:true});
  });
  app.post('/api/v1/groups',async(req,res)=>{
    const requested=req.body?.memberIds;
    if(!Array.isArray(requested)||requested.length>49||requested.some(v=>typeof v!=='string'))fail(422,'invalid_members','Choose up to 49 contacts.');
    const saved=await contacts.find({ownerId:req.uid,userId:{$in:requested}}).toArray();
    const ids=[...new Set([req.uid,...saved.map(c=>c.userId)])];
    if(ids.length<2)fail(422,'no_members','Choose at least one saved contact.');
    const row={_id:new ObjectId(),kind:'group',name:text(req.body?.name,'Group name',80),description:text(req.body?.description||'','Description',300,0),memberIds:ids,adminIds:[req.uid],createdAt:new Date(),updatedAt:new Date()};
    await db.collection('chats').insertOne(row);broadcast(ids,{type:'chats.changed'});res.status(201).json({id:String(row._id)});
  });
  app.get('/api/v1/groups/:groupId',async(req,res)=>{
    const row=await member(req.params.groupId,req.uid);if(row.kind!=='group')fail(404,'not_found','Group not found.');
    const people=await users.find({_id:{$in:row.memberIds}}).toArray();res.json({group:{id:String(row._id),name:row.name,description:row.description,adminIds:row.adminIds,memberIds:row.memberIds},users:people.map(u=>({id:u._id,name:u.name,username:u.username}))});
  });
  app.post('/api/v1/groups/:groupId/members',async(req,res)=>{
    const row=await member(req.params.groupId,req.uid);if(row.kind!=='group')fail(404,'not_found','Group not found.');
    const action=req.body?.action,uid=text(req.body?.userId,'Member',128),admins=row.adminIds||[];
    const selfLeave=action==='remove'&&uid===req.uid;
    if(!selfLeave&&!admins.includes(req.uid))fail(403,'admin_only','Only group admins can do this.');
    let update;
    if(action==='add'){
      if(!await contacts.findOne({ownerId:req.uid,userId:uid}))fail(422,'contact_required','Save the contact first.');
      if(row.memberIds.length>=50)fail(422,'group_full','Group limit reached.');
      update={$addToSet:{memberIds:uid}};
    }else if(['remove','demote','promote'].includes(action)){
      if(!row.memberIds.includes(uid))fail(404,'not_found','Member not found.');
      if(['remove','demote'].includes(action)&&admins.includes(uid)&&admins.length===1&&row.memberIds.length>1)fail(409,'last_admin','Promote another admin first.');
      update=action==='remove'?{$pull:{memberIds:uid,adminIds:uid}}:action==='promote'?{$addToSet:{adminIds:uid}}:{$pull:{adminIds:uid}};
    }else fail(422,'invalid_action','Invalid group action.');
    // Compare current lists to prevent concurrent last-admin removal.
    const changed=await db.collection('chats').updateOne({_id:row._id,memberIds:{$eq:row.memberIds},adminIds:{$eq:admins}},update);
    if(!changed.modifiedCount)fail(409,'group_changed','Group changed. Refresh and try again.');
    broadcast([...new Set([...row.memberIds,uid])],{type:'chats.changed'});res.json({ok:true});
  });
  async function assertNotBlocked(uid,chat){
    if(chat.kind!=='direct')return;const other=chat.memberIds.find(u=>u!==uid);
    if(await blocks.findOne({$or:[{ownerId:uid,userId:other},{ownerId:other,userId:uid}]}))fail(403,'blocked','You can’t message or call this person.');
  }
  async function unmuted(chat,ids){
    const rows=await mutes.find({chatId:String(chat._id),userId:{$in:ids}}).toArray();const quiet=new Set(rows.map(r=>r.userId));return ids.filter(u=>!quiet.has(u));
  }
  app.get('/api/v1/blocks',async(req,res)=>res.json({userIds:(await blocks.find({ownerId:req.uid}).limit(500).toArray()).map(b=>b.userId)}));
  app.put('/api/v1/blocks/:userId',async(req,res)=>{
    const other=text(req.params.userId,'User',128);if(other===req.uid)fail(422,'invalid_block','You can’t block yourself.');
    if(!await users.findOne({_id:other}))fail(404,'recipient_not_found','LOLAN user not found.');
    await blocks.updateOne({ownerId:req.uid,userId:other},{$setOnInsert:{ownerId:req.uid,userId:other,createdAt:new Date()}},{upsert:true});res.json({blocked:true});
  });
  app.delete('/api/v1/blocks/:userId',async(req,res)=>{await blocks.deleteOne({ownerId:req.uid,userId:text(req.params.userId,'User',128)});res.json({blocked:false});});
  app.get('/api/v1/chats/:chatId/mute',async(req,res)=>{const chat=await member(req.params.chatId,req.uid);res.json({muted:Boolean(await mutes.findOne({chatId:String(chat._id),userId:req.uid}))});});
  app.put('/api/v1/chats/:chatId/mute',async(req,res)=>{
    const chat=await member(req.params.chatId,req.uid);if(typeof req.body?.muted!=='boolean')fail(422,'invalid_mute','Choose mute or unmute.');
    const key={chatId:String(chat._id),userId:req.uid};
    if(req.body.muted)await mutes.updateOne(key,{$setOnInsert:{...key,createdAt:new Date()}},{upsert:true});else await mutes.deleteOne(key);
    res.json({muted:req.body.muted});
  });
  app.get('/api/v1/chats/:chatId/media',async(req,res)=>{
    const chat=await member(req.params.chatId,req.uid);
    const rows=await db.collection('messages').find({chatId:chat._id,deleted:{$ne:true},hiddenFor:{$ne:req.uid},$or:[{'attachment.kind':{$in:['image','video','file']}},{text:/https?:\/\//i}]}).sort({_id:-1}).limit(60).toArray();
    res.json({items:rows.map(m=>({id:String(m._id),createdAt:m.createdAt,attachment:m.attachment&&m.attachment.kind!=='audio'?{id:m.attachment.id,name:m.attachment.name,kind:m.attachment.kind}:null,link:(m.text||'').match(/https?:\/\/[^\s<>"']+/i)?.[0]||null})).filter(i=>i.attachment||i.link)});
  });
  app.get('/api/v1/calls',async(req,res)=>res.json({calls:(await calls.find({memberIds:req.uid,hiddenFor:{$ne:req.uid}}).sort({createdAt:-1}).limit(60).toArray()).map(c=>({...c,id:String(c._id),hiddenFor:undefined}))}));
  app.delete('/api/v1/calls',async(req,res)=>{
    const all=req.body?.all===true;const ids=Array.isArray(req.body?.ids)?req.body.ids.slice(0,200).map(v=>new ObjectId(id(v))):[];
    if(!all&&!ids.length)fail(422,'nothing_selected','Choose calls to delete.');
    await calls.updateMany({memberIds:req.uid,status:{$nin:['ringing','accepted']},...(all?{}:{_id:{$in:ids}})},{$addToSet:{hiddenFor:req.uid}});
    res.json({ok:true});
  });
  app.post('/api/v1/calls',async(req,res)=>{
    if(!callLimit(req.uid))fail(429,'call_limit','Please wait before calling again.');
    const chat=await member(req.body?.chatId,req.uid);await assertNotBlocked(req.uid,chat);
    if(chat.kind!=='direct')fail(422,'direct_only','Calling currently supports two people.');
    const row={_id:new ObjectId(),chatId:String(chat._id),memberIds:chat.memberIds,callerId:req.uid,mode:req.body?.mode==='video'?'video':'audio',status:'ringing',createdAt:new Date()};
    await calls.insertOne(row);broadcast(row.memberIds,{type:'call.invite',call:row});
    push(row.memberIds.filter(u=>u!==req.uid),{kind:'call',title:'Incoming LOLAN call',body:'Tap to answer.',tag:'lolan-call',path:`/#/calls`}).catch(()=>{});
    res.status(201).json({call:row});
  });
  app.post('/api/v1/calls/:callId/event',async(req,res)=>{
    const callId=new ObjectId(id(req.params.callId));let row=await calls.findOne({_id:callId,memberIds:req.uid});
    if(!row||!['ringing','accepted'].includes(row.status))fail(409,'call_ended','Call has ended.');
    const action=req.body?.action;
    if(['accept','decline','end'].includes(action)){
      if(action!=='end'&&(req.uid===row.callerId||row.status!=='ringing'))fail(403,'invalid_call_action','Cannot perform that call action.');
      row=await calls.findOneAndUpdate({_id:callId,status:row.status},{$set:{status:{accept:'accepted',decline:'declined',end:'ended'}[action],updatedAt:new Date()}},{returnDocument:'after'});
      if(!row)fail(409,'call_changed','Call state changed.');
      broadcast(row.memberIds,{type:'call.state',call:row});
    }else{
      if(!['offer','answer','ice'].includes(action)||row.status!=='accepted')fail(422,'invalid_call_action','Invalid call signal.');
      if((action==='offer'&&req.uid!==row.callerId)||(action==='answer'&&req.uid===row.callerId))fail(403,'invalid_call_action','Invalid signaling role.');
      const payload=req.body?.payload;if(!payload||JSON.stringify(payload).length>20000)fail(422,'invalid_signal','Invalid call signal.');
      broadcast(row.memberIds.filter(u=>u!==req.uid),{type:'call.signal',callId:String(row._id),action,payload});
    }res.json({ok:true});
  });
  app.get('/api/v1/rooms',async(req,res)=>{
    const saved=await contacts.find({ownerId:req.uid}).limit(500).toArray();
    const chatRows=await db.collection('chats').find({memberIds:req.uid}).limit(100).toArray();
    const friends=[...new Set([...saved.map(c=>c.userId),...chatRows.flatMap(c=>c.memberIds)])].filter(u=>u!==req.uid);
    const rows=await rooms.find({memberIds:{$in:friends},expiresAt:{$gt:new Date()}}).sort({createdAt:-1}).limit(10).toArray();
    const ids=[...new Set(rows.flatMap(r=>r.memberIds))];
    const people=await users.find({_id:{$in:ids}}).toArray();
    res.json({rooms:rows.map(r=>({token:r.token,movie:r.movie,count:r.memberIds.length,joined:r.memberIds.includes(req.uid),members:r.memberIds.filter(u=>u!==req.uid).slice(0,4).map(u=>{const p=people.find(x=>x._id===u);return p?{id:p._id,name:p.name,username:p.username}:{id:u,name:'LOLAN user',username:'user'};})}))});
  });
  app.post('/api/v1/rooms',async(req,res)=>{
    const movie=req.body?.movie;if(!Number.isInteger(movie?.id)||movie.id<1)fail(422,'invalid_movie','Choose a movie.');
    const row={_id:new ObjectId(),token:randomBytes(24).toString('hex'),hostId:req.uid,memberIds:[req.uid],movie:{id:movie.id,type:movie.type==='tv'?'tv':'movie',title:text(movie.title,'Title',200),poster:/^\/[A-Za-z0-9._-]{1,80}$/.test(movie.poster||'')?movie.poster:'',season:Math.max(1,Math.min(100,Number(movie.season)||1)),episode:Math.max(1,Math.min(1000,Number(movie.episode)||1))},chat:[],createdAt:new Date(),expiresAt:new Date(Date.now()+86400000)};
    await rooms.insertOne(row);res.status(201).json({room:row});
  });
  app.post('/api/v1/rooms/:token/join',async(req,res)=>{
    const token=text(req.params.token,'Invite',48);const row=await rooms.findOneAndUpdate({token,expiresAt:{$gt:new Date()},$or:[{memberIds:req.uid},{'memberIds.19':{$exists:false}}]},{$addToSet:{memberIds:req.uid}},{returnDocument:'after'});
    if(!row)fail(404,'room_unavailable','Room expired or full.');broadcast(row.memberIds,{type:'room.changed',token});res.json({room:row});
  });
  app.get('/api/v1/rooms/:token',async(req,res)=>{
    const row=await rooms.findOne({token:req.params.token,memberIds:req.uid,expiresAt:{$gt:new Date()}});if(!row)fail(404,'room_unavailable','Join with a valid invite link.');res.json({room:row});
  });
  app.post('/api/v1/rooms/:token/chat',async(req,res)=>{
    const message={id:randomBytes(12).toString('hex'),userId:req.uid,username:req.profile.username,text:text(req.body?.text,'Message',2000),createdAt:new Date()};
    const row=await rooms.findOneAndUpdate({token:req.params.token,memberIds:req.uid,expiresAt:{$gt:new Date()}},{$push:{chat:{$each:[message],$slice:-100}}},{returnDocument:'after'});
    if(!row)fail(404,'room_unavailable','Room unavailable.');broadcast(row.memberIds,{type:'room.changed',token:row.token});res.json({ok:true});
  });
  app.delete('/api/v1/rooms/:token/membership',async(req,res)=>{
    const row=await rooms.findOneAndUpdate({token:req.params.token,memberIds:req.uid},{$pull:{memberIds:req.uid}},{returnDocument:'after'});
    if(row)broadcast(row.memberIds,{type:'room.changed',token:row.token});res.json({ok:true});
  });
  let cleaning=false;
  const cleanup=setInterval(async()=>{
    if(cleaning)return;cleaning=true;
    try{
      const expired=await uploads.find({expiresAt:{$lte:new Date()}}).limit(50).toArray();
      for(const row of expired){await cloudinary.uploader.destroy(row.publicId,{resource_type:row.resourceType,type:'authenticated',invalidate:true});await uploads.deleteOne({_id:row._id});}
      const stale=await calls.find({status:'ringing',createdAt:{$lt:new Date(Date.now()-60000)}}).limit(100).toArray();
      for(const row of stale){const r=await calls.updateOne({_id:row._id,status:'ringing'},{$set:{status:'missed'}});if(r.modifiedCount)broadcast(row.memberIds,{type:'call.state',call:{...row,status:'missed'}});}
    }catch(e){console.error('Cleanup pending',{name:e.name});}finally{cleaning=false;}
  },30000);cleanup.unref();
  return { attachment, retain, push, signalContext, assertNotBlocked, unmuted, close(){clearInterval(cleanup);uploadLimit.close();callLimit.close();likeLimit.close();} };
}
