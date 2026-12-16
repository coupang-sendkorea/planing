// Planing password gateway. No GitHub token is returned to the browser.
const ORIGIN='https://coupang-sendkorea.github.io',ROOT='https://api.github.com/repos/coupang-sendkorea/planing';
const enc=new TextEncoder(),hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join(''),sha=/^[0-9a-f]{40}$/;
const headers={'Access-Control-Allow-Origin':ORIGIN,'Access-Control-Allow-Methods':'GET, POST, PATCH, OPTIONS','Access-Control-Allow-Headers':'Authorization, Content-Type','Cache-Control':'no-store','Vary':'Origin','Content-Type':'application/json; charset=utf-8'};
const json=(value,status=200)=>new Response(JSON.stringify(value),{status,headers});
async function mac(secret,value){const k=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return hex(await crypto.subtle.sign('HMAC',k,enc.encode(value)))}
function eq(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}
const goodPassword=p=>typeof p==='string'&&p.length>=8&&p.length<=256;
async function body(req,max=2000000){const s=await req.text();if(s.length>max)throw Error('Request too large');return JSON.parse(s)}
export class LoginGuard {
 constructor(ctx,env){this.ctx=ctx;this.env=env}
 async fetch(req){
  const u=new URL(req.url),env=this.env,store=this.ctx.storage;
  if(!env.GITHUB_TOKEN||!goodPassword(env.INITIAL_PASSWORD)||!env.SESSION_SECRET||env.SESSION_SECRET.length<32)return json({error:'Gateway not configured'},503);
  const x=await body(req,4000);
  const initial=await mac(env.SESSION_SECRET,'password:'+env.INITIAL_PASSWORD);
  const p=await store.get('password')||initial;
  if(u.pathname==='/verify'){
   const [stamp,nonce,sig]=String(x.session||'').split('.');
   if(!/^\d{13}$/.test(stamp||'')||!/^[0-9a-f-]{36}$/.test(nonce||'')||Date.now()>Number(stamp)||Number(stamp)>Date.now()+8*3600000)return json({ok:false},401);
   return eq(sig,await mac(env.SESSION_SECRET,'session:'+p+':'+stamp+':'+nonce))?json({ok:true}):json({ok:false},401);
  }
  if(u.pathname!=='/login'&&u.pathname!=='/password')return json({error:'Not found'},404);
  const attempt=await store.transaction(async tx=>{const now=Date.now(),a=await tx.get('attempts')||{start:now,count:0};if(now-a.start>=300000){a.start=now;a.count=0}if(a.count>=10)return false;a.count++;await tx.put('attempts',a);return true});
  if(!attempt)return json({error:'Слишком много попыток. Повторите через 5 минут.'},429);
  if(!goodPassword(x.password)||!eq(p,await mac(env.SESSION_SECRET,'password:'+x.password)))return json({error:'Неверный пароль'},401);
  let current=p;
  if(u.pathname==='/password'){if(!goodPassword(x.newPassword))return json({error:'Новый пароль — от 8 символов'},400);current=await mac(env.SESSION_SECRET,'password:'+x.newPassword);await store.put('password',current)}
  await store.delete('attempts');
  const stamp=String(Date.now()+8*3600000),nonce=crypto.randomUUID(),sig=await mac(env.SESSION_SECRET,'session:'+current+':'+stamp+':'+nonce);
  return json({session:stamp+'.'+nonce+'.'+sig});
 }
}
function allowed(u,method,x){
 const p=u.pathname.replace(/^\/github/,'');
 if(method==='GET'){
  if(p==='/git/ref/heads/planing-data'||/^\/git\/(commits|blobs)\/[0-9a-f]{40}$/.test(p))return !u.search;
  return p==='/contents/registry/manifest.json'&&sha.test(u.searchParams.get('ref')||'')&&[...u.searchParams.keys()].length===1;
 }
 if(u.search)return false;
 if(method==='POST'&&p==='/git/blobs')return x?.encoding==='base64'&&typeof x.content==='string'&&x.content.length<=540000;
 if(method==='POST'&&p==='/git/trees')return sha.test(x?.base_tree||'')&&Array.isArray(x.tree)&&x.tree.length<=261&&x.tree.every(e=>/^registry\/(manifest\.json|part-\d{4}\.bin)$/.test(e.path)&&e.mode==='100644'&&e.type==='blob'&&(e.path==='registry/manifest.json'?typeof e.content==='string'&&e.content.length<=250000:e.sha===null||sha.test(e.sha||'')));
 if(method==='POST'&&p==='/git/commits')return x?.message==='Update shared registry'&&sha.test(x.tree||'')&&Array.isArray(x.parents)&&x.parents.length===1&&sha.test(x.parents[0]);
 if(method==='PATCH'&&p==='/git/refs/heads/planing-data')return x?.force===false&&sha.test(x.sha||'');
 if(method==='POST'&&p==='/actions/workflows/planing-notify.yml/dispatches')return x?.ref==='main'&&x.inputs?.mode==='test'&&x.inputs?.payload==='';
 return false;
}
export default {async fetch(req,env){
 try{
  const u=new URL(req.url),origin=req.headers.get('Origin');
  if(origin&&origin!==ORIGIN)return json({error:'Origin not allowed'},403);
  if(req.method==='OPTIONS')return new Response(null,{status:204,headers});
  if(u.pathname==='/health'&&req.method==='GET')return json({ok:!!(env.GITHUB_TOKEN&&goodPassword(env.INITIAL_PASSWORD)&&env.SESSION_SECRET?.length>=32&&env.LOGIN_GUARD),service:'planing-auth',version:1});
  if(!env.LOGIN_GUARD||!env.GITHUB_TOKEN||!env.SESSION_SECRET)return json({error:'Gateway not configured'},503);
  const guard=env.LOGIN_GUARD.get(env.LOGIN_GUARD.idFromName('owner'));
  const invoke=(path,x)=>guard.fetch('https://guard.internal'+path,{method:'POST',body:JSON.stringify(x)});
  if(u.pathname==='/login'&&req.method==='POST')return invoke('/login',await body(req,4000));
  const session=(req.headers.get('Authorization')||'').replace(/^Bearer /,'');
  if(!(await invoke('/verify',{session})).ok)return json({error:'Войдите снова'},401);
  if(u.pathname==='/password'&&req.method==='POST')return invoke('/password',await body(req,4000));
  if(!u.pathname.startsWith('/github/'))return json({error:'Not found'},404);
  const x=req.method==='GET'?null:await body(req);
  if(!allowed(u,req.method,x))return json({error:'Operation not permitted'},403);
  const result=await fetch(ROOT+u.pathname.slice(7)+u.search,{method:req.method,redirect:'error',headers:{Authorization:'Bearer '+env.GITHUB_TOKEN,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'Planing-Gateway','Content-Type':'application/json'},...(x?{body:JSON.stringify(x)}:{})});
  return new Response(result.status===204?null:result.body,{status:result.status,headers});
 }catch{return json({error:'Ошибка шлюза. Проверьте конфигурацию.'},500)}
}};