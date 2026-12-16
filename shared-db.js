'use strict';
const SharedDB=(()=>{
 const ROOT='https://api.github.com/repos/coupang-sendkorea/planing',BRANCH='planing-data',MAN='registry/manifest.json',PART=400000,LIMIT=100000000,CACHE='planing-shared-device-v1';
 const enc=new TextEncoder(),dec=new TextDecoder(),hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join(''),b64=b=>{let s='';for(let i=0;i<b.length;i+=8192)s+=String.fromCharCode(...b.subarray(i,i+8192));return btoa(s)},un64=s=>Uint8Array.from(atob(s.replace(/\s/g,'')),c=>c.charCodeAt(0)),rand=n=>crypto.getRandomValues(new Uint8Array(n));
 let token='',head='',baseTreeCache='',manifest=null,data=null,mode='local',available=false,onlyPassword=false,queue=Promise.resolve();
 const time=(v,f,r)=>r.test(v||'')?v:f, eve=v=>time(v,'12:00',/^(0[6-9]|1[0-9]|20):00$/),day=v=>time(v,'08:00',/^(0[5-9]|10):00$/);
 async function req(path,method='GET',body,t=token,missing=false){const r=await fetch(ROOT+path,{method,cache:'no-store',headers:{Accept:'application/vnd.github+json',...(t?{Authorization:'Bearer '+t}:{}),'X-GitHub-Api-Version':'2022-11-28',...(body?{'Content-Type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{})});if(missing&&r.status===404)return null;if(!r.ok)throw Error(r.status===409||r.status===422?'Конфликт сохранения GitHub. Обновите страницу и повторите.':'GitHub HTTP '+r.status+'. Проверьте доступ токена (Contents: Read and write).');return r.status===204?null:r.json()}
 async function ref(t=token){return (await req('/git/ref/heads/'+BRANCH,'GET',undefined,t)).object.sha}
 async function getManifest(at,t=token){const r=await req('/contents/'+MAN+'?ref='+encodeURIComponent(at),'GET',undefined,t,true);if(!r)return null;const m=JSON.parse(dec.decode(un64(r.content)));if(m.version!==1||!Array.isArray(m.parts)||!m.auth||m.parts.length>260||m.parts.some(s=>!/^[0-9a-f]{40}$/.test(s)))throw Error('Некорректный манифест общей базы.');return m}
 async function probe(){const h=await ref('');return !!(await getManifest(h,''))}
 async function derive(password,salt,pepper=''){const k=await crypto.subtle.importKey('raw',enc.encode(password+'\0'+pepper),'PBKDF2',false,['deriveBits','deriveKey']);return {k,params:{name:'PBKDF2',hash:'SHA-256',salt,iterations:600000}}}
 async function verifier(p,t,s){const {k,params}=await derive(p,un64(s),t);return hex(await crypto.subtle.deriveBits(params,k,256))}
 async function auth(p,t,portable=false){const salt=b64(rand(16));const a={salt,verifier:await verifier(p,t,salt)};if(portable)a.portable=await wrapToken(p,t);return a}
 const PORTABLE_AAD=enc.encode('planing:portable-token:v1');
 async function portableKey(p,salt){const base=await crypto.subtle.importKey('raw',enc.encode(p),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:1200000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
 async function wrapToken(p,t){checkToken(t);const salt=rand(32),iv=rand(12);const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:PORTABLE_AAD},await portableKey(p,salt),enc.encode(t));return {v:1,salt:b64(salt),iv:b64(iv),cipher:b64(new Uint8Array(cipher))}}
 async function unwrapToken(p,o){try{if(o?.v!==1||typeof o.cipher!=='string'||o.cipher.length>500)throw Error();const salt=un64(o.salt),iv=un64(o.iv);if(salt.length!==32||iv.length!==12)throw Error();const t=dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:PORTABLE_AAD},await portableKey(p,salt),un64(o.cipher)));checkToken(t);return t}catch{throw Error('Неверный пароль или повреждены настройки входа.')}}
 async function deviceKey(p,s){const {k,params}=await derive(p,s);return crypto.subtle.deriveKey(params,k,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
 async function remember(p,t){try{const salt=rand(16),iv=rand(12),cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv},await deviceKey(p,salt),enc.encode(t));localStorage.setItem(CACHE,JSON.stringify({salt:b64(salt),iv:b64(iv),cipher:b64(new Uint8Array(cipher))}))}catch{}}
 async function recalled(p){try{const o=JSON.parse(localStorage.getItem(CACHE));if(!o)return '';return dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:un64(o.iv)},await deviceKey(p,un64(o.salt)),un64(o.cipher)))}catch{return ''}}

 const SESSION='planing-session-v1',IDLE=30*60*1000,SESSION_AAD=enc.encode('planing:browser-session:v1');
 let sessionKeyPromise;
 function sessionKey(){
  if(!sessionKeyPromise)sessionKeyPromise=(async()=>{
   const candidate=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
   const db=await new Promise((resolve,reject)=>{const q=indexedDB.open('planing-session-key-v1',1);q.onupgradeneeded=()=>q.result.createObjectStore('keys');q.onsuccess=()=>resolve(q.result);q.onerror=()=>reject(q.error);q.onblocked=()=>reject(Error('Session storage blocked'))});
   try{return await new Promise((resolve,reject)=>{const tx=db.transaction('keys','readwrite'),store=tx.objectStore('keys'),q=store.get('device');let k; q.onsuccess=()=>{k=q.result||candidate;if(!q.result)store.put(k,'device')};tx.oncomplete=()=>resolve(k);tx.onabort=tx.onerror=()=>reject(tx.error||Error('Session key unavailable'))})}finally{db.close()}
  })().catch(e=>{sessionKeyPromise=null;throw e});
  return sessionKeyPromise;
 }
 const authFingerprint=async a=>hex(await crypto.subtle.digest('SHA-256',enc.encode(JSON.stringify(a))));
 function clearSession(){try{sessionStorage.removeItem(SESSION)}catch{}}
 function readSession(){try{const x=JSON.parse(sessionStorage.getItem(SESSION));if(x?.v!==1||!Number.isFinite(x.last)||Date.now()-x.last>=IDLE||x.last>Date.now()+60000){clearSession();return null}return x}catch{clearSession();return null}}
 async function saveSession(){try{const iv=rand(12),payload={token,auth:await authFingerprint(manifest.auth)},cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:SESSION_AAD},await sessionKey(),enc.encode(JSON.stringify(payload)));sessionStorage.setItem(SESSION,JSON.stringify({v:1,last:Date.now(),iv:b64(iv),cipher:b64(new Uint8Array(cipher))}))}catch{clearSession()}}
 function touchSession(){if(mode!=='shared')return;try{const x=readSession();if(x&&Date.now()-x.last>=15000){x.last=Date.now();sessionStorage.setItem(SESSION,JSON.stringify(x))}}catch{}}
 async function restoreSession(){const x=readSession();if(!x)return false;try{const plain=JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:un64(x.iv),additionalData:SESSION_AAD},await sessionKey(),un64(x.cipher))));checkToken(plain.token);const h=await ref(plain.token),m=await getManifest(h,plain.token);if(!m||m.auth.recovery||await authFingerprint(m.auth)!==plain.auth){clearSession();return false}const d=await download(m,plain.token);token=plain.token;head=h;manifest=m;data=d;mode='shared';available=true;onlyPassword=!!m.auth.portable;touchSession();return true}catch(e){clearSession();return false}}
 function checkToken(t){if(!/^github_pat_[A-Za-z0-9_]+$/.test(t)||t.length>300)throw Error('Введите fine-grained токен GitHub для planing.');}
 function cleanConfig(s,n){return {offset:Number.isInteger(s?.offset)?s.offset:240,reminders:Array.isArray(s?.reminders)?s.reminders:[4320,1440,180,60],eveTime:eve(n?.eveTime),dayTime:day(n?.dayTime)}}
 function result(){return {state:structuredClone(data.state),rev:head,usage:BrowserDB.usage(data.state),web:true}}
 async function download(m,t=token){let parts=[];for(let i=0;i<m.parts.length;i+=5){const batch=await Promise.all(m.parts.slice(i,i+5).map(async sha=>un64((await req('/git/blobs/'+sha,'GET',undefined,t)).content)));parts.push(...batch)}const size=parts.reduce((n,b)=>n+b.length,0);if(size>LIMIT+1000000)throw Error('Общая база превышает лимит.');const bytes=new Uint8Array(size);let pos=0;for(const p of parts){bytes.set(p,pos);pos+=p.length}const x=JSON.parse(dec.decode(bytes));return {state:BrowserDB.normalize(x.state),config:cleanConfig(x.config,x.config)}}
 async function blobSha(bytes){const h=enc.encode('blob '+bytes.length+'\0'),b=new Uint8Array(h.length+bytes.length);b.set(h);b.set(bytes,h.length);return hex(await crypto.subtle.digest('SHA-1',b))}
 function schedule(s){return s.hearings.filter(h=>!['done','cancelled'].includes(h.status)&&/^\d{4}-\d{2}-\d{2}$/.test(h.date)&&/^([01]\d|2[0-3]):[0-5]\d$/.test(h.time||'')).map(h=>({id:h.id,date:h.date,time:h.time})).filter(h=>h.date>=new Date(Date.now()+4*3600000).toISOString().slice(0,10)).sort((a,b)=>(a.date+a.time+a.id).localeCompare(b.date+b.time+b.id))}
 async function commit(next,a=manifest?.auth,cleanupRef=manifest?.cleanupRef||''){
  const base=head, t=token; if(!base)throw Error('Общая база не открыта.');
  const u=BrowserDB.usage(next.state);if(u.used>LIMIT&&(!data||u.used>=BrowserDB.usage(data.state).used))throw Error('Лимит 100 МБ. Очистите архив.');
  const hearings=schedule(next.state);if(hearings.length>600)throw Error('Для Telegram поддерживается до 600 будущих заседаний.');
  const bytes=enc.encode(JSON.stringify(next)),parts=[],entries=[],chunks=[];
  for(let i=0;i<bytes.length;i+=PART)chunks.push(bytes.subarray(i,i+PART));
  const [remote,baseTree,hashes]=await Promise.all([ref(t),baseTreeCache?Promise.resolve(baseTreeCache):req('/git/commits/'+base,'GET',undefined,t).then(c=>c.tree.sha),Promise.all(chunks.map(blobSha))]);
  if(remote!==base||head!==base||token!==t)throw Error('Данные изменены на другом устройстве. Обновите страницу, затем повторите.');
  baseTreeCache=baseTree;parts.push(...hashes);
  const known=new Set(manifest?.parts||[]),partPath=i=>'registry/part-'+String(i).padStart(4,'0')+'.bin',uploads=new Map();let inlineBytes=0;
  for(let i=0;i<parts.length;i++){
   if(parts[i]===manifest?.parts[i])continue;
   const path=partPath(i),sha=parts[i],b=chunks[i],entry={path,mode:'100644',type:'blob'};
   if(known.has(sha)){entries.push({...entry,sha});continue}
   // Inline UTF-8 data in the tree request for small changes; binary boundary chunks use the blob API.
   let content=null;if(inlineBytes+b.length<=1000000){try{const decoded=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b);if(enc.encode(decoded).length===b.length)content=decoded}catch{}}
   if(content!==null){inlineBytes+=b.length;entries.push({...entry,content})}
   else{entries.push({...entry,sha});if(!uploads.has(sha))uploads.set(sha,b)}
  }
  for(const batch of Array.from(uploads.entries()).reduce((a,v,i)=>(i%4?a[a.length-1].push(v):a.push([v]),a),[])){await Promise.all(batch.map(async ([sha,b])=>{const r=await req('/git/blobs','POST',{content:b64(b),encoding:'base64'},t);if(r.sha!==sha)throw Error('Ошибка проверки сохранённых данных.')}))}
  for(let i=parts.length;i<(manifest?.parts.length||0);i++)entries.push({path:partPath(i),mode:'100644',type:'blob',sha:null});
  const m={version:1,parts,auth:a,cleanupRef,hearings,eveTime:next.config.eveTime,dayTime:next.config.dayTime,updated:Date.now()};
  entries.push({path:MAN,mode:'100644',type:'blob',content:JSON.stringify(m)});
  const tree=await req('/git/trees','POST',{base_tree:baseTree,tree:entries},t);
  const returned=new Map((tree.tree||[]).map(e=>[e.path,e.sha]));
  // GitHub may return only the top-level tree; a returned blob hash must match.
  for(let i=0;i<parts.length;i++){const got=returned.get(partPath(i));if(got&&got!==parts[i])throw Error('Ошибка проверки сохранённых данных.')}
  const c=await req('/git/commits','POST',{message:'Update shared registry',tree:tree.sha,parents:[base]},t);
  if(head!==base||token!==t)throw Error('Сеанс изменён. Войдите снова.');
  await req('/git/refs/heads/'+BRANCH,'PATCH',{sha:c.sha,force:false},t);
  head=c.sha;baseTreeCache=tree.sha;manifest=m;data=next;return result()
 }
 async function refresh(){const h=await ref();if(h!==head){const m=await getManifest(h);if(!m)throw Error('Общая база не найдена.');if(JSON.stringify(m.auth)!==JSON.stringify(manifest.auth)){lock();throw Error('Общий пароль изменён. Войдите снова.');}const d=await download(m);head=h;baseTreeCache='';manifest=m;data=d}return result()}
 async function first(){const h=await ref(''),m=await getManifest(h,'');available=!!m;onlyPassword=!!m?.auth?.portable&&!m.auth.recovery;return available?false:BrowserDB.first()}
 async function login(b){const publicHead=await ref(''),publicManifest=await getManifest(publicHead,'');available=!!publicManifest;if(!available){mode='local';return BrowserDB.api('login',b)}const p=String(b.password||'');let t=String(b.githubToken||'').trim();if(!t&&publicManifest.auth.portable&&!publicManifest.auth.recovery)t=await unwrapToken(p,publicManifest.auth.portable);if(!t)t=await recalled(p);if(!t){try{if(!(await BrowserDB.first())){await BrowserDB.api('login',{password:p});const n=await BrowserDB.api('notify-config');t=String(n.token||'').trim()}}catch{}finally{BrowserDB.lock()}}checkToken(t);const h=await ref(t),m=await getManifest(h,t);if(!m)throw Error('Общая база ещё не создана.');if(m.auth.recovery===true){if(!String(b.githubToken||'').trim())throw Error('Для восстановления введите новый GitHub-токен вручную.');if(p.length<8)throw Error('Пароль должен содержать не менее 8 символов.');const d=await download(m,t);token=t;head=h;manifest=m;data=d;try{await commit(d,await auth(p,t,true));mode='shared';onlyPassword=true;await Promise.all([remember(p,t),saveSession()]);return {ok:true}}catch(e){lock();throw e}}if(await verifier(p,t,m.auth.salt)!==m.auth.verifier)throw Error('Неверный общий пароль или токен. Используйте тот же токен, что на первом устройстве.');const d=await download(m,t);token=t;head=h;manifest=m;data=d;try{if(!m.auth.portable){const portable=await wrapToken(p,t);await commit(d,{...m.auth,portable})}onlyPassword=true;mode='shared';await Promise.all([remember(p,t),saveSession()]);return {ok:true}}catch(e){lock();throw e}}
 async function migrate(b){if(mode==='shared')throw Error('Общая база уже подключена.');if(String(b.password||'').length<8)throw Error('Введите текущий пароль от 8 символов.');await BrowserDB.api('login',{password:b.password});const s=await BrowserDB.api('state'),cfg=await BrowserDB.api('settings'),n=await BrowserDB.api('notify-config'),t=String(b.token||n.token||'').trim();checkToken(t);const h=await ref(t);if(await getManifest(h,t))throw Error('Общая база уже существует. Она не будет перезаписана.');token=t;head=h;manifest=null;try{const d={state:BrowserDB.normalize(s.state),config:cleanConfig(cfg,n)};await commit(d,await auth(b.password,t,true));await remember(b.password,t);available=true;onlyPassword=true;mode='shared';await saveSession();return result()}catch(e){token='';head='';manifest=null;data=null;throw e}}
 function lock(){clearSession();BrowserDB.lock();token='';head='';baseTreeCache='';manifest=null;data=null;mode='local'}
 async function call(path,b){if(path==='login')return login(b);if(path==='logout'){lock();return {ok:true}}if(path==='migrate')return migrate(b);if(path==='cached-state')return mode==='shared'?result():BrowserDB.api('state');if(mode!=='shared')return BrowserDB.api(path,b);if(path==='state'){if(!b)return refresh();if(b.rev!==head)throw Error('Данные изменились. Обновите страницу.');return commit({...data,state:BrowserDB.normalize(b.state)})}
 if(path==='settings'){if(!b)return {offset:data.config.offset,reminders:[...data.config.reminders]};if(!Number.isInteger(+b.offset)||Math.abs(+b.offset)>840||!Array.isArray(b.reminders)||b.reminders.some(n=>!Number.isInteger(n)||n<1||n>525600))throw Error('Некорректные настройки.');return commit({...data,config:{...data.config,offset:+b.offset,reminders:[...new Set(b.reminders)]}})}
 if(path==='notify-config'){if(!b)return {eveTime:data.config.eveTime,dayTime:data.config.dayTime};return commit({...data,config:{...data.config,eveTime:eve(b.eveTime),dayTime:day(b.dayTime)}})}
 if(path==='notify-test'){await req('/actions/workflows/planing-notify.yml/dispatches','POST',{ref:'main',inputs:{mode:'test',payload:''}});return {ok:true}}
 if(path==='password'){if(await verifier(String(b.old||''),token,manifest.auth.salt)!==manifest.auth.verifier)throw Error('Неверный текущий пароль.');if(String(b.new||'').length<8)throw Error('Новый пароль — не менее 8 символов.');await commit(data,await auth(b.new,token,true));await remember(b.new,token);lock();return {ok:true}}
 if(path==='clean-archive'){if(b.rev!==head)throw Error('Данные изменились.');const s=structuredClone(data.state),a=new Set(s.clients.filter(c=>c.archived).map(c=>c.id)),targets=new Set(s.tasks.filter(t=>a.has(t.client)&&t.date<=b.cutoff&&(b.include_open||t.done)).map(t=>t.id));if(!targets.size||targets.size!==b.count)throw Error('Список задач изменился.');s.tasks=s.tasks.filter(t=>!targets.has(t.id));const r=await commit({...data,state:s},manifest.auth,head);return {...r,removed:targets.size}}
 if(path==='logs')return [];throw Error('Неизвестная операция.')}
 function api(path,b){const run=queue.then(()=>call(path,b));queue=run.catch(()=>{});return run}
 async function snapshot(before=false){if(mode!=='shared')return BrowserDB.snapshot(before);if(!before)return {version:2,state:structuredClone(data.state)};if(!manifest.cleanupRef)throw Error('Копии до очистки ещё нет.');const m=await getManifest(manifest.cleanupRef);return {version:2,state:(await download(m)).state}}
 async function copyToken(){if(mode!=='shared'||!token)throw Error('Сначала войдите в общую базу.');await navigator.clipboard.writeText(token)}
 return {api,first,lock,snapshot,copyToken,restoreSession,touchSession,passwordOnly:()=>onlyPassword,shared:()=>mode==='shared',available:()=>available};
})();
