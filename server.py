import os, json, sqlite3, hashlib, hmac, secrets, time, threading, datetime as dt, urllib.request, urllib.error, webbrowser, io, zipfile, re
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from xml.sax.saxutils import escape
BASE=Path(__file__).resolve().parent
DATA=Path(os.environ.get('PRAVO_DATA', str(BASE/'Данные'))); DATA.mkdir(parents=True,exist_ok=True)
DB=DATA/'реестр.sqlite3'; LOCK=threading.RLock(); SESS={}; PORT=int(os.environ.get('PORT','8765')); DOMAIN=os.environ.get('PRAVO_DOMAIN','').strip(); WEB=bool(DOMAIN); LIMIT=100_000_000; ATTEMPTS=[]
HOSTS={DOMAIN} if WEB else {f'127.0.0.1:{PORT}',f'localhost:{PORT}'}
ORIGINS={'https://'+DOMAIN} if WEB else {'http://'+h for h in HOSTS}
COOKIE_SECURE='; Secure' if WEB else ''
if WEB and not re.fullmatch(r'[A-Za-z0-9.-]+',DOMAIN):raise RuntimeError('PRAVO_DOMAIN: требуется доменное имя без схемы')
DEFAULT={'clients':[],'tasks':[],'hearings':[],'events':[],'routes':[],'steps':[]}
INIT_SALT='9af96068044e8d7a0c54ebe0ea997b4e'; INIT_HASH='a829ff902d3400619465c5d267f14bb0ddcef3358ded2f038e0c659f13faf6e3'
def conn():
 c=sqlite3.connect(DB,timeout=15); c.row_factory=sqlite3.Row; return c
def init():
 auth={'salt':INIT_SALT,'hash':INIT_HASH}
 if WEB:
  pw=os.environ.get('PRAVO_INITIAL_PASSWORD','')
  if len(pw)<16 or pw in ('pravo888','REPLACE_WITH_A_UNIQUE_RANDOM_PASSWORD'):raise RuntimeError('Для сайта требуется PRAVO_INITIAL_PASSWORD от 16 символов')
  salt=secrets.token_hex(16);auth={'salt':salt,'hash':hashlib.pbkdf2_hmac('sha256',pw.encode(),bytes.fromhex(salt),300000).hex()}
 with conn() as c:
  c.executescript('CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT NOT NULL); CREATE TABLE IF NOT EXISTS logs(k TEXT PRIMARY KEY, ts TEXT, status TEXT, detail TEXT);')
  for k,v in {'state':DEFAULT,'rev':0,'settings':{'token':'','chat':'','offset':240,'reminders':[4320,1440,180,60],'include_name':False},'auth':auth}.items(): c.execute('INSERT OR IGNORE INTO kv VALUES (?,?)',(k,json.dumps(v,ensure_ascii=False)))
 if WEB and checkpw('pravo888'):put('auth',auth)
 # Preserve the pre-upgrade database before the first migration.
 old=get('state'); new=normalize(json.loads(json.dumps(old)))
 if new!=old:
  target=DATA/'До обновления 1.2.sqlite3'
  if not target.exists():
   with conn() as a,sqlite3.connect(target) as b:a.backup(b)
  put('state',new);put('rev',get('rev')+1)
def normalize(s):
 if not isinstance(s,dict):raise ValueError('Некорректная структура реестра')
 if set(s)=={'clients','tasks','hearings','events'}:
  s['routes']=[];s['steps']=[]
  for t in s['tasks']:
   t['due']=t['date']
   try:t['date']=dt.datetime.fromisoformat(t['created']).astimezone(dt.timezone(dt.timedelta(minutes=get('settings')['offset']))).date().isoformat()
   except (ValueError,TypeError,KeyError):pass
   t.setdefault('assignee','')
 for c in s.get('clients',[]):
  c.setdefault('archived',False);c.setdefault('archivedDate','')
 for t in s.get('tasks',[]):
  for k in ('due','assignee','route','step'):t.setdefault(k,'')
 return s
def get(k):
 with conn() as c:return json.loads(c.execute('SELECT v FROM kv WHERE k=?',(k,)).fetchone()[0])
def put(k,v):
 with conn() as c:c.execute('UPDATE kv SET v=? WHERE k=?',(json.dumps(v,ensure_ascii=False),k))
def stamp():return dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')
def localnow(s):return dt.datetime.now(dt.timezone(dt.timedelta(minutes=s['offset'])))
def checkpw(p):
 a=get('auth');return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(a['salt']),300000).hex(),a['hash'])
def validate_state(s):
 if not isinstance(s,dict) or set(s)!=set(DEFAULT): raise ValueError('Некорректная структура реестра')
 ids={}
 for k in DEFAULT:
  if not isinstance(s[k],list):raise ValueError('Некорректный список')
  ids[k]=set()
  for x in s[k]:
   if not isinstance(x,dict) or not isinstance(x.get('id'),str) or not x['id'] or x['id'] in ids[k]:raise ValueError('Некорректный или повторный ID')
   ids[k].add(x['id'])
   for field in (['name'] if k=='clients' else ['name','date']):
    if not isinstance(x.get(field),str) or not x[field].strip():raise ValueError('Не заполнено обязательное поле')
   if k!='clients':dt.date.fromisoformat(x['date'])
   else:
    if not isinstance(x.get('archived',False),bool):raise ValueError('Некорректный архивный статус')
    if x.get('archivedDate'):dt.date.fromisoformat(x['archivedDate'])
   if k=='hearings':dt.time.fromisoformat(x.get('time','')); assert x.get('client')
 for k in ['tasks','hearings','events','routes']:
  for x in s[k]:
   if (k!='events' or x.get('client')) and x.get('client') not in ids['clients']:raise ValueError('Клиент не найден')
 routes={x['id']:x for x in s['routes']};steps={x['id']:x for x in s['steps']}
 for r in routes.values():
  if r.get('status') not in ('active','closed'):raise ValueError('Некорректный статус дела')
 for x in steps.values():
  if x.get('route') not in routes:raise ValueError('Дело не найдено')
  if x.get('type') not in ('outgoing','incoming','claim','other'):raise ValueError('Некорректный вид действия')
  if x.get('expected'):dt.date.fromisoformat(x['expected'])
  parent=x.get('parent');seen={x['id']}
  while parent:
   if parent in seen or parent not in steps or steps[parent]['route']!=x['route']:raise ValueError('Некорректная связь действий')
   seen.add(parent);parent=steps[parent].get('parent')
 for t in s['tasks']:
  if t.get('due'):dt.date.fromisoformat(t['due'])
  if t.get('completed'):dt.date.fromisoformat(t['completed'][:10])
  if not isinstance(t.get('assignee',''),str):raise ValueError('Некорректный исполнитель')
  if t.get('route') and (t['route'] not in routes or routes[t['route']]['client']!=t['client']):raise ValueError('Дело не соответствует клиенту')
  if t.get('step') and (t['step'] not in steps or steps[t['step']]['route']!=t.get('route')):raise ValueError('Связанное действие не найдено')
 return s
def state_size(s):return len(json.dumps(s,ensure_ascii=False,separators=(',',':')).encode('utf-8'))
def usage(s):
 archived={c['id'] for c in s['clients'] if c.get('archived')}
 return {'used':state_size(s),'limit':LIMIT,'archive_tasks':state_size({'tasks':[t for t in s['tasks'] if t['client'] in archived]})-len(b'{"tasks":[]}'),'db_bytes':DB.stat().st_size if DB.exists() else 0}
def save(s,rev):
 s=normalize(s);validate_state(s)
 with LOCK,conn() as c:
  old=json.loads(c.execute("SELECT v FROM kv WHERE k='rev'").fetchone()[0]);
  if rev!=old:raise ValueError('Данные изменились в другом окне. Обновите страницу.')
  previous=json.loads(c.execute("SELECT v FROM kv WHERE k='state'").fetchone()[0]);size=state_size(s)
  if size>LIMIT and size>=state_size(previous):raise ValueError('Лимит 100 МБ достигнут. Удалите старые архивные задачи или другие ненужные записи.')
  c.execute("UPDATE kv SET v=? WHERE k='state'",(json.dumps(s,ensure_ascii=False,separators=(',',':')),));c.execute("UPDATE kv SET v=? WHERE k='rev'",(str(old+1),));return old+1
def clean_archive(cutoff,include_open,rev,expected):
 dt.date.fromisoformat(cutoff)
 with LOCK:
  if rev!=get('rev'):raise ValueError('Данные изменились. Обновите страницу.')
  s=get('state');archived={c['id'] for c in s['clients'] if c.get('archived')}
  targets={t['id'] for t in s['tasks'] if t['client'] in archived and t['date']<=cutoff and (include_open or t.get('done'))}
  if not targets or len(targets)!=expected:raise ValueError('Список для удаления изменился или пуст. Повторите проверку.')
  target=DATA/'Перед очисткой.sqlite3'
  with conn() as a,sqlite3.connect(target) as b:a.backup(b)
  s['tasks']=[t for t in s['tasks'] if t['id'] not in targets];r=save(s,rev)
  return {'state':s,'rev':r,'usage':usage(s),'removed':len(targets)}
def log(k,status,detail):
 with conn() as c:c.execute('INSERT OR REPLACE INTO logs VALUES (?,?,?,?)',(k,stamp(),status,str(detail)[:500]))
def send(s,msg):
 if not s['token'] or not s['chat']:raise ValueError('Укажите токен бота и Chat ID')
 if not re.fullmatch(r'\d+:[A-Za-z0-9_-]+',s['token']):raise ValueError('Некорректный токен')
 data=json.dumps({'chat_id':s['chat'],'text':msg}).encode()
 try:
  with urllib.request.urlopen(urllib.request.Request('https://api.telegram.org/bot'+s['token']+'/sendMessage',data=data,headers={'Content-Type':'application/json'}),timeout=15) as r: res=json.load(r)
 except urllib.error.HTTPError as e:raise ValueError('Telegram: HTTP '+str(e.code)) from None
 except Exception:raise ValueError('Нет соединения с Telegram') from None
 if not res.get('ok'):raise ValueError('Telegram отклонил сообщение')
 return res['result']['message_id']
def backup():
 folder=DATA/'Резервные копии';folder.mkdir(exist_ok=True);target=folder/(dt.date.today().isoformat()+'.sqlite3')
 if not target.exists():
  with LOCK,conn() as a,sqlite3.connect(target) as b:a.backup(b)
  for p in sorted(folder.glob('*.sqlite3'))[:-30]:p.unlink()
def worker():
 while True:
  try:
   backup(); s=get('settings'); now=localnow(s)
   if s['token'] and s['chat']:
    state=get('state'); names={x['id']:x['name'] for x in state['clients']}
    for h in state['hearings']:
     if h.get('status','planned')!='planned':continue
     when=dt.datetime.fromisoformat(h['date']+'T'+h['time']).replace(tzinfo=now.tzinfo); left=(when-now).total_seconds()/60
     if left<=0:continue
     due=[]
     for m in s['reminders']:
      if left<=m:
       k=f"{h['id']}:{h['date']}:{h['time']}:{m}"
       with conn() as c:r=c.execute('SELECT status,ts FROM logs WHERE k=?',(k,)).fetchone()
       if not r or (r['status']=='error' and (dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(r['ts'])).total_seconds()>120):due.append((m,k))
     if not due:continue
     # If machine was off, only send the nearest due reminder; mark older ones skipped on success.
     m,k=min(due)
     msg=f"⚖ Судебное заседание\n{h['date'][8:10]}.{h['date'][5:7]}.{h['date'][:4]} в {h['time']}\nДо начала: {max(1,int(left+0.999))} мин."
     if s.get('include_name'):msg+='\nКлиент: '+names.get(h['client'],'')+'\n'+h.get('court','')+'\nДело: '+h.get('case','')
     else:msg+='\nПодробности — в реестре.'
     try:
      mid=send(s,msg);log(k,'sent','Message ID: '+str(mid))
      for _,other in due:
       if other!=k:log(other,'skipped','Пропущено: отправлено ближайшее напоминание')
     except Exception as e:log(k,'error',str(e))
  except Exception as e: print('Фоновая проверка:',type(e).__name__,flush=True)
  time.sleep(20)
def xml_text(v):
 return escape(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]","",str(v)))
def xlsx(state):
 names={c['id']:c['name'] for c in state['clients']}
 archived={c['id']:c.get('archived',False) for c in state['clients']}
 routes={r['id']:r['name'] for r in state['routes']}; steps={x['id']:x['name'] for x in state['steps']}
 sheets=[('Задачи',[['Дата постановки','ФИО клиента','Задача','Исполнитель','Срок исполнения','Статус','Дата завершения','Примечание','Дело','Связанное действие','Реестр / архив']]+[[t['date'],names.get(t['client'],''),t['name'],t.get('assignee',''),t.get('due',''),'Завершено' if t.get('done') else 'В работе',t.get('completed',''),t.get('note',''),routes.get(t.get('route'),''),steps.get(t.get('step'),''),'Архив' if archived.get(t['client']) else 'Реестр'] for t in state['tasks']]),('Судебные заседания',[['Дата','Время','ФИО клиента','Наименование','Суд','Дело','Судья','Статус','Примечание']]+[[h['date'],h['time'],names.get(h['client'],''),h['name'],h.get('court',''),h.get('case',''),h.get('judge',''),{'planned':'Назначено','done':'Проведено','cancelled':'Отменено'}.get(h.get('status'),'Назначено'),h.get('note','')] for h in state['hearings']]),('Клиенты',[['ФИО','Реестр / архив','Дата архивации']]+[[c['name'],'Архив' if c.get('archived') else 'Реестр',c.get('archivedDate','')] for c in state['clients']]),('События',[['Дата','Время','ФИО','Событие','Примечание']]+[[e['date'],e.get('time',''),names.get(e.get('client'),''),e['name'],e.get('note','')] for e in state['events']]),('Дела',[['ФИО','Дело','Дата открытия','Статус','Примечание']]+[[names.get(r['client'],''),r['name'],r['date'],'Закрыто' if r.get('status')=='closed' else 'В работе',r.get('note','')] for r in state['routes']]),('Переписка',[['Дело','Дата','Вид','Действие','Орган','Номер документа','Ожидаемый ответ','Связано с','Содержание']]+[[routes.get(x['route'],''),x['date'],{'outgoing':'Исходящее','incoming':'Ответ','claim':'Иск','other':'Иное'}.get(x['type'],''),x['name'],x.get('org',''),x.get('docno',''),x.get('expected',''),steps.get(x.get('parent'),''),x.get('note','')] for x in state['steps']])]

 out=io.BytesIO();ns='http://schemas.openxmlformats.org/spreadsheetml/2006/main'; rel='http://schemas.openxmlformats.org/officeDocument/2006/relationships'; pkg='http://schemas.openxmlformats.org/package/2006/relationships'
 with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
  z.writestr('[Content_Types].xml','<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'+''.join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for i in range(1,len(sheets)+1))+'</Types>')
  z.writestr('_rels/.rels',f'<Relationships xmlns="{pkg}"><Relationship Id="rId1" Type="{rel}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
  z.writestr('xl/workbook.xml',f'<workbook xmlns="{ns}" xmlns:r="{rel}"><sheets>'+''.join(f'<sheet name="{n}" sheetId="{i}" r:id="rId{i}"/>' for i,(n,_) in enumerate(sheets,1))+'</sheets></workbook>')
  z.writestr('xl/_rels/workbook.xml.rels',f'<Relationships xmlns="{pkg}">'+''.join(f'<Relationship Id="rId{i}" Type="{rel}/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in range(1,len(sheets)+1))+'</Relationships>')
  for i,(_,rows) in enumerate(sheets,1):
   xml=[]
   for j,row in enumerate(rows,1):
    cells=''.join(f'<c r="{chr(65+k)}{j}" t="inlineStr"><is><t xml:space="preserve">{xml_text(v)}</t></is></c>' for k,v in enumerate(row));xml.append(f'<row r="{j}">{cells}</row>')
   z.writestr(f'xl/worksheets/sheet{i}.xml',f'<worksheet xmlns="{ns}"><sheetData>'+''.join(xml)+'</sheetData></worksheet>')
 return out.getvalue()
class Handler(BaseHTTPRequestHandler):
 def setup(self):
  super().setup();self.connection.settimeout(60)
 def log_message(self,*a):pass
 def response(self,b,ctype='application/json; charset=utf-8',code=200,headers=None):
  if not isinstance(b,bytes):b=json.dumps(b,ensure_ascii=False).encode()
  self.send_response(code);self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(len(b)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Referrer-Policy','no-referrer');self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
  for k,v in (headers or {}).items():self.send_header(k,v)
  self.end_headers();self.wfile.write(b)
 def session(self):
  try:c=SimpleCookie(self.headers.get('Cookie',''));sid=c['sid'].value;return sid if SESS.get(sid,0)>time.time() else None
  except Exception:return None
 def do_GET(self):
  if self.headers.get('Host') not in HOSTS:return self.response({'error':'Недопустимый адрес'},code=403)
  p=self.path.split('?')[0]
  if p in ['/','/app.js','/style.css']:
   file,typ={'/':('index.html','text/html'),'/app.js':('app.js','application/javascript'),'/style.css':('style.css','text/css')}[p];return self.response((BASE/file).read_bytes(),typ+'; charset=utf-8')
  if not self.session():return self.response({'error':'Необходим вход'},code=401)
  if p=='/api/state':
   with LOCK:
    st=get('state');return self.response({'state':st,'rev':get('rev'),'usage':usage(st),'web':WEB})
  if p=='/api/settings':
   s=get('settings');s['token_set']=bool(s.pop('token'));return self.response(s)
  if p=='/api/logs':
   with conn() as c:return self.response([dict(x) for x in c.execute('SELECT * FROM logs ORDER BY ts DESC LIMIT 200')])
  if p=='/api/export':return self.response(xlsx(get('state')),'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',headers={'Content-Disposition':'attachment; filename="registry.xlsx"'})
  if p=='/api/backup':return self.response({'state':get('state'),'version':2},headers={'Content-Disposition':'attachment; filename="backup.json"'})
  return self.response({'error':'Не найдено'},code=404)
 def do_POST(self):
  if self.headers.get('Host') not in HOSTS or self.headers.get('Origin') not in ORIGINS or self.headers.get('X-Local-App')!='1':return self.response({'error':'Недопустимый запрос'},code=403)
  try:
   n=int(self.headers.get('Content-Length',0));
   if n<0 or n>150*1024*1024:raise ValueError('Файл слишком большой')
   b=json.loads(self.rfile.read(n));p=self.path
   if p=='/api/login':
    with LOCK:
     now=time.time();ATTEMPTS[:]=[t for t in ATTEMPTS if now-t<300]
     if len(ATTEMPTS)>=15:return self.response({'error':'Слишком много попыток. Повторите через 5 минут.'},code=429)
     ATTEMPTS.append(now)
    if not checkpw(str(b.get('password',''))):time.sleep(1);return self.response({'error':'Неверный пароль'},code=401)
    with LOCK:ATTEMPTS.clear()
    sid=secrets.token_urlsafe(32);SESS[sid]=time.time()+86400;return self.response({'ok':True},headers={'Set-Cookie':f'sid={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400'+COOKIE_SECURE})
   sid=self.session()
   if not sid:return self.response({'error':'Необходим вход'},code=401)
   if p=='/api/logout':SESS.pop(sid,None);return self.response({'ok':True},headers={'Set-Cookie':'sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict'+COOKIE_SECURE})
   if p=='/api/state':
    updated=normalize(b['state']);return self.response({'rev':save(updated,b['rev']),'state':updated,'usage':usage(updated)})
   if p=='/api/clean-archive':return self.response(clean_archive(b['cutoff'],b.get('include_open') is True,b['rev'],b['count']))
   if p=='/api/settings':
    s=get('settings');s['chat']=str(b.get('chat','')).strip();s['offset']=int(b['offset']);s['reminders']=sorted(set(int(x) for x in b['reminders']),reverse=True);s['include_name']=bool(b.get('include_name'))
    if not -720<=s['offset']<=840 or any(not 1<=x<=43200 for x in s['reminders']):raise ValueError('Проверьте часовой пояс и интервалы')
    if b.get('clear_token'):s['token']=''
    elif b.get('token'):s['token']=str(b['token']).strip()
    if s['token'] and not re.fullmatch(r'\d+:[A-Za-z0-9_-]+',s['token']):raise ValueError('Некорректный токен')
    put('settings',s);return self.response({'ok':True})
   if p=='/api/test':
    mid=send(get('settings'),'Право | Контроль задач\nТестовое уведомление. Подключение работает.');log('test:'+secrets.token_hex(8),'sent','Message ID: '+str(mid));return self.response({'id':mid})
   if p=='/api/password':
    if not checkpw(str(b.get('old',''))):raise ValueError('Неверный текущий пароль')
    new=str(b.get('new',''))
    if len(new)<(16 if WEB else 8):raise ValueError('Минимум '+str(16 if WEB else 8)+' символов')
    salt=secrets.token_hex(16);put('auth',{'salt':salt,'hash':hashlib.pbkdf2_hmac('sha256',new.encode(),bytes.fromhex(salt),300000).hex()});SESS.clear();return self.response({'ok':True})
   return self.response({'error':'Не найдено'},code=404)
  except (ValueError,KeyError,TypeError,AssertionError) as e:return self.response({'error':str(e) or 'Некорректные данные'},code=400)
  except Exception as e:print(type(e).__name__,flush=True);return self.response({'error':'Внутренняя ошибка'},code=500)
if __name__=='__main__':
 init();server=ThreadingHTTPServer((os.environ.get('PRAVO_BIND','127.0.0.1'),PORT),Handler);threading.Thread(target=worker,daemon=True).start(); print(f'Право: http://127.0.0.1:{PORT}\nДля напоминаний оставьте это окно открытым.',flush=True)
 if not WEB and '--no-browser' not in __import__('sys').argv:threading.Timer(.6,lambda:webbrowser.open(f'http://127.0.0.1:{PORT}')).start()
 try:server.serve_forever()
 except KeyboardInterrupt:pass
