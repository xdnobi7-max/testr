import os, sqlite3, json, hmac, hashlib, secrets, time
from datetime import datetime, timezone
from aiohttp import web

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get('DATABASE_PATH', os.path.join(BASE, 'data', 'rbc.sqlite3'))
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', '')
SESSION_SECRET = os.environ.get('SESSION_SECRET', '')
COOKIE = 'rbc_session'

SCHEMA = '''
CREATE TABLE IF NOT EXISTS players(
 id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT UNIQUE NOT NULL,
 nickname TEXT NOT NULL, region TEXT NOT NULL DEFAULT 'IND', level INTEGER NOT NULL DEFAULT 1,
 xp INTEGER NOT NULL DEFAULT 0, clan TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'Active',
 notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS logs(
 id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, message TEXT NOT NULL,
 created_at TEXT NOT NULL
);
'''
def db():
 c=sqlite3.connect(DB_PATH); c.row_factory=sqlite3.Row; c.executescript(SCHEMA); return c

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def log(kind, message):
 with db() as c: c.execute('INSERT INTO logs(kind,message,created_at) VALUES(?,?,?)',(kind,message[:300],now()))
def sign(value):
 sig=hmac.new(SESSION_SECRET.encode(),value.encode(),hashlib.sha256).hexdigest()
 return value+'.'+sig

def valid_session(request):
 raw=request.cookies.get(COOKIE,'')
 if '.' not in raw or not SESSION_SECRET: return False
 value,sig=raw.rsplit('.',1)
 expected=hmac.new(SESSION_SECRET.encode(),value.encode(),hashlib.sha256).hexdigest()
 try: return hmac.compare_digest(sig,expected) and int(value)>int(time.time())
 except: return False

@web.middleware
async def auth_middleware(request, handler):
 if request.path in ('/login','/health') or request.path.startswith('/static/'):
  return await handler(request)
 if not valid_session(request):
  if request.path.startswith('/api/'): return web.json_response({'error':'Authentication required'},status=401)
  raise web.HTTPFound('/login')
 return await handler(request)

LOGIN='''<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>RBC Login</title><style>body{margin:0;background:#070b16;color:#eef5ff;font:15px system-ui;display:grid;place-items:center;min-height:100vh}.box{width:min(360px,86vw);background:#111a2d;padding:28px;border:1px solid #263b5e;border-radius:18px}h1{color:#59d8ff}input,button{box-sizing:border-box;width:100%;padding:13px;margin-top:12px;border-radius:9px;border:1px solid #334765;background:#081222;color:white}button{background:#26b8e6;color:#04101a;font-weight:800;cursor:pointer}.err{color:#ff8c8c}</style></head><body><form class="box" method="post"><h1>RBC SQUAD</h1><p>Secure dashboard login</p><input name="password" type="password" placeholder="Admin password" required autofocus><button>Sign in</button><p class="err">{error}</p></form></body></html>'''

INDEX=r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RBC Squad Control</title><style>
:root{color-scheme:dark;--bg:#070b16;--card:#111a2d;--line:#263854;--cyan:#59d8ff;--muted:#93a4bd;--green:#4ade80;--red:#fb7185}*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 10% 0%,#102440 0,transparent 45%),var(--bg);color:#edf5ff;font:14px system-ui}.wrap{max-width:1180px;margin:auto;padding:22px}.top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:22px}.brand{font-size:22px;font-weight:900;letter-spacing:1px;color:var(--cyan)}.sub{color:var(--muted);font-size:12px}.btn{border:1px solid #31516e;background:#13243a;color:#dff8ff;padding:10px 14px;border-radius:9px;cursor:pointer;font-weight:700}.btn.primary{background:var(--cyan);color:#06111c;border:0}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.card{background:linear-gradient(145deg,#121f35,#0d1628);border:1px solid var(--line);border-radius:15px;padding:17px}.label{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:1px}.num{font-size:27px;font-weight:850;margin-top:6px}.section{margin-top:16px}.head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px}.head h2{font-size:15px;letter-spacing:1px}.tablewrap{overflow:auto}table{width:100%;border-collapse:collapse;min-width:720px}th,td{text-align:left;padding:12px;border-bottom:1px solid #24334b}th{font-size:11px;color:var(--muted);text-transform:uppercase}td{font-size:13px}.tag{padding:4px 8px;border-radius:30px;background:#173b36;color:var(--green);font-size:11px}.tag.inactive{background:#3b2330;color:#ff9db0}.actions{display:flex;gap:6px}.small{padding:6px 9px;font-size:11px}.formgrid{display:grid;grid-template-columns:repeat(4,1fr);gap:9px}input,select,textarea{width:100%;background:#081222;border:1px solid #30425e;color:white;border-radius:8px;padding:11px;min-width:0}textarea{grid-column:1/-1;min-height:65px}.logs{max-height:220px;overflow:auto;color:#b7c8df;font:12px ui-monospace,monospace}.log{padding:8px 0;border-bottom:1px solid #1d2a40}.modal{display:none;position:fixed;inset:0;background:#000b;place-items:center;padding:16px}.modal .card{width:min(700px,100%)}.hint{color:var(--muted);font-size:11px;margin-top:8px}.danger{color:var(--red)}@media(max-width:800px){.grid{grid-template-columns:repeat(2,1fr)}.formgrid{grid-template-columns:repeat(2,1fr)}}@media(max-width:480px){.wrap{padding:14px}.grid{gap:8px}.card{padding:13px}.num{font-size:23px}.formgrid{grid-template-columns:1fr}}
</style></head><body><main class="wrap"><header class="top"><div><div class="brand">RBC SQUAD <span style="color:#fff">/ CONTROL</span></div><div class="sub">Player records · Clan XP ledger · Activity history</div></div><div><button class="btn" onclick="location.href='/logout'">Logout</button></div></header>
<section class="grid"><div class="card"><div class="label">Players tracked</div><div class="num" id="total">0</div></div><div class="card"><div class="label">Active players</div><div class="num" id="active">0</div></div><div class="card"><div class="label">Total recorded XP</div><div class="num" id="xp">0</div></div><div class="card"><div class="label">Regions</div><div class="num" id="regions">0</div></div></section>
<section class="card section"><div class="head"><h2>ADD / UPDATE PLAYER</h2><button class="btn primary" onclick="savePlayer()">Save record</button></div><div class="formgrid"><input id="uid" placeholder="Player UID *"><input id="nickname" placeholder="Nickname *"><select id="region"><option>IND</option><option>BD</option><option>SG</option><option>BR</option><option>US</option><option>ME</option><option>PK</option><option>OTHER</option></select><input id="level" type="number" min="1" value="1" placeholder="Level"><input id="playerxp" type="number" min="0" value="0" placeholder="XP"><input id="clan" placeholder="Clan name / ID"><select id="status"><option>Active</option><option>Inactive</option><option>Pending</option></select><input id="notes" placeholder="Notes (optional)"></div><div class="hint">Records are manually maintained. No game passwords, tokens or automated game actions are stored.</div></section>
<section class="card section"><div class="head"><h2>PLAYER DIRECTORY</h2><div><input id="search" placeholder="Search UID / nickname / clan" oninput="renderPlayers()" style="width:min(260px,55vw)"> <button class="btn" onclick="exportCSV()">Export CSV</button></div></div><div class="tablewrap"><table><thead><tr><th>UID</th><th>Nickname</th><th>Region</th><th>Level</th><th>XP</th><th>Clan</th><th>Status</th><th>Actions</th></tr></thead><tbody id="players"></tbody></table></div></section>
<section class="card section"><div class="head"><h2>ACTIVITY LOG</h2><button class="btn small" onclick="loadAll()">Refresh</button></div><div id="logs" class="logs">Loading…</div></section>
</main><script>
let data=[];const $=id=>document.getElementById(id);const n=x=>Number(x||0).toLocaleString('en-IN');
async function api(url,opts={}){let r=await fetch(url,{headers:{'Content-Type':'application/json'},...opts});if(r.status===401){location.href='/login';throw Error('Login expired')}let j=await r.json();if(!r.ok)throw Error(j.error||'Request failed');return j}
async function loadAll(){try{let s=await api('/api/stats');data=s.players;$('total').textContent=n(s.total);$('active').textContent=n(s.active);$('xp').textContent=n(s.total_xp);$('regions').textContent=n(s.regions);renderPlayers();$('logs').innerHTML=s.logs.map(x=>`<div class="log">[${new Date(x.created_at).toLocaleString()}] <b>${esc(x.kind)}</b> — ${esc(x.message)}</div>`).join('')||'No activity yet.'}catch(e){alert(e.message)}}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function renderPlayers(){let q=$('search').value.toLowerCase();let rows=data.filter(p=>[p.uid,p.nickname,p.clan].join(' ').toLowerCase().includes(q));$('players').innerHTML=rows.map(p=>`<tr><td>${esc(p.uid)}</td><td><b>${esc(p.nickname)}</b></td><td>${esc(p.region)}</td><td>${p.level}</td><td>${n(p.xp)}</td><td>${esc(p.clan||'—')}</td><td><span class="tag ${p.status==='Active'?'':'inactive'}">${esc(p.status)}</span></td><td><div class="actions"><button class="btn small" onclick="editPlayer('${esc(p.uid)}')">Edit</button><button class="btn small danger" onclick="delPlayer('${esc(p.uid)}')">Delete</button></div></td></tr>`).join('')||'<tr><td colspan="8">No matching records.</td></tr>'}
function editPlayer(uid){let p=data.find(x=>x.uid===uid);if(!p)return;['uid','nickname','region','level','clan','status','notes'].forEach(k=>$(k).value=p[k]??'');$('playerxp').value=p.xp}
async function savePlayer(){let p={};['uid','nickname','region','clan','status','notes'].forEach(k=>p[k]=$(k).value.trim());p.level=Number($('level').value);p.xp=Number($('playerxp').value);try{await api('/api/players',{method:'POST',body:JSON.stringify(p)});['uid','nickname','clan','notes'].forEach(k=>$(k).value='');$('level').value=1;$('playerxp').value=0;await loadAll()}catch(e){alert(e.message)}}
async function delPlayer(uid){if(!confirm('Delete player '+uid+'?'))return;try{await api('/api/players/'+encodeURIComponent(uid),{method:'DELETE'});await loadAll()}catch(e){alert(e.message)}}
function exportCSV(){let rows=[['uid','nickname','region','level','xp','clan','status','notes'],...data.map(p=>[p.uid,p.nickname,p.region,p.level,p.xp,p.clan,p.status,p.notes])];let csv=rows.map(r=>r.map(v=>'"'+String(v??'').replaceAll('"','""')+'"').join(',')).join('\n');let a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));a.download='rbc-players.csv';a.click()}
loadAll();setInterval(loadAll,30000);
</script></body></html>'''

async def login_get(r): return web.Response(text=LOGIN.replace('{error}',''),content_type='text/html')
async def login_post(r):
 data=await r.post(); pw=data.get('password','')
 if not ADMIN_PASSWORD or not SESSION_SECRET: return web.Response(text=LOGIN.replace('{error}','Server admin secrets are not configured.'),content_type='text/html',status=503)
 if not hmac.compare_digest(pw,ADMIN_PASSWORD): return web.Response(text=LOGIN.replace('{error}','Incorrect password.'),content_type='text/html',status=401)
 token=sign(str(int(time.time())+86400)); resp=web.HTTPFound('/')
 resp.set_cookie(COOKIE,token,httponly=True,secure=os.environ.get('COOKIE_SECURE','1')=='1',samesite='Strict',max_age=86400)
 raise resp
async def logout(r):
 resp=web.HTTPFound('/login');resp.del_cookie(COOKIE);raise resp
async def index(r): return web.Response(text=INDEX,content_type='text/html')
async def health(r): return web.json_response({'ok':True})
async def stats(r):
 with db() as c:
  players=[dict(x) for x in c.execute('SELECT * FROM players ORDER BY updated_at DESC')]
  total=len(players);active=sum(x['status']=='Active' for x in players);xp=sum(x['xp'] for x in players);regions=len(set(x['region'] for x in players))
  logs=[dict(x) for x in c.execute('SELECT * FROM logs ORDER BY id DESC LIMIT 60')]
 return web.json_response({'total':total,'active':active,'total_xp':xp,'regions':regions,'players':players,'logs':logs})
async def save_player(r):
 try: p=await r.json()
 except: return web.json_response({'error':'Invalid JSON'},status=400)
 uid=str(p.get('uid','')).strip();nick=str(p.get('nickname','')).strip();region=str(p.get('region','IND')).upper();clan=str(p.get('clan','')).strip();status=str(p.get('status','Active'));notes=str(p.get('notes','')).strip()
 try: level=int(p.get('level',1));xp=int(p.get('xp',0))
 except: return web.json_response({'error':'Level and XP must be whole numbers'},status=400)
 if not uid or not nick:return web.json_response({'error':'UID and nickname are required'},status=400)
 if len(uid)>40 or len(nick)>80 or len(clan)>100 or level<1 or xp<0 or status not in ('Active','Inactive','Pending'):return web.json_response({'error':'Invalid field values'},status=400)
 stamp=now()
 with db() as c:
  old=c.execute('SELECT id FROM players WHERE uid=?',(uid,)).fetchone()
  c.execute('''INSERT INTO players(uid,nickname,region,level,xp,clan,status,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(uid) DO UPDATE SET nickname=excluded.nickname,region=excluded.region,level=excluded.level,xp=excluded.xp,clan=excluded.clan,status=excluded.status,notes=excluded.notes,updated_at=excluded.updated_at''',(uid,nick,region,level,xp,clan,status,notes,stamp,stamp))
 log('PLAYER_UPDATED' if old else 'PLAYER_ADDED',f'{nick} ({uid}) saved; XP={xp}, level={level}')
 return web.json_response({'ok':True})
async def delete_player(r):
 uid=r.match_info['uid']
 with db() as c: cur=c.execute('DELETE FROM players WHERE uid=?',(uid,));count=cur.rowcount
 if count:log('PLAYER_DELETED',f'Player UID {uid} deleted')
 return web.json_response({'ok':bool(count)},status=200 if count else 404)

def make_app():
 app=web.Application(middlewares=[auth_middleware],client_max_size=1024*1024)
 app.router.add_get('/health',health);app.router.add_get('/login',login_get);app.router.add_post('/login',login_post);app.router.add_get('/logout',logout)
 app.router.add_get('/',index);app.router.add_get('/api/stats',stats);app.router.add_post('/api/players',save_player);app.router.add_delete('/api/players/{uid}',delete_player)
 return app
if __name__=='__main__':
 if not ADMIN_PASSWORD or not SESSION_SECRET: raise SystemExit('Set ADMIN_PASSWORD and SESSION_SECRET environment variables before starting.')
 web.run_app(make_app(),host='0.0.0.0',port=int(os.environ.get('PORT','8080')))
