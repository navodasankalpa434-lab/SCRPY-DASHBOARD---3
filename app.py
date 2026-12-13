import os, re, json, sqlite3, secrets, time, threading, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import urlencode
from flask import Flask, request, jsonify, Response
from werkzeug.security import generate_password_hash, check_password_hash

APP_TITLE = 'SCRAPY XITER | RESELLER PORTAL'
BASE = os.path.dirname(os.path.abspath(__file__))
def _pick_db_path():
    # Use DB_PATH if set. Otherwise the app folder; fall back to /tmp when the folder is read-only (e.g. Heroku).
    env = os.environ.get('DB_PATH')
    if env:
        return env
    local = os.path.join(BASE, 'portal.db')
    try:
        with open(local, 'a'):
            pass
        return local
    except OSError:
        return os.path.join('/tmp', 'portal.db')


DB_PATH = _pick_db_path()
BASE_CURRENCY = 'LKR'
FFG_BASE = 'https://ffglory.pro'
FFG_SHARED_KEY = os.environ.get('FFGLORY_SHARED_KEY', '22e15fc938aef0cf08bff1a4dd7a4aaa')
FFG_TIMEOUT = 8
TOKEN_SECONDS = 2 * 60 * 60
# Admin accounts come from the environment. Passwords are never stored in code.
ADMIN_SEEDS = [
    (os.environ.get('ADMIN1_USER', 'SCRAPY XITER'), os.environ.get('ADMIN1_PASS', '')),
    (os.environ.get('ADMIN2_USER', 'ShadowXcheatZz'), os.environ.get('ADMIN2_PASS', '')),
]
TABLES = ['users', 'currencies', 'region_defaults', 'reseller_prices', 'transactions', 'orders', 'activity']
SESSIONS = {}          # token -> {'name', 'exp'}
LOCK = threading.Lock()  # serializes purchases, wallet changes and restores

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024


class UpstreamError(Exception):
    pass


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, pass_hash TEXT NOT NULL, role TEXT NOT NULL,
    balance REAL NOT NULL DEFAULT 0, currency TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS currencies(code TEXT PRIMARY KEY, name TEXT, rate REAL NOT NULL);
CREATE TABLE IF NOT EXISTS region_defaults(region_id TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1, price REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS reseller_prices(user TEXT NOT NULL, region_id TEXT NOT NULL, enabled INTEGER NOT NULL,
    price REAL NOT NULL, PRIMARY KEY(user, region_id));
CREATE TABLE IF NOT EXISTS transactions(id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, user TEXT, kind TEXT,
    amount REAL, actor TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY, user TEXT, region_id TEXT, region_name TEXT, tier TEXT,
    clan_id TEXT, group_id TEXT, price REAL, status TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, user TEXT, actor TEXT,
    group_id TEXT, action TEXT, detail TEXT);
"""


def now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def money(v):
    try:
        return round(float(v), 2)
    except (TypeError, ValueError):
        return 0.0


def body():
    return request.get_json(silent=True) or {}


def fail(msg, code=400):
    return jsonify({'error': msg}), code


def valid_id(s, maxlen=40):
    return bool(re.fullmatch(r'[A-Za-z0-9_-]{1,%d}' % maxlen, s or ''))


def db():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


@contextmanager
def tx():
    c = db()
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


def rate_for(c, code):
    if code:
        row = c.execute('SELECT code, rate FROM currencies WHERE code=?', (code,)).fetchone()
        if row:
            return row['code'], float(row['rate'])
    return BASE_CURRENCY, 1.0


def fmt(amount, code, rate):
    return f"{code} {money(amount * rate):,.2f}"


def record_tx(c, user, kind, amount, actor, note=''):
    c.execute('INSERT INTO transactions(created,user,kind,amount,actor,note) VALUES(?,?,?,?,?,?)',
              (now(), user, kind, money(amount), actor, note[:200]))


def log_activity(c, user, actor, group_id, action, detail=''):
    c.execute('INSERT INTO activity(created,user,actor,group_id,action,detail) VALUES(?,?,?,?,?,?)',
              (now(), user, actor, group_id, action, detail[:200]))


def seed_admins():
    with tx() as c:
        for name, pw in ADMIN_SEEDS:
            name = (name or '').strip()
            if not name or not pw:
                continue
            if os.environ.get('ADMIN_RESET') == '1':
                # One-time recovery: set ADMIN_RESET=1 to force the env password back, then remove it.
                if c.execute('SELECT 1 FROM users WHERE name=?', (name,)).fetchone():
                    c.execute("UPDATE users SET pass_hash=?, role='admin' WHERE name=?", (generate_password_hash(pw), name))
                    continue
            # Set the password only when the account is first created, so admins can change it later in the panel.
            if not c.execute('SELECT 1 FROM users WHERE name=?', (name,)).fetchone():
                c.execute("INSERT INTO users(name,pass_hash,role,balance,currency,created) VALUES(?,?,?,?,?,?)",
                          (name, generate_password_hash(pw), 'admin', 0, None, now()))
            else:
                c.execute("UPDATE users SET role='admin' WHERE name=?", (name,))


def init_db():
    c = db()
    c.executescript(SCHEMA)
    c.close()
    seed_admins()


init_db()


# ---------- auth ----------
def current_user():
    auth = request.headers.get('Authorization', '')
    tok = auth[7:] if auth.startswith('Bearer ') else ''
    s = SESSIONS.get(tok)
    if not s or s['exp'] < time.time():
        SESSIONS.pop(tok, None)
        return None
    s['exp'] = time.time() + TOKEN_SECONDS
    with tx() as c:
        row = c.execute('SELECT name,role,balance,currency FROM users WHERE name=?', (s['name'],)).fetchone()
    return dict(row) if row else None


def need(role=None):
    u = current_user()
    if not u:
        return None, (jsonify({'error': 'Please log in.'}), 401)
    if role == 'admin' and u['role'] != 'admin':
        return None, (jsonify({'error': 'Admins only.'}), 403)
    return u, None


@app.get('/')
def index():
    return Response(INDEX_HTML, mimetype='text/html')


@app.post('/api/login')
def login():
    d = body()
    name = str(d.get('username', '')).strip()[:60]
    pw = str(d.get('password', ''))[:200]
    with tx() as c:
        row = c.execute('SELECT name,pass_hash,role FROM users WHERE name=?', (name,)).fetchone()
    if not row or not check_password_hash(row['pass_hash'], pw):
        time.sleep(0.6)
        return fail('Wrong username or password.', 401)
    tok = secrets.token_urlsafe(32)
    SESSIONS[tok] = {'name': row['name'], 'exp': time.time() + TOKEN_SECONDS}
    return jsonify({'token': tok, 'user': {'name': row['name'], 'role': row['role']}})


@app.post('/api/logout')
def logout():
    auth = request.headers.get('Authorization', '')
    SESSIONS.pop(auth[7:] if auth.startswith('Bearer ') else '', None)
    return jsonify({'ok': True})


@app.get('/api/me')
def me():
    u, e = need()
    if e:
        return e
    with tx() as c:
        code, rate = rate_for(c, u['currency'])
    return jsonify({'name': u['name'], 'role': u['role'], 'currency': code,
                    'balance': money(u['balance']), 'balance_display': fmt(u['balance'], code, rate)})


@app.post('/api/password')
def change_password():
    u, e = need()
    if e:
        return e
    d = body()
    old, new = str(d.get('old', '')), str(d.get('new', ''))
    if len(new) < 6:
        return fail('New password must be at least 6 characters.')
    with tx() as c:
        row = c.execute('SELECT pass_hash FROM users WHERE name=?', (u['name'],)).fetchone()
        ok = row and check_password_hash(row['pass_hash'], old)
        if ok:
            c.execute('UPDATE users SET pass_hash=? WHERE name=?', (generate_password_hash(new), u['name']))
    if not ok:
        return fail('Current password is wrong.', 403)
    return jsonify({'ok': True})


# ---------- FFGlory upstream ----------
def ffg(method, path, payload=None):
    key = os.environ.get('FFGLORY_API_KEY', '').strip()
    if not key:
        raise UpstreamError('FFGlory API key is not set. Add FFGLORY_API_KEY to your environment and restart.')
    url = FFG_BASE + path + '?' + urlencode({'api_key': key})
    data = json.dumps(payload).encode('utf-8') if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        'x-api-key': FFG_SHARED_KEY,
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'User-Agent': 'ScrapyXiter-Portal/1.0',
    })
    try:
        with urllib.request.urlopen(req, timeout=FFG_TIMEOUT) as resp:
            raw = resp.read(1024 * 1024 + 1)
    except urllib.error.HTTPError as exc:
        text = exc.read(64 * 1024).decode('utf-8', 'replace')
        try:
            msg = json.loads(text).get('error')
        except Exception:
            msg = None
        raise UpstreamError(str(msg or f'FFGlory rejected the request (HTTP {exc.code}).')[:240])
    except OSError:  # covers URLError and timeouts
        raise UpstreamError('Could not reach FFGlory in time. Try again shortly.')
    if len(raw) > 1024 * 1024:
        raise UpstreamError('FFGlory returned an unexpectedly large response.')
    if not raw:
        return {}
    try:
        return json.loads(raw.decode('utf-8', 'replace'))
    except ValueError:
        raise UpstreamError('FFGlory returned an invalid response.')


def upstream_regions():
    pricing = ffg('GET', '/api/pricing')
    regs = pricing.get('regions', []) if isinstance(pricing, dict) else []
    return [r for r in regs if isinstance(r, dict)]


def sync_groups():
    remote = ffg('GET', '/api/client/my-groups')
    if not isinstance(remote, list):
        raise UpstreamError('Unexpected groups response from FFGlory.')
    status = {str(g.get('group_id')): str(g.get('status') or 'unknown')[:40]
              for g in remote if isinstance(g, dict) and g.get('group_id')}
    with tx() as c:
        for r in c.execute('SELECT id,group_id,status FROM orders').fetchall():
            if r['group_id'] in status:
                new = status[r['group_id']]
            elif r['status'] in ('deleted', 'stopped', 'offline'):
                continue
            else:
                new = 'offline'
            c.execute('UPDATE orders SET status=? WHERE id=?', (new, r['id']))
    return remote


def region_rows(c, regions, user_name=None):
    """Effective region settings. A reseller override wins over the default price list."""
    defaults = {r['region_id']: r for r in c.execute('SELECT * FROM region_defaults')}
    own = {}
    if user_name:
        own = {r['region_id']: r for r in c.execute('SELECT * FROM reseller_prices WHERE user=?', (user_name,))}
    out = []
    for r in regions:
        rid = str(r.get('id') or '')
        if not rid:
            continue
        d, o = defaults.get(rid), own.get(rid)
        base = o or d
        upstream_on = r.get('enabled', True) is not False
        out.append({
            'id': rid,
            'region_name': str(r.get('region_name') or rid),
            'region_code': str(r.get('region_code') or rid),
            'tier': str(r.get('tier') or 'basic').lower(),
            'enabled': bool(base and base['enabled']) and upstream_on,
            'upstream_enabled': upstream_on,
            'price': money(base['price']) if base else 0.0,
            'default_price': money(d['price']) if d else 0.0,
            'has_override': bool(o),
        })
    return out


# ---------- store and purchases ----------
@app.get('/api/store')
def store():
    u, e = need()
    if e:
        return e
    try:
        regions = upstream_regions()
    except UpstreamError as ex:
        return fail(str(ex), 502)
    with tx() as c:
        code, rate = rate_for(c, u['currency'])
        rows = region_rows(c, regions, u['name'])
    out = [{'id': x['id'], 'region_name': x['region_name'], 'tier': x['tier'], 'price': x['price'],
            'price_display': fmt(x['price'], code, rate)}
           for x in rows if x['enabled'] and x['price'] > 0]
    return jsonify({'regions': out, 'balance_display': fmt(u['balance'], code, rate)})


@app.post('/api/buy')
def buy():
    u, e = need()
    if e:
        return e
    d = body()
    region = str(d.get('region') or '').strip()
    clan = str(d.get('clan_id') or '').strip()
    rid = str(d.get('request_id') or '')[:80]
    if not valid_id(region) or not valid_id(clan) or not rid:
        return fail('Enter a valid region and clan ID.')
    with LOCK:
        with tx() as c:
            old = c.execute('SELECT * FROM orders WHERE id=?', (rid,)).fetchone()
        if old:
            if old['user'] != u['name']:
                return fail('Invalid request ID.', 409)
            return jsonify({'ok': True, 'group_id': old['group_id'], 'charged': old['price'], 'duplicate': True})
        try:
            regions = upstream_regions()
            with tx() as c:
                rows = region_rows(c, regions, u['name'])
                bal = c.execute('SELECT balance FROM users WHERE name=?', (u['name'],)).fetchone()['balance']
            reg = next((x for x in rows if x['id'] == region and x['enabled']), None)
            if not reg or reg['price'] <= 0:
                return fail('This region is not available for your account.')
            is_admin = u['role'] == 'admin'
            price = 0.0 if is_admin else reg['price']
            tier = reg['tier']
            field = 'premium_credits' if tier == 'premium' else 'basic_credits'
            acct = ffg('GET', '/api/auth/me')
            if int(acct.get(field) or 0) < 1:
                return fail(f'The {tier} credit pool is empty. Your wallet was not charged.', 409)
            if not is_admin and money(bal) < price:
                return fail('Insufficient wallet balance. Nothing was charged.')
            res = ffg('POST', '/api/client/auto-clan-group', {'region': region, 'clan_id': clan})
        except UpstreamError as ex:
            return fail(str(ex), 502)
        if not isinstance(res, dict) or res.get('success') is not True or not res.get('group_id'):
            return fail('FFGlory did not confirm the launch. Your wallet was not charged.', 502)
        group = str(res['group_id'])[:120]
        try:
            with tx() as c:
                if price > 0:
                    cur = c.execute('UPDATE users SET balance=balance-? WHERE name=? AND balance>=?',
                                    (price, u['name'], price))
                    if cur.rowcount != 1:
                        raise RuntimeError('Wallet changed during purchase. Send admin this group ID: ' + group)
                    record_tx(c, u['name'], 'purchase', -price, u['name'],
                              f"{reg['region_name']} · clan {clan} · group {group}")
                c.execute('INSERT INTO orders(id,user,region_id,region_name,tier,clan_id,group_id,price,status,created) '
                          'VALUES(?,?,?,?,?,?,?,?,?,?)',
                          (rid, u['name'], region, reg['region_name'], tier, clan, group, price, 'running', now()))
                log_activity(c, u['name'], u['name'], group, 'launch', f"Launched {reg['region_name']} · clan {clan}")
                new_bal = c.execute('SELECT balance FROM users WHERE name=?', (u['name'],)).fetchone()['balance']
        except RuntimeError as ex:
            return fail(str(ex), 409)
        except sqlite3.Error:
            return fail('The group was launched but could not be recorded. Send admin this group ID: ' + group, 500)
    return jsonify({'ok': True, 'group_id': group, 'charged': price, 'balance': money(new_bal)})


# ---------- groups ----------
@app.get('/api/orders')
def orders():
    u, e = need()
    if e:
        return e
    try:
        sync_groups()
    except UpstreamError:
        pass  # still show the local list if FFGlory is slow
    with tx() as c:
        if u['role'] == 'admin':
            rows = c.execute('SELECT * FROM orders ORDER BY created DESC LIMIT 500').fetchall()
        else:
            rows = c.execute('SELECT * FROM orders WHERE user=? ORDER BY created DESC LIMIT 300', (u['name'],)).fetchall()
    return jsonify({'orders': [dict(r) for r in rows]})


GROUP_ACTIONS = ('restart', 'stop', 'delete', 'get-glory', 'get-clan-info')
STATUS_AFTER = {'restart': 'running', 'stop': 'stopped', 'delete': 'deleted'}


@app.post('/api/group-action')
def group_action():
    u, e = need()
    if e:
        return e
    d = body()
    action = str(d.get('action') or '').strip()
    gid = str(d.get('group_id') or '').strip()
    if action not in GROUP_ACTIONS or not valid_id(gid, 100):
        return fail('Invalid group action.')
    with tx() as c:
        owner = c.execute('SELECT user FROM orders WHERE group_id=? LIMIT 1', (gid,)).fetchone()
    if u['role'] != 'admin' and (not owner or owner['user'] != u['name']):
        return fail('That group does not belong to your account.', 403)
    try:
        result = ffg('POST', '/api/client/group-action', {'action': action, 'group_id': gid})
    except UpstreamError as ex:
        return fail(str(ex), 502)
    with tx() as c:
        if action in STATUS_AFTER:
            c.execute('UPDATE orders SET status=? WHERE group_id=?', (STATUS_AFTER[action], gid))
        log_activity(c, owner['user'] if owner else 'admin', u['name'], gid, action,
                     'Group action by ' + u['name'])
    return jsonify(result)


# ---------- admin: overview, coupons, region prices ----------
@app.get('/api/admin/overview')
def admin_overview():
    u, e = need('admin')
    if e:
        return e
    calls = {'account': '/api/auth/me', 'pricing': '/api/pricing',
             'groups': '/api/client/my-groups', 'coupons': '/api/client/my-coupons'}
    try:
        with ThreadPoolExecutor(max_workers=4) as ex:
            futures = {k: ex.submit(ffg, 'GET', p) for k, p in calls.items()}
            result = {k: f.result(timeout=FFG_TIMEOUT + 3) for k, f in futures.items()}
    except UpstreamError as ex:
        return fail(str(ex), 502)
    except Exception:
        return fail('FFGlory did not respond in time.', 502)
    return jsonify(result)


@app.post('/api/admin/coupons')
def admin_create_coupon():
    u, e = need('admin')
    if e:
        return e
    d = body()
    try:
        basic = int(d.get('basic_credits', 0))
        premium = int(d.get('premium_credits', 0))
    except (TypeError, ValueError):
        return fail('Credit amounts must be whole numbers.')
    if basic < 0 or basic > 100 or premium < 0 or premium > 20 or basic + premium < 1:
        return fail('Basic credits 0-100, premium 0-20, at least one required.')
    try:
        return jsonify(ffg('POST', '/api/client/create-coupon', {'basic_credits': basic, 'premium_credits': premium}))
    except UpstreamError as ex:
        return fail(str(ex), 502)


@app.post('/api/admin/coupons/cancel')
def admin_cancel_coupon():
    u, e = need('admin')
    if e:
        return e
    code = str(body().get('code') or '').strip().upper()
    if not re.fullmatch(r'[A-Z0-9-]{3,40}', code):
        return fail('Enter a valid coupon code.')
    try:
        return jsonify(ffg('POST', '/api/client/cancel-coupon', {'code': code}))
    except UpstreamError as ex:
        return fail(str(ex), 502)


@app.get('/api/admin/regions')
def admin_regions():
    """Default prices when no user is given; a reseller's effective prices when ?user= is given."""
    u, e = need('admin')
    if e:
        return e
    user = request.args.get('user', '').strip()
    try:
        regions = upstream_regions()
    except UpstreamError as ex:
        return fail(str(ex), 502)
    with tx() as c:
        if user and not c.execute("SELECT 1 FROM users WHERE name=? AND role='reseller'", (user,)).fetchone():
            return fail('Reseller not found.', 404)
        rows = region_rows(c, regions, user or None)
    return jsonify({'regions': rows})


@app.post('/api/admin/regions')
def admin_regions_save():
    u, e = need('admin')
    if e:
        return e
    d = body()
    user = str(d.get('user') or '').strip()
    rows = d.get('regions')
    if not isinstance(rows, list) or len(rows) > 400:
        return fail('Invalid region list.')
    try:
        known = {str(r.get('id')) for r in upstream_regions() if r.get('id')}
    except UpstreamError as ex:
        return fail(str(ex), 502)
    parsed = []  # validate everything before writing anything
    for row in rows:
        if not isinstance(row, dict):
            return fail('Invalid region row.')
        rid = str(row.get('id') or '')
        if rid not in known:
            return fail('Unknown region: ' + rid)
        raw = row.get('price')
        if raw in (None, ''):
            if not user:
                return fail('Set a default price for ' + rid + '.')
            price = None  # blank override means "use the default"
        else:
            try:
                price = round(float(raw), 2)
            except (TypeError, ValueError):
                return fail('Enter valid prices.')
            if price < 0 or price > 100000000:
                return fail('Price out of range.')
        parsed.append((rid, 1 if row.get('enabled') else 0, price))
    with tx() as c:
        if user and not c.execute("SELECT 1 FROM users WHERE name=? AND role='reseller'", (user,)).fetchone():
            return fail('Reseller not found.', 404)
        for rid, enabled, price in parsed:
            if user:
                if price is None:
                    c.execute('DELETE FROM reseller_prices WHERE user=? AND region_id=?', (user, rid))
                else:
                    c.execute('INSERT OR REPLACE INTO reseller_prices(user,region_id,enabled,price) VALUES(?,?,?,?)',
                              (user, rid, enabled, price))
            else:
                c.execute('INSERT OR REPLACE INTO region_defaults(region_id,enabled,price) VALUES(?,?,?)',
                          (rid, enabled, price))
    return jsonify({'ok': True})


# ---------- admin: resellers, wallets ----------
@app.get('/api/admin/resellers')
def admin_resellers():
    u, e = need('admin')
    if e:
        return e
    with tx() as c:
        rows = c.execute("SELECT u.name, u.currency, u.balance, u.created, "
                         "(SELECT COUNT(*) FROM reseller_prices p WHERE p.user=u.name) AS overrides "
                         "FROM users u WHERE u.role='reseller' ORDER BY u.name").fetchall()
        currencies = [dict(r) for r in c.execute('SELECT code,name,rate FROM currencies ORDER BY code')]
    return jsonify({'resellers': [dict(r) for r in rows], 'currencies': currencies, 'base': BASE_CURRENCY})


@app.post('/api/admin/resellers')
def admin_add_reseller():
    u, e = need('admin')
    if e:
        return e
    d = body()
    name = str(d.get('username') or '').strip()
    pw = str(d.get('password') or '')
    cur = str(d.get('currency') or '').strip().upper() or None
    if not re.fullmatch(r'[A-Za-z0-9 _.@-]{3,40}', name):
        return fail('Username: 3-40 letters, numbers, spaces, or _ . @ -')
    if len(pw) < 6:
        return fail('Password must be at least 6 characters.')
    with tx() as c:
        if c.execute('SELECT 1 FROM users WHERE name=?', (name,)).fetchone():
            return fail('That username already exists.', 409)
        if cur and not c.execute('SELECT 1 FROM currencies WHERE code=?', (cur,)).fetchone():
            return fail('Unknown currency.')
        c.execute('INSERT INTO users(name,pass_hash,role,balance,currency,created) VALUES(?,?,?,?,?,?)',
                  (name, generate_password_hash(pw), 'reseller', 0, cur, now()))
    return jsonify({'ok': True})


@app.get('/api/admin/users')
def admin_users():
    u, e = need('admin')
    if e:
        return e
    with tx() as c:
        rows = c.execute("SELECT u.name,u.role,u.currency,u.balance,u.created,"
                         "(SELECT COUNT(*) FROM reseller_prices p WHERE p.user=u.name) AS overrides "
                         "FROM users u ORDER BY CASE u.role WHEN 'admin' THEN 0 ELSE 1 END, u.name").fetchall()
        currencies = [dict(r) for r in c.execute('SELECT code,name,rate FROM currencies ORDER BY code')]
    return jsonify({'users': [dict(r) for r in rows], 'currencies': currencies, 'base': BASE_CURRENCY})


@app.post('/api/admin/users/<path:name>/password')
def admin_set_password(name):
    """Admins only: set the password of any account (admin or reseller)."""
    u, e = need('admin')
    if e:
        return e
    pw = str(body().get('password') or '')
    if len(pw) < 6:
        return fail('Password must be at least 6 characters.')
    with tx() as c:
        if not c.execute('SELECT 1 FROM users WHERE name=?', (name,)).fetchone():
            return fail('User not found.', 404)
        c.execute('UPDATE users SET pass_hash=? WHERE name=?', (generate_password_hash(pw), name))
    return jsonify({'ok': True})


RENAME_REFS = [('reseller_prices', 'user'), ('transactions', 'user'), ('transactions', 'actor'),
               ('orders', 'user'), ('activity', 'user'), ('activity', 'actor')]


@app.post('/api/admin/users/<path:name>/rename')
def admin_rename(name):
    """Admins only: change the username of any account and keep its history and login session."""
    u, e = need('admin')
    if e:
        return e
    new = str(body().get('username') or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9 _.@-]{3,40}', new):
        return fail('Username: 3-40 letters, numbers, spaces, or _ . @ -')
    if new == name:
        return jsonify({'ok': True})
    with LOCK:
        with tx() as c:
            if not c.execute('SELECT 1 FROM users WHERE name=?', (name,)).fetchone():
                return fail('User not found.', 404)
            if c.execute('SELECT 1 FROM users WHERE name=?', (new,)).fetchone():
                return fail('That username is already taken.', 409)
            c.execute('UPDATE users SET name=? WHERE name=?', (new, name))
            for t, col in RENAME_REFS:
                c.execute(f'UPDATE {t} SET {col}=? WHERE {col}=?', (new, name))
    for s in SESSIONS.values():
        if s['name'] == name:
            s['name'] = new
    return jsonify({'ok': True})


@app.post('/api/admin/resellers/<path:name>/edit')
def admin_edit_reseller(name):
    """Edit a reseller account. Send 'password' to change it; send 'currency' ('' removes it)."""
    u, e = need('admin')
    if e:
        return e
    d = body()
    pw = d.get('password')
    if pw and len(str(pw)) < 6:
        return fail('Password must be at least 6 characters.')
    cur = None
    if 'currency' in d:
        cur = str(d.get('currency') or '').strip().upper() or None
    with tx() as c:
        row = c.execute("SELECT role FROM users WHERE name=?", (name,)).fetchone()
        if not row or row['role'] != 'reseller':
            return fail('Reseller not found.', 404)
        if cur and not c.execute('SELECT 1 FROM currencies WHERE code=?', (cur,)).fetchone():
            return fail('Unknown currency.')
        if pw:
            c.execute('UPDATE users SET pass_hash=? WHERE name=?', (generate_password_hash(str(pw)), name))
        if 'currency' in d:
            c.execute('UPDATE users SET currency=? WHERE name=?', (cur, name))
    return jsonify({'ok': True})


@app.delete('/api/admin/resellers/<path:name>')
def admin_delete_reseller(name):
    u, e = need('admin')
    if e:
        return e
    with tx() as c:
        row = c.execute("SELECT role FROM users WHERE name=?", (name,)).fetchone()
        if not row or row['role'] != 'reseller':
            return fail('Reseller not found.', 404)
        c.execute('DELETE FROM reseller_prices WHERE user=?', (name,))
        c.execute('DELETE FROM users WHERE name=?', (name,))
    for tok, s in list(SESSIONS.items()):
        if s['name'] == name:
            SESSIONS.pop(tok, None)
    return jsonify({'ok': True})


@app.post('/api/admin/wallet')
def admin_wallet():
    u, e = need('admin')
    if e:
        return e
    d = body()
    name = str(d.get('name') or '').strip()
    try:
        amt = round(float(d.get('amount')), 2)
    except (TypeError, ValueError):
        return fail('Enter a valid amount.')
    if amt == 0 or abs(amt) > 10000000:
        return fail('Amount must be non-zero and within range.')
    note = str(d.get('note') or '')[:150]
    with LOCK:
        with tx() as c:
            row = c.execute("SELECT role,balance FROM users WHERE name=?", (name,)).fetchone()
            if not row or row['role'] != 'reseller':
                return fail('Reseller not found.', 404)
            if amt < 0 and money(row['balance']) + amt < 0:
                return fail('Deduction is more than the wallet balance.')
            c.execute('UPDATE users SET balance=balance+? WHERE name=?', (amt, name))
            record_tx(c, name, 'topup' if amt > 0 else 'deduct', amt, u['name'],
                      note or ('Admin top-up' if amt > 0 else 'Admin deduction'))
            new = c.execute('SELECT balance FROM users WHERE name=?', (name,)).fetchone()['balance']
    return jsonify({'ok': True, 'balance': money(new)})


@app.get('/api/transactions')
def transactions():
    u, e = need()
    if e:
        return e
    with tx() as c:
        code, rate = rate_for(c, u['currency'])
        if u['role'] == 'admin':
            rows = c.execute('SELECT * FROM transactions ORDER BY id DESC LIMIT 500').fetchall()
        else:
            rows = c.execute('SELECT * FROM transactions WHERE user=? ORDER BY id DESC LIMIT 300',
                             (u['name'],)).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        item['display'] = fmt(r['amount'], code, rate)
        out.append(item)
    return jsonify({'transactions': out})


# ---------- admin: currencies ----------
@app.get('/api/admin/currencies')
def admin_currencies():
    u, e = need('admin')
    if e:
        return e
    with tx() as c:
        rows = [dict(r) for r in c.execute('SELECT code,name,rate FROM currencies ORDER BY code')]
    return jsonify({'currencies': rows})


@app.post('/api/admin/currencies')
def admin_currency_save():
    u, e = need('admin')
    if e:
        return e
    d = body()
    code = str(d.get('code') or '').strip().upper()
    name = str(d.get('name') or '').strip()[:40]
    if not re.fullmatch(r'[A-Z]{2,5}', code) or code == BASE_CURRENCY:
        return fail('Currency code must be 2-5 letters and not ' + BASE_CURRENCY + '.')
    try:
        rate = float(d.get('rate'))
    except (TypeError, ValueError):
        return fail('Enter a valid rate.')
    if rate <= 0 or rate > 10000000:
        return fail('Rate must be above 0 (units of this currency per 1 ' + BASE_CURRENCY + ').')
    with tx() as c:
        c.execute('INSERT OR REPLACE INTO currencies(code,name,rate) VALUES(?,?,?)', (code, name or code, rate))
    return jsonify({'ok': True})


@app.delete('/api/admin/currencies/<code>')
def admin_currency_delete(code):
    u, e = need('admin')
    if e:
        return e
    with tx() as c:
        c.execute('UPDATE users SET currency=NULL WHERE currency=?', (code,))
        c.execute('DELETE FROM currencies WHERE code=?', (code,))
    return jsonify({'ok': True})


# ---------- admin: backup and restore ----------
@app.get('/api/admin/backup')
def admin_backup():
    u, e = need('admin')
    if e:
        return e
    data = {'app': APP_TITLE, 'created': now(), 'tables': {}}
    with tx() as c:
        for t in TABLES:
            data['tables'][t] = [dict(r) for r in c.execute(f'SELECT * FROM {t}')]
    stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    return Response(json.dumps(data, indent=2), mimetype='application/json',
                    headers={'Content-Disposition': f'attachment; filename=scrapy-xiter-backup-{stamp}.json'})


@app.post('/api/admin/restore')
def admin_restore():
    u, e = need('admin')
    if e:
        return e
    tables = body().get('tables')
    if not isinstance(tables, dict):
        return fail('This is not a valid backup file.')
    for t in TABLES:
        rows = tables.get(t, [])
        if not isinstance(rows, list) or len(rows) > 200000:
            return fail('Backup table is invalid: ' + t)
    try:
        with LOCK:
            with tx() as c:
                for t in TABLES:
                    cols = [r['name'] for r in c.execute(f'PRAGMA table_info({t})')]
                    c.execute(f'DELETE FROM {t}')
                    for row in tables.get(t, []):
                        if not isinstance(row, dict):
                            raise ValueError('bad row')
                        keys = [k for k in cols if k in row]
                        if not keys:
                            continue
                        c.execute(f'INSERT OR REPLACE INTO {t} ({",".join(keys)}) VALUES ({",".join(["?"] * len(keys))})',
                                  [row[k] for k in keys])
    except (ValueError, sqlite3.Error):
        return fail('Restore failed. Nothing was changed.', 400)
    seed_admins()
    return jsonify({'ok': True})


INDEX_HTML = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SCRAPY XITER | RESELLER PORTAL</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Rajdhani:wght@400;500;600;700&display=swap" rel="stylesheet">
<link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@700;800&display=swap" rel="stylesheet">
<style>
:root{--bg:#0a0614;--panel:#120b22;--line:#2a1c4a;--txt:#ece8ff;--mut:#8f84b4;--acc:#8b5cf6;--acc2:#a78bfa;--red:#ff3b5c;--ok:#22c55e;--ease:cubic-bezier(.2,.8,.2,1)}
*{box-sizing:border-box}
html,body{overflow-x:hidden;width:100%;max-width:100%;margin:0;background:radial-gradient(ellipse at 50% -10%,#24124a 0%,var(--bg) 55%) fixed;color:var(--txt);font-family:Roboto,"Segoe UI",system-ui,-apple-system,sans-serif;font-size:14px;line-height:1.45;min-height:100%}
.hidden{display:none!important}
h1{font-size:18px;margin:0;font-weight:700}
h2{font-size:15px;margin:0 0 12px;font-weight:600}
.eyebrow{font-size:10px;letter-spacing:2px;color:var(--mut);text-transform:uppercase}
.muted{color:var(--mut);font-size:12px}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px;word-break:break-all}
.empty{text-align:center;color:var(--mut);padding:14px}

/* login */
.login-screen{position:fixed;inset:0;display:grid;place-items:center;padding:18px;z-index:20;transition:opacity .35s var(--ease)}
.login-screen.leaving{opacity:0}
.login-card{width:100%;max-width:340px;background:linear-gradient(180deg,#170e2e,#0e0820);border:1px solid var(--line);border-radius:18px;padding:26px 22px;box-shadow:0 0 40px rgba(139,92,246,.18);animation:cardFade .4s ease}
.login-card .field{margin-top:12px}
.login-hint{text-align:center;margin-top:16px;font-size:12px;color:#fff;font-weight:600}
.login-loading{display:none;align-items:center;justify-content:center;gap:9px;margin:14px auto 0;color:#c9a8ff;font-size:12px;letter-spacing:1px}.login-loading.show{display:flex}.login-spinner{width:16px;height:16px;border:2px solid rgba(190,145,255,.25);border-top-color:#c47bff;border-right-color:#ffad55;border-radius:50%;animation:loginSpin .7s linear infinite;flex:0 0 auto}
.hg-row{display:flex;align-items:center;gap:12px;margin:16px 0;padding:14px;border:1px solid rgba(139,92,246,.35);border-radius:12px;cursor:pointer;color:#efe9ff;font-weight:600}
.hg-row input{width:22px;height:22px;margin:0;accent-color:var(--acc);flex:0 0 auto}
.hg-loading{display:flex;align-items:center;justify-content:center;gap:10px;color:#c9a8ff;padding:24px 0;font-size:14px;letter-spacing:1px}
.welcome-splash{position:fixed;inset:0;z-index:60;display:flex;align-items:center;justify-content:center;width:100%;max-width:100vw;min-height:100vh;min-height:100dvh;height:100%;padding:24px max(18px,env(safe-area-inset-right)) 24px max(18px,env(safe-area-inset-left));overflow:hidden;box-sizing:border-box;background:radial-gradient(circle at 50% 40%,#1b1033,#07050d 70%);transition:opacity .45s ease}
.welcome-splash.out{opacity:0;pointer-events:none}
.ws-inner{text-align:center;width:100%;max-width:420px;min-width:0;margin:0 auto;box-sizing:border-box}
.ws-logo{font-weight:800;letter-spacing:clamp(1.5px,1vw,3px);color:#c9a8ff;font-size:clamp(11px,3.5vw,14px);overflow-wrap:anywhere}
.ws-name{margin:12px 0 18px;font-size:clamp(18px,5.5vw,22px);font-weight:700;color:#fff;max-width:100%;overflow-wrap:anywhere;word-break:break-word;line-height:1.25}
@media(max-width:480px){.login-screen{padding:16px;min-height:100vh;min-height:100dvh}.login-card{max-width:100%;padding:22px 18px}.welcome-splash{min-height:100dvh}}
.ws-bar{width:180px;height:4px;border-radius:4px;background:rgba(255,255,255,.12);overflow:hidden;margin:0 auto}
.ws-bar span{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--acc),#ffad55);animation:wsBar 1.2s ease forwards}
@keyframes wsIn{from{opacity:0;transform:translateY(10px) scale(.97)}to{opacity:1;transform:none}}
@keyframes wsBar{to{width:100%}}
@keyframes cardFade{from{opacity:0}to{opacity:1}}
.login-card .btn:hover,.login-card .btn:active,.login-card button:hover,.login-card button:active{transform:none!important}
.ffg-status{display:inline-flex;align-items:center;gap:7px;font-weight:700}.ffg-dot{width:9px;height:9px;border-radius:50%;display:inline-block;background:#ef4444;box-shadow:0 0 9px currentColor}.ffg-dot.online{background:#22c55e;color:#22c55e}.ffg-dot.offline{background:#ef4444;color:#ef4444}.ffg-log{padding:10px 0;border-bottom:1px solid var(--line)}
@keyframes loginSpin{to{transform:rotate(360deg)}}.login-card button:disabled{opacity:.78;cursor:wait;transform:none}
@keyframes cardIn{from{opacity:0;transform:none}to{opacity:1;transform:none}}

/* app shell */
.app{min-height:100vh}
.app.entering{animation:appIn .55s var(--ease)}
@keyframes appIn{from{opacity:0;transform:none}to{opacity:1;transform:none}}
.wrap{max-width:1000px;margin:0 auto;padding:12px 14px 40px}
header{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;padding:10px 0 14px;border-bottom:1px solid var(--line);margin-bottom:12px}
.brand{font-size:16px;font-weight:700}
.brand span{color:var(--acc)}
.headright{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.settings-trigger{width:42px;height:42px;display:grid;place-items:center;border:1px solid var(--line);border-radius:12px;background:linear-gradient(145deg,#1b1032,#0c0719);color:#c4a7ff;font-size:23px;cursor:pointer;box-shadow:0 5px 16px rgba(0,0,0,.25);transition:transform .18s var(--ease),border-color .2s,background .2s}
.settings-trigger:hover{transform:translateY(-1px);border-color:var(--acc);background:linear-gradient(145deg,#29164a,#120b22)}
.settings-trigger:active{transform:scale(.95)}
.pill{font-size:12px;border:1px solid var(--line);background:#0c0719;border-radius:999px;padding:6px 12px;color:var(--mut)}
.pill b{color:var(--txt)}
footer{text-align:center;color:#5b5080;font-size:11px;letter-spacing:1.5px;margin-top:24px}

/* nav */
#nav{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px}
#nav button{font:inherit;font-size:12px;font-weight:600;letter-spacing:.5px;padding:8px 13px;border-radius:10px;border:1px solid var(--line);background:#0c0719;color:var(--mut);cursor:pointer}
#nav button.active{background:linear-gradient(135deg,var(--acc),var(--acc2));border-color:transparent;color:#fff;box-shadow:0 6px 18px rgba(139,92,246,.35)}
#nav button:hover:not(.active){color:var(--txt);border-color:#3d2a66}

.settings-backdrop{display:none;position:fixed;inset:0;background:rgba(0,0,0,.62);z-index:70;backdrop-filter:blur(3px)}
.settings-backdrop.open{display:block}
.settings-menu{display:block;position:fixed;z-index:71;left:0;top:0;bottom:0;width:min(310px,86vw);overflow-y:auto;padding:18px 14px 28px;background:linear-gradient(180deg,#170e2e,#090611);border-right:1px solid var(--line);box-shadow:18px 0 50px rgba(0,0,0,.55);transform:translateX(-105%);transition:transform .28s var(--ease);visibility:hidden}
.settings-menu.open{transform:translateX(0);visibility:visible}
.settings-menu button{display:block;width:100%;font:inherit;font-size:13px;font-weight:600;padding:11px 12px;margin:6px 0;border:1px solid var(--line);border-radius:10px;color:var(--mut);background:#120b22;cursor:pointer;text-align:left}
.settings-menu button.active{background:linear-gradient(135deg,var(--acc),var(--acc2));color:#fff;border-color:transparent}
.drawer-title{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:5px 2px 14px;margin-bottom:10px;border-bottom:1px solid var(--line)}
.drawer-title b{font-size:15px}.drawer-section{font-size:10px;letter-spacing:1.6px;color:var(--mut);text-transform:uppercase;margin:16px 4px 6px}
.drawer-actions{display:grid;grid-template-columns:1fr 1fr;gap:7px;margin-top:8px}.drawer-actions .btn{width:100%}
.proof-image{display:block;max-width:100%;max-height:65vh;margin:10px auto;border-radius:12px}
.ticket{border:1px solid var(--line);background:#0c0719;border-radius:12px;padding:12px;margin:10px 0}
.ticket-message{padding:8px 10px;margin:7px 0;border-left:2px solid var(--acc);background:#120b22;border-radius:7px}
.ticket-message small{color:var(--mut)}
.download-item{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;padding:12px 0;border-bottom:1px solid #1d1338}
/* pages + panels */
.page{display:none}
.page.active{display:block;animation:pageIn .45s var(--ease)}
@keyframes pageIn{from{opacity:0;transform:none}to{opacity:1;transform:none}}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px}
.panel{background:linear-gradient(180deg,#140c26,#0d0719);border:1px solid var(--line);border-radius:16px;padding:16px;margin-bottom:12px;transition:transform .3s var(--ease),box-shadow .3s var(--ease),border-color .3s}
.panel:hover{border-color:#3d2a66;box-shadow:0 12px 28px rgba(0,0,0,.4)}
.grid .panel{margin-bottom:0}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:12px}
.stat{background:#0d0719;border:1px solid var(--line);border-radius:14px;padding:12px}
.stat small{display:block;color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:1px}
.stat strong{display:block;font-size:20px;margin-top:4px;color:#fff}
.notice{background:#0c0719;border:1px dashed #3d2a66;border-radius:12px;padding:10px 12px;font-size:12px;color:var(--mut);margin:10px 0}

/* forms */
.field{margin-bottom:10px}
.field label{display:block;font-size:12px;color:var(--mut);margin-bottom:5px}
input,select,textarea{width:100%;font:inherit;font-size:14px;color:var(--txt);background:#05030b;border:1px solid var(--line);border-radius:10px;padding:10px 12px;outline:none;transition:border-color .25s,box-shadow .25s}
input:focus,select:focus,textarea:focus{border-color:var(--acc);box-shadow:0 0 0 3px rgba(139,92,246,.2)}
textarea{min-height:90px;font-family:ui-monospace,Consolas,monospace;font-size:13px}

/* buttons */
.btn{position:relative;overflow:hidden;font:inherit;font-size:13px;font-weight:600;padding:9px 14px;border-radius:10px;border:1px solid var(--line);background:#0c0719;color:var(--txt);cursor:pointer;transition:transform .18s var(--ease),box-shadow .25s var(--ease),filter .25s}
.btn:hover{transform:translateY(-1px);filter:brightness(1.1)}
.btn:active{transform:scale(.97)}
.btn.primary{background:linear-gradient(135deg,var(--acc),var(--acc2));border-color:transparent;color:#fff;box-shadow:0 8px 20px rgba(139,92,246,.3)}
.btn.primary:hover{box-shadow:0 10px 26px rgba(139,92,246,.45)}
.btn.wide{display:block;width:100%;margin-top:8px}
.btn.danger{border-color:#5a1a2a;color:#ff8ea0;background:#1a0a12}
.btn.danger:hover{background:var(--red);color:#fff;border-color:transparent}
.btn.gold{border-color:#4a3a10;color:#fbd46a}
.ripple{position:absolute;border-radius:50%;background:rgba(255,255,255,.35);transform:scale(0);animation:rip .6s ease-out forwards;pointer-events:none}
@keyframes rip{to{transform:scale(2.6);opacity:0}}

/* tables */
.tablewrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-size:11px;font-weight:600;color:var(--mut);text-transform:uppercase;letter-spacing:.8px;padding:8px 6px;border-bottom:1px solid var(--line)}
td{padding:9px 6px;border-bottom:1px solid #1d1338;vertical-align:middle;word-break:break-word}
tbody tr{animation:rowIn .4s var(--ease) both}
@keyframes rowIn{from{opacity:0;transform:translateX(-6px)}to{opacity:1;transform:none}}

/* my keys dropdown */

/* toast */
.toast{position:fixed;left:50%;bottom:18px;transform:translate(-50%,24px);opacity:0;background:#140c26;border:1px solid var(--acc);color:var(--txt);padding:10px 16px;border-radius:12px;font-size:13px;box-shadow:0 10px 30px rgba(0,0,0,.5);transition:opacity .35s var(--ease),transform .4s var(--ease);pointer-events:none;z-index:50;max-width:90vw}
.toast.show{opacity:1;transform:translate(-50%,0)}
@media(max-width:700px){.grid{grid-template-columns:1fr}.stats{grid-template-columns:1fr}}
@media (prefers-reduced-motion: reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
.pricebox{display:flex;gap:10px;margin:12px 0}
.pricebox>div{flex:1;background:#0c0719;border:1px solid var(--line);border-radius:14px;padding:12px}
.pricebox small{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:1px}
.pricebox strong{display:block;font-size:22px;margin-top:4px;color:#fff}
.keyrow{display:flex;justify-content:space-between;align-items:center;gap:10px;background:#0c0719;border:1px solid var(--line);border-radius:12px;padding:10px 12px;margin:8px 0}
.keyrow .pn{font-size:12px;color:#b79cff;font-weight:600;margin-bottom:3px}
.keyrow .mono{font-size:14px;color:#fff}
.link{color:#b79cff;cursor:pointer;text-decoration:underline;text-underline-offset:3px}
.link:hover{color:#fff}
.pos{color:#4ade80;font-weight:600}
.neg{color:#ff8ea0;font-weight:600}
.genbtn{margin-top:4px}
#genMsg{margin-top:12px}

input:disabled{opacity:.5;cursor:not-allowed}
.combo{position:relative}
.combobox{cursor:pointer}
.combo-list{display:none;position:absolute;left:0;right:0;top:calc(100% + 4px);z-index:30;max-height:240px;overflow-y:auto;overscroll-behavior:contain;-webkit-overflow-scrolling:touch;touch-action:pan-y;background:#0c0719;border:1px solid var(--acc);border-radius:12px;box-shadow:0 14px 32px rgba(0,0,0,.55)}
.combo-list.open{display:block}
.combo-item{padding:11px 12px;cursor:pointer;border-bottom:1px solid #1d1338}
.combo-item:last-child{border-bottom:0}
.combo-item:hover{background:#1d1338}
.combo-empty{padding:11px 12px;color:var(--mut)}
.totalsmall{border:1px solid var(--line);background:#0c0719;border-radius:10px;padding:10px 14px;color:var(--mut);font-size:13px;white-space:nowrap}
.totalsmall b{color:#fff;font-size:16px;margin-left:6px}
.genbtn{margin-top:12px}
.switch{display:inline-flex;align-items:center;gap:8px;font:inherit;font-size:12px;font-weight:600;padding:6px 8px 6px 12px;border-radius:999px;border:1px solid var(--line);background:#0c0719;color:var(--mut);cursor:pointer}
.switch b{color:var(--txt)}
.switch i{width:34px;height:20px;border-radius:999px;background:#2a1c4a;position:relative;transition:background .25s}
.switch i::after{content:"";position:absolute;top:2px;left:2px;width:16px;height:16px;border-radius:50%;background:#fff;transition:transform .25s var(--ease)}
.switch.on{border-color:var(--red)}
.switch.on i{background:var(--red)}
.switch.on i::after{transform:translateX(14px)}
.maint{position:fixed;inset:0;z-index:40;display:none;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:24px;background:radial-gradient(ellipse at 50% 0,#24124a 0,#0a0614 60%)}
.maint.show{display:flex}
.maint .big{font-size:64px;margin-bottom:10px}
.maint h1{font-size:26px;margin-bottom:8px}
.maint p{max-width:340px;color:var(--mut);margin:0 0 20px}

/* ===== PREMIUM THEME (matches reference screenshot) ===== */
:root{--bg:#07040f;--acc:var(--acc);--acc2:var(--acc2);--line:rgba(139,92,246,.28);--mut:#8f84b4;--txt:#f1ecff}
html,body{font-family:Rajdhani,Roboto,"Segoe UI",system-ui,-apple-system,sans-serif;font-size:15px;font-weight:500;
background:
 radial-gradient(ellipse 85% 38% at 50% 105%,rgba(124,58,237,.34),transparent 70%),
 radial-gradient(ellipse 75% 30% at 50% -5%,rgba(139,92,246,.20),transparent 70%),
 linear-gradient(rgba(139,92,246,.055) 1px,transparent 1px) 0 0/34px 34px,
 linear-gradient(90deg,rgba(139,92,246,.055) 1px,transparent 1px) 0 0/34px 34px,
 #07040f;background-attachment:fixed;-webkit-font-smoothing:antialiased}
h1,h2,.btn,button,th{font-family:inherit}
h2{font-size:16px;font-weight:700;letter-spacing:.3px;margin:0 0 14px;color:#fff}
.wrap{max-width:1000px;padding:0 14px 40px}

/* top bar */
header.topbar{position:sticky;top:0;z-index:30;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:nowrap;
margin:0 -14px 16px;padding:12px 14px;background:rgba(8,4,17,.86);-webkit-backdrop-filter:blur(16px);backdrop-filter:blur(16px);
border-bottom:1px solid rgba(139,92,246,.22)}
.brandbox{display:flex;align-items:center;gap:12px;min-width:0}
.logo-tile{flex:0 0 auto;width:48px;height:48px;border-radius:15px;display:grid;place-items:center;color:#fff;
background:linear-gradient(145deg,#b45cff 0%,#7c3aed 55%,#5b21b6 100%);box-shadow:0 8px 22px rgba(139,92,246,.45),inset 0 1px 0 rgba(255,255,255,.3)}
.brandtxt{min-width:0;line-height:1.15}
.brand-title{font-size:18px;font-weight:700;color:#fff;letter-spacing:.2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.brand-sub{font-size:11px;font-weight:600;letter-spacing:3px;color:#9a8fc2;text-transform:uppercase;margin-top:3px;white-space:nowrap}
.balance-pill{flex:0 0 auto;padding:7px 15px;border-radius:999px;font-size:14px;font-weight:700;color:#fff;
background:linear-gradient(145deg,rgba(91,33,182,.55),rgba(46,16,101,.75));border:1px solid rgba(167,139,250,.55);box-shadow:0 0 18px rgba(139,92,246,.25)}
.balance-pill b{color:#fff}
.settings-trigger{flex:0 0 auto;width:48px;height:48px;border-radius:15px;border:1px solid rgba(167,139,250,.5);
background:linear-gradient(145deg,rgba(40,22,76,.9),rgba(16,9,32,.95));color:#eee4ff;box-shadow:0 6px 18px rgba(0,0,0,.35)}
.settings-trigger:hover{border-color:#a78bfa;background:linear-gradient(145deg,rgba(58,30,108,.95),rgba(22,12,44,.95))}

/* panels like the reference */
.panel{position:relative;border-radius:18px;padding:18px 16px 18px;
background:radial-gradient(110% 80% at 0% 0%,rgba(139,92,246,.20),transparent 48%),linear-gradient(180deg,#0d0818,#06030c);
border:1px solid rgba(139,92,246,.40);box-shadow:inset 0 1px 0 rgba(255,255,255,.04),0 18px 40px rgba(0,0,0,.45)}
.panel:hover{border-color:rgba(167,139,250,.6);box-shadow:inset 0 1px 0 rgba(255,255,255,.05),0 18px 44px rgba(0,0,0,.5)}
.stat,.pricebox>div,.keyrow,.ticket,.notice{background:rgba(0,0,0,.45);border-color:rgba(139,92,246,.25)}
.field{margin-bottom:14px}
.field label{font-size:14px;font-weight:500;color:#9b90c0;margin-bottom:7px}

/* inputs */
input,select,textarea{font-size:15px;font-weight:500;background-color:#000;border:1px solid rgba(139,92,246,.16);border-radius:14px;padding:13px 16px;color:#f1ecff}
input::placeholder,textarea::placeholder{color:#8f84b4;opacity:1}
input:focus,select:focus,textarea:focus{border-color:var(--acc);box-shadow:0 0 0 3px rgba(139,92,246,.22)}
select{-webkit-appearance:none;appearance:none;padding-right:42px;
background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='16' height='16' viewBox='0 0 24 24' fill='none' stroke='%23d9ccff' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='m6 9 6 6 6-6'/%3E%3C/svg%3E");
background-repeat:no-repeat;background-position:right 15px center;background-size:16px}
input[type=file]{padding:10px 12px}
.combo input{padding-right:42px}
.combo::after{content:"";position:absolute;right:15px;top:0;bottom:0;width:16px;pointer-events:none;
background:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='16' height='16' viewBox='0 0 24 24' fill='none' stroke='%23d9ccff' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='m6 9 6 6 6-6'/%3E%3C/svg%3E") center/16px no-repeat}
.combo-list{background:#07040f;border:1px solid rgba(139,92,246,.6);border-radius:14px}
.combo-item{padding:13px 16px;border-bottom:1px solid rgba(139,92,246,.12)}
.combo-item:hover{background:rgba(139,92,246,.16)}

/* buttons */
.btn{font-size:14px;font-weight:700;letter-spacing:.3px;border-radius:14px;padding:11px 16px;background:rgba(20,12,38,.9);border:1px solid rgba(139,92,246,.3)}
.btn.primary{background:linear-gradient(100deg,#5b2bb3 0%,#7c3aed 55%,#9a6bf0 100%);border:0;color:#fff;box-shadow:0 10px 26px rgba(124,58,237,.38),inset 0 1px 0 rgba(255,255,255,.22)}
.btn.primary:hover{box-shadow:0 12px 32px rgba(139,92,246,.55),inset 0 1px 0 rgba(255,255,255,.25)}
.btn:disabled,.btn.primary:disabled{opacity:.55;cursor:not-allowed;transform:none;filter:none;box-shadow:none}
.btn.wide{padding:15px 16px;font-size:16px;margin-top:10px}
.genbtn{margin-top:18px}
.btn.danger{background:rgba(255,59,92,.08);border-color:rgba(255,59,92,.35)}

/* key generator page */
#generator{max-width:640px;margin-left:auto;margin-right:auto}
.qty-row{display:flex;gap:12px;align-items:center}
.qty-row input{width:92px;text-align:left}
.qty-row .totalsmall{flex:1;text-align:right;background:rgba(0,0,0,.45);border-color:rgba(139,92,246,.25);border-radius:14px;padding:12px 16px}

/* tables */
th{color:#9b90c0;border-bottom:1px solid rgba(139,92,246,.25)}
td{border-bottom:1px solid rgba(139,92,246,.1)}

/* ===== slide-in menu ===== */
.settings-backdrop{background:rgba(3,1,8,.7);-webkit-backdrop-filter:blur(4px);backdrop-filter:blur(4px)}
.settings-menu{left:auto;right:0;width:min(340px,90vw);padding:18px 14px 28px;
background:radial-gradient(120% 50% at 100% 0%,rgba(139,92,246,.26),transparent 60%),linear-gradient(180deg,#130a24,#06030d);
border-left:1px solid rgba(139,92,246,.4);border-right:0;box-shadow:-20px 0 60px rgba(0,0,0,.65);transform:translateX(105%)}
.settings-menu.open{transform:none}
.drawer-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px}
.drawer-user{display:flex;align-items:center;gap:12px;min-width:0}
.avatar{flex:0 0 auto;width:46px;height:46px;border-radius:15px;display:grid;place-items:center;font-size:20px;font-weight:700;color:#fff;
background:linear-gradient(145deg,#b45cff,var(--acc2));box-shadow:0 6px 18px rgba(139,92,246,.4)}
.drawer-user b{display:block;font-size:16px;color:#fff;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:170px}
.role-badge{display:inline-block;margin-top:3px;font-size:10px;font-weight:700;letter-spacing:2px;padding:2px 9px;border-radius:999px;
color:#e6d9ff;background:rgba(139,92,246,.22);border:1px solid rgba(167,139,250,.45)}
.drawer-close{flex:0 0 auto;width:40px;height:40px;border-radius:12px;border:1px solid rgba(167,139,250,.35);background:rgba(20,12,38,.8);color:#e6d9ff;display:grid;place-items:center;cursor:pointer;padding:0}
.drawer-balance{display:flex;align-items:center;justify-content:space-between;padding:13px 16px;border-radius:16px;margin-bottom:6px;
background:linear-gradient(120deg,rgba(91,33,182,.5),rgba(30,12,66,.7));border:1px solid rgba(167,139,250,.4);color:#cfc2f2;font-size:14px}
.drawer-balance b{color:#fff;font-size:19px}
.settings-menu .drawer-section{font-size:11px;font-weight:700;letter-spacing:2.4px;color:#7d70a8;margin:18px 6px 6px}
.settings-menu .mi{display:flex;align-items:center;gap:13px;width:100%;margin:3px 0;padding:12px 13px;border:1px solid transparent;border-radius:14px;
background:transparent;color:#d8cef4;font:inherit;font-size:15px;font-weight:600;text-align:left;cursor:pointer;transition:background .2s,border-color .2s,transform .15s}
.settings-menu .mi svg{flex:0 0 auto;color:#a78bfa}
.settings-menu .mi span{flex:1}
.settings-menu .mi:hover{background:rgba(139,92,246,.13);border-color:rgba(139,92,246,.3)}
.settings-menu .mi:active{transform:scale(.98)}
.settings-menu .mi.active{background:linear-gradient(100deg,#5b2bb3,var(--acc));border-color:transparent;color:#fff;box-shadow:0 8px 22px rgba(124,58,237,.4)}
.settings-menu .mi.active svg{color:#fff}
.settings-menu .mi .state{font-style:normal;font-size:12px;color:#9b90c0;margin-right:2px}
.settings-menu .mi .tog{flex:0 0 auto;width:38px;height:22px;border-radius:999px;background:#2a1c4a;position:relative;transition:background .25s}
.settings-menu .mi .tog::after{content:"";position:absolute;top:3px;left:3px;width:16px;height:16px;border-radius:50%;background:#fff;transition:transform .25s var(--ease)}
.settings-menu .mi.on .tog{background:var(--red)}
.settings-menu .mi.on .tog::after{transform:translateX(16px)}
.settings-menu .mi.on .state b{color:#ff8ea0}
.settings-menu .mi.logout{margin-top:18px;color:#ff9db0;background:rgba(255,59,92,.07);border-color:rgba(255,59,92,.3)}
.settings-menu .mi.logout svg{color:#ff8ea0}
.settings-menu .mi.logout:hover{background:rgba(255,59,92,.16)}
footer{color:#5b5080}

/* fixes */
.settings-menu .drawer-close{display:grid;place-items:center;width:40px;height:40px;margin:0;padding:0;flex:0 0 auto;text-align:center}
.brand-sub{letter-spacing:2.4px}
@media(max-width:400px){.brand-sub{font-size:10px;letter-spacing:1.8px}.brand-title{font-size:17px}.logo-tile{width:44px;height:44px}.settings-trigger{width:44px;height:44px}.brandbox{gap:10px}.balance-pill{padding:6px 12px}}

/* ===== v3: currency, wallet, analytics, discord ===== */
.cur-wrap{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:8px 2px 2px;color:#9b90c0;font-size:14px}
.settings-menu .cur-seg{display:inline-flex;padding:3px;border-radius:12px;background:rgba(0,0,0,.5);border:1px solid rgba(139,92,246,.3)}
.settings-menu .cur-seg button{display:block;width:auto;margin:0;padding:7px 14px;border:0;border-radius:9px;background:transparent;color:#a99dd0;font:inherit;font-size:13px;font-weight:700;letter-spacing:.4px;cursor:pointer}
.settings-menu .cur-seg button.on{background:linear-gradient(100deg,#5b2bb3,var(--acc));color:#fff;box-shadow:0 4px 14px rgba(124,58,237,.45)}
.balance-pill{cursor:pointer}
.center{text-align:center}
.hint{font-size:12px;color:#8f84b4;margin-top:6px}

/* wallet */
.wallet-hero{position:relative;overflow:hidden;border-radius:22px;padding:20px 18px 16px;margin-bottom:14px;color:#fff;
background:radial-gradient(120% 120% at 100% 0%,rgba(196,132,252,.55),transparent 55%),linear-gradient(135deg,#4c1d95 0%,var(--acc2) 55%,#2e1065 100%);
border:1px solid rgba(196,167,255,.45);box-shadow:0 18px 44px rgba(91,33,182,.45),inset 0 1px 0 rgba(255,255,255,.2)}
.wallet-hero::after{content:"";position:absolute;right:-40px;bottom:-60px;width:180px;height:180px;border-radius:50%;border:28px solid rgba(255,255,255,.06);pointer-events:none}
.wh-row{display:flex;justify-content:space-between;align-items:center}
.wh-label{font-size:13px;letter-spacing:2px;text-transform:uppercase;color:#e4d7ff;font-weight:600}
.wh-badge{font-size:11px;font-weight:700;letter-spacing:1.5px;padding:3px 10px;border-radius:999px;background:rgba(255,255,255,.16);border:1px solid rgba(255,255,255,.3)}
.wh-amt{font-size:38px;font-weight:700;letter-spacing:.5px;margin:8px 0 14px;line-height:1.1;word-break:break-word}
.wh-stats{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;position:relative;z-index:1}
.wh-stats>div{background:rgba(0,0,0,.28);border:1px solid rgba(255,255,255,.12);border-radius:14px;padding:9px 10px}
.wh-stats small{display:block;font-size:11px;letter-spacing:1px;text-transform:uppercase;color:#d9c9ff}
.wh-stats b{display:block;font-size:15px;margin-top:2px;word-break:break-word}
.pay-info{border-radius:16px;padding:12px 14px;margin-bottom:16px;background:rgba(139,92,246,.09);border:1px dashed rgba(167,139,250,.5)}
.pi-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;font-size:12px;letter-spacing:2px;text-transform:uppercase;color:#b9a6ee;font-weight:700}
.pi-body{white-space:pre-line;color:#efe9ff;font-size:15px;line-height:1.5;word-break:break-word}
.mini{font:inherit;font-size:12px;font-weight:700;padding:5px 12px;border-radius:999px;border:1px solid rgba(167,139,250,.5);background:rgba(139,92,246,.18);color:#e9ddff;cursor:pointer;letter-spacing:.5px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
.chip{font:inherit;font-size:14px;font-weight:700;padding:9px 14px;border-radius:999px;border:1px solid rgba(139,92,246,.35);background:rgba(0,0,0,.45);color:#cfc4ee;cursor:pointer;transition:all .2s}
.chip:hover{border-color:#a78bfa;color:#fff}
.chip.on{background:linear-gradient(100deg,#5b2bb3,var(--acc));border-color:transparent;color:#fff;box-shadow:0 6px 16px rgba(124,58,237,.4)}
.amt-input{font-size:24px;font-weight:700;padding:14px 16px}
.drop{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;min-height:120px;padding:16px;text-align:center;cursor:pointer;position:relative;overflow:hidden;
border-radius:16px;border:1.5px dashed rgba(167,139,250,.55);background:rgba(0,0,0,.4);color:#b9a6ee;transition:border-color .2s,background .2s}
.drop:hover{border-color:#c4a7ff;background:rgba(139,92,246,.1)}
.drop input{position:absolute;inset:0;opacity:0;cursor:pointer;width:100%;height:100%;padding:0}
.drop svg{color:#a78bfa}
.drop b{color:#fff;font-size:15px;display:block}
.drop small{color:#8f84b4;display:block}
.drop img{display:none;max-height:150px;max-width:100%;border-radius:12px;border:1px solid rgba(167,139,250,.4)}
.drop.has img{display:block}.drop.has .drop-t{display:none}
.tcard{border-radius:16px;padding:13px 14px;margin:10px 0;background:rgba(0,0,0,.42);border:1px solid rgba(139,92,246,.22);border-left:4px solid var(--acc)}
.tcard.st-pending{border-left-color:#f59e0b}.tcard.st-approved{border-left-color:#22c55e}.tcard.st-rejected{border-left-color:#ff3b5c}
.tc-top{display:flex;align-items:center;gap:12px}
.tc-av{flex:0 0 auto;width:40px;height:40px;border-radius:13px;display:grid;place-items:center;font-weight:700;color:#fff;background:linear-gradient(145deg,#b45cff,var(--acc2))}
.tc-main{flex:1;min-width:0}.tc-main b{display:block;color:#fff;font-size:16px;word-break:break-word}
.tc-amt{font-size:18px;font-weight:700;color:#fff;text-align:right;white-space:nowrap}
.badge{display:inline-block;font-size:11px;font-weight:700;letter-spacing:1.2px;text-transform:uppercase;padding:3px 10px;border-radius:999px}
.badge.pending{background:rgba(245,158,11,.15);color:#fbbf24;border:1px solid rgba(245,158,11,.45)}
.badge.approved{background:rgba(34,197,94,.14);color:#4ade80;border:1px solid rgba(34,197,94,.45)}
.badge.rejected{background:rgba(255,59,92,.14);color:#ff8ea0;border:1px solid rgba(255,59,92,.45)}
.tc-meta{margin-top:8px;font-size:13px;color:#a99dd0;word-break:break-word}
.tc-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.tc-actions .btn{flex:1;min-width:110px;padding:10px 12px}
.sec-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:6px}
.sec-head h2{margin:0}
.count-dot{display:inline-grid;place-items:center;min-width:22px;height:22px;padding:0 6px;border-radius:999px;background:#f59e0b;color:#1a1000;font-size:12px;font-weight:700;margin-left:8px}

/* analytics */
.range{display:flex;gap:6px;flex-wrap:wrap}
.range .chip{margin:0;padding:7px 12px;font-size:13px}
.an-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin-bottom:12px}
.an-card{border-radius:16px;padding:13px 14px;background:radial-gradient(100% 90% at 0% 0%,rgba(139,92,246,.2),transparent 55%),linear-gradient(180deg,#0d0818,#06030c);border:1px solid rgba(139,92,246,.35)}
.an-card small{display:block;font-size:11px;letter-spacing:1.4px;text-transform:uppercase;color:#9b90c0;font-weight:600}
.an-card b{display:block;font-size:21px;color:#fff;margin-top:3px;word-break:break-word}
.an-card span{display:block;font-size:12px;color:#8f84b4;margin-top:2px}
.an-card.good b{color:#4ade80}.an-card.warn b{color:#fbbf24}
#anBody.loading{opacity:.5;transition:opacity .2s}
.chart-cap{font-size:14px;color:#cfc4ee;min-height:22px;margin:2px 0 8px}
.chart-cap b{color:#fff}
svg.chart{width:100%;height:auto;display:block;overflow:visible}
svg.chart .bar{fill:url(#barg);cursor:pointer;transition:opacity .15s}
svg.chart .bar:hover,svg.chart .bar.sel{fill:#c4a7ff}
svg.chart text{fill:#8f84b4;font-size:9px;font-family:inherit}
svg.chart line{stroke:rgba(139,92,246,.18);stroke-width:1}
.hbar{margin:11px 0}
.hbar-top{display:flex;justify-content:space-between;gap:10px;font-size:14px;color:#efe9ff}
.hbar-top span:last-child{color:#cfc4ee;white-space:nowrap}
.hbar-track{height:9px;border-radius:999px;background:rgba(139,92,246,.14);margin-top:5px;overflow:hidden}
.hbar-fill{height:100%;border-radius:999px;background:linear-gradient(90deg,#5b2bb3,#a78bfa)}
.feed-item{display:flex;gap:11px;align-items:flex-start;padding:10px 0;border-bottom:1px solid rgba(139,92,246,.12)}
.feed-item:last-child{border-bottom:0}
.feed-ic{flex:0 0 auto;width:34px;height:34px;border-radius:11px;display:grid;place-items:center;font-size:16px;background:rgba(139,92,246,.16);border:1px solid rgba(139,92,246,.3)}
.feed-main{flex:1;min-width:0;font-size:14px;color:#efe9ff;word-break:break-word}
.feed-main small{display:block;color:#8f84b4;font-size:12px}
.feed-amt{font-weight:700;white-space:nowrap;font-size:14px}
.online-chip{display:inline-flex;align-items:center;gap:7px;padding:6px 12px;margin:4px 6px 0 0;border-radius:999px;font-size:14px;color:#dff7e7;background:rgba(34,197,94,.1);border:1px solid rgba(34,197,94,.4)}
.online-chip::before{content:"";width:8px;height:8px;border-radius:50%;background:#22c55e;box-shadow:0 0 8px #22c55e}
@media(min-width:760px){.an-grid{grid-template-columns:repeat(4,1fr)}}
.hook-row{margin-bottom:16px}
.hook-row .btn{margin-top:8px}
.auth-tabs{display:flex;gap:8px;margin:14px 0 6px}
.auth-tab{flex:1;padding:10px;border-radius:12px;border:1px solid var(--line);background:transparent;color:#efe9ff;font-weight:700;cursor:pointer}
.auth-tab.active{background:linear-gradient(90deg,#7c3aed,#a855f7);border-color:transparent}
.profile-head{display:flex;align-items:center;gap:14px;margin-bottom:14px}
.profile-head .avatar{width:72px;height:72px;font-size:28px}

/* ===== login portal (matches the reference screen) ===== */
.lx-screen{position:fixed;inset:0;z-index:20;display:grid;place-items:center;padding:16px;
  background:radial-gradient(ellipse 80% 42% at 50% 0%,rgba(139,92,246,.22),transparent 70%),var(--bg);transition:opacity .35s ease}
.lx-screen.leaving{opacity:0}
.lx-card{position:relative;width:min(86vw,380px);padding:1px;border-radius:22px;
  
  background:linear-gradient(160deg,var(--acc2),var(--acc) 45%,var(--line) 80%,var(--acc2));box-shadow:0 0 40px rgba(139,92,246,.25)}
.lx-inner{position:relative;padding:30px 24px 22px;
  border-radius:22px;
  background:radial-gradient(120% 60% at 50% 0%,rgba(139,92,246,.28),transparent 70%),linear-gradient(180deg,var(--panel),var(--bg));border-radius:21px}
.lx-corner{position:absolute;top:14px;right:16px;border-radius:999px !important;font-family:Rajdhani,sans-serif;font-size:12px;font-weight:700;letter-spacing:1.5px;
  color:var(--txt);background:rgba(139,92,246,.18);border:1px solid rgba(167,139,250,.7);border-radius:8px;padding:7px 12px;cursor:pointer}
.lx-corner:hover{background:rgba(139,92,246,.35)}
.lx-eye{font-family:Rajdhani,sans-serif;font-size:11px;font-weight:700;letter-spacing:3.4px;color:var(--mut);text-align:center;margin-top:20px}
.lx-title{font-family:Orbitron,Rajdhani,sans-serif;font-weight:800;font-size:clamp(22px,7vw,28px);line-height:1.12;color:var(--txt);text-align:center;margin:12px 0 0;letter-spacing:1px}
.lx-mode{font-family:Orbitron,sans-serif;font-weight:800;font-size:clamp(24px,8vw,30px);color:var(--acc);text-align:center;letter-spacing:2px;margin-top:4px;text-shadow:0 0 18px rgba(139,92,246,.55)}
.lx-rule{width:60%;height:2px;margin:14px auto 22px;background:linear-gradient(90deg,transparent,var(--acc),transparent);box-shadow:0 0 12px var(--acc)}
.lx-field{margin-bottom:14px}
.lx-card input{height:50px;font-family:Rajdhani,sans-serif;font-size:16px;font-weight:500;color:var(--txt);background:rgba(0,0,0,.35);
  border:1px solid var(--line);border-radius:14px;padding:0 16px;box-shadow:none;margin:0}
.lx-card input::placeholder{color:var(--mut);opacity:1}
.lx-card input:focus{border-color:var(--acc);box-shadow:0 0 0 3px rgba(139,92,246,.25)}
.lx-btn{display:block;width:100%;height:56px;margin-top:6px;border:0;border-radius:14px;cursor:pointer;
  background:linear-gradient(90deg,var(--acc),var(--acc2));color:#fff;font-family:Orbitron,sans-serif;font-weight:800;font-size:16px;letter-spacing:2px;
  box-shadow:0 0 22px rgba(139,92,246,.45)}
.lx-btn:disabled{opacity:.6;cursor:wait}
.lx-links{display:flex;justify-content:center;align-items:center;gap:10px;flex-wrap:wrap;margin-top:24px;padding-top:16px;
  border-top:1px solid var(--line);font-family:Rajdhani,sans-serif;font-size:13px;font-weight:600;color:var(--mut)}
.lx-links a{color:var(--txt);text-decoration:none}
.lx-links a:hover{color:var(--acc2);text-decoration:underline}
.lx-links span{color:var(--mut)}
.md-stats{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.md-card{background:rgba(0,0,0,.25);border:1px solid var(--line);border-radius:12px;padding:10px}
.md-card span{display:block;font-size:11px;color:var(--mut);letter-spacing:.4px}
.md-card b{font-size:15px;color:var(--txt)}
.md-bars{display:flex;align-items:flex-end;gap:6px;height:130px;padding-top:6px}
.md-bar{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;height:100%;gap:4px;min-width:0}
.md-bar i{display:block;width:100%;border-radius:8px 8px 3px 3px;background:linear-gradient(180deg,var(--acc2),var(--acc))}
.md-bar em{font-style:normal;font-size:9px;color:var(--mut);white-space:nowrap}
.md-bar small{font-size:10px;color:var(--mut)}
.md-filter{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}
.md-f{padding:6px 10px;font-size:12px}
.md-row{display:flex;justify-content:space-between;gap:10px;padding:10px 0;border-bottom:1px solid var(--line)}
.md-row small{display:block;color:var(--mut);font-size:11px}
.md-amt{font-weight:700;text-align:right;white-space:nowrap;font-size:14px}
.md-pos{color:var(--ok)}
.md-neg{color:var(--red)}
.settings-menu .mi{font-size:13px!important;padding:8px 10px!important;gap:10px!important;margin:2px 0!important}
.settings-menu .mi svg{width:16px;height:16px}
.settings-menu .drawer-section{font-size:10px!important;margin:12px 6px 4px!important}
#nav button{font-size:11px!important;padding:6px 10px!important}
</style>
<body>
<section class="lx-screen" id="loginScreen"><div class="lx-card"><div class="lx-inner">
<div class="lx-eye">GLORY FF PRO · RESELLER PORTAL</div>
<h1 class="lx-title">SCRAPY XITER<br>RESELLER PORTAL</h1>
<div class="lx-mode">LOGIN</div>
<div class="lx-rule"></div>
<form id="loginForm">
<div class="lx-field"><input id="loginName" autocomplete="username" required placeholder="Username"></div>
<div class="lx-field"><input id="loginPass" type="password" autocomplete="current-password" required placeholder="Password"></div>
<button class="lx-btn" id="loginSubmit" type="submit">SIGN IN →</button>
<div class="login-loading" id="loginLoading" role="status"><span>PLEASE WAIT...</span></div>
</form>
<div class="lx-links" id="loginErr" style="color:#ff8ea0;min-height:18px"></div>
</div></div></section>

<div class="welcome-splash hidden" id="splash"><div class="ws-inner"><div class="ws-logo">WELCOME</div><div class="ws-name" id="splashName"></div></div></div>

<div class="app" id="app" style="display:none"><div class="wrap">
<header class="topbar">
  <div class="brandbox"><div class="brandtxt"><div class="brand-title">SCRAPY XITER | RESELLER PORTAL</div><div class="brand-sub" id="roleLine">Glory FF Pro</div></div></div>
  <div class="headright" style="flex-wrap:nowrap">
    <div class="balance-pill" title="Wallet" onclick="showPage('wallet')"><b id="balance">—</b></div>
    <button class="settings-trigger" id="settingsToggle" type="button" aria-label="Open menu" title="Menu" onclick="toggleMenu()">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M3 6h18M3 12h18M3 18h18"/></svg></button>
  </div>
</header>

<div class="settings-backdrop" id="settingsBackdrop" onclick="toggleMenu(false)"></div>
<aside class="settings-menu" id="settingsMenu" aria-label="Dashboard menu">
  <div class="drawer-head"><div class="drawer-user"><div class="avatar" id="drawerAvatar">S</div><div><b id="drawerName">—</b><span class="role-badge" id="drawerRole">RESELLER</span></div></div>
    <button class="drawer-close" type="button" aria-label="Close menu" onclick="toggleMenu(false)">✕</button></div>
  <div class="drawer-balance"><span>Wallet balance</span><b id="drawerBalance">—</b></div>
  <div class="drawer-section">Glory FF Pro</div>
  <button class="mi" data-page="gloryshop"><span>Store &amp; my groups</span></button>
  <button class="mi" data-page="wallet"><span>Wallet</span></button>
  <button class="mi" data-page="profile"><span>My profile</span></button>
  <div class="drawer-section admin-only">Admin</div>
  <button class="mi admin-only" data-page="gloryadmin"><span>Glory admin</span></button>
  <button class="mi admin-only" data-page="gloryprices"><span>Glory prices</span></button>
  <button class="mi admin-only" data-page="accounts"><span>Accounts &amp; wallets</span></button>
  <button class="mi admin-only" data-page="currencies"><span>Currencies</span></button>
  <button class="mi admin-only" data-page="backup"><span>Backup &amp; restore</span></button>
  <button class="mi logout" id="logoutBtn"><span>Log out</span></button>
</aside>

<main>
<section class="page" id="gloryshop">
  <div class="sec-head"><h2>Glory FF Pro store</h2><button class="btn" onclick="loadStore()">Refresh</button></div>
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:12px">
    <div class="stat"><small>My wallet</small><strong id="storeWallet">—</strong></div>
    <div class="stat"><small>Available regions</small><strong id="storeCount">—</strong></div>
  </div>
  <div id="storeCards" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:10px;margin-bottom:12px"></div>
  <div class="panel"><h2>Launch a group</h2>
    <div class="field"><label>Region</label><select id="buyRegion"></select></div>
    <div class="field"><label>Clan ID</label><input id="buyClan" maxlength="40" placeholder="Enter clan ID"></div>
    <div class="muted" id="buyPrice"></div>
    <button class="btn primary wide" onclick="buyGlory()">Buy &amp; launch</button>
    <div class="muted" id="buyMsg" style="margin-top:8px"></div>
  </div>
  <div class="panel"><div class="sec-head"><h2>My groups</h2><button class="btn" onclick="loadOrders()">Refresh</button></div><div id="myGroups" class="muted">Loading…</div></div>
</section>

<section class="page" id="wallet">
  <div class="sec-head"><h2>Wallet</h2><button class="btn" onclick="loadTx()">Refresh</button></div>
  <div class="stat" style="margin-bottom:12px"><small>Balance</small><strong id="walletBal">—</strong></div>
  <div class="panel"><h2>Transactions</h2><div id="txBox" class="muted">Loading…</div></div>
</section>

<section class="page" id="profile">
  <div class="panel"><h2>My profile</h2>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:12px">
      <div class="stat"><small>Username</small><strong id="profName">—</strong></div>
      <div class="stat"><small>Role</small><strong id="profRole">—</strong></div>
    </div>
    <div class="field"><label>Current password</label><input id="pwOld" type="password" autocomplete="current-password"></div>
    <div class="field"><label>New password (min 6 characters)</label><input id="pwNew" type="password" autocomplete="new-password"></div>
    <button class="btn primary wide" onclick="changePassword()">Update password</button>
    <div class="muted" id="pwMsg" style="margin-top:8px"></div>
    <div class="notice">Only admins can change usernames or other accounts' passwords.</div>
  </div>
</section>

<section class="page" id="gloryadmin">
  <div class="sec-head"><h2>Glory account</h2><button class="btn" onclick="loadAdminGlory()">Refresh</button></div>
  <div id="gloryStats" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:12px"></div>
  <div class="panel"><h2>Create coupon</h2>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">
      <div class="field"><label>Basic credits (0-100)</label><input id="cpBasic" type="number" min="0" max="100" value="1"></div>
      <div class="field"><label>Premium credits (0-20)</label><input id="cpPremium" type="number" min="0" max="20" value="0"></div>
    </div>
    <button class="btn primary wide" onclick="createCoupon()">Create coupon</button>
    <div class="muted" id="cpMsg" style="margin-top:8px"></div>
    <div id="cpList" style="margin-top:12px"></div>
  </div>
  <div class="panel"><div class="sec-head"><h2>All groups</h2><button class="btn" onclick="loadOrders()">Refresh</button></div><div id="adminGroups" class="muted">Loading…</div></div>
</section>

<section class="page" id="gloryprices">
  <div class="panel"><h2>Glory prices</h2>
    <div class="field"><label>Edit prices for</label><select id="pricesUser" onchange="loadPriceTable()"></select></div>
    <div class="notice">Prices are in LKR. A reseller price left blank uses the default price.</div>
    <div id="priceTable" class="tablewrap"></div>
    <button class="btn primary wide" onclick="savePrices()">Save prices</button>
    <div class="muted" id="priceMsg" style="margin-top:8px"></div>
  </div>
</section>

<section class="page" id="accounts">
  <div class="panel"><h2>Add reseller</h2>
    <div class="field"><label>Username</label><input id="nrUser" maxlength="40"></div>
    <div class="field"><label>Password (min 6 characters)</label><input id="nrPass" type="password" autocomplete="new-password"></div>
    <div class="field"><label>Currency</label><select id="nrCur"></select></div>
    <button class="btn primary wide" onclick="addReseller()">Add reseller</button>
    <div class="muted" id="nrMsg" style="margin-top:8px"></div>
  </div>
  <div class="panel"><div class="sec-head"><h2>Accounts</h2><button class="btn" onclick="loadAccounts()">Refresh</button></div><div id="accountList" class="tablewrap"></div></div>
</section>

<section class="page" id="currencies">
  <div class="panel"><h2>Currencies</h2><div class="notice">Rate = how many units of the currency equal 1 LKR.</div><div id="curList" class="tablewrap"></div></div>
  <div class="panel"><h2>Add or update currency</h2>
    <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px">
      <div class="field"><label>Code</label><input id="ccCode" maxlength="5" placeholder="USD"></div>
      <div class="field"><label>Name</label><input id="ccName" maxlength="40" placeholder="US Dollar"></div>
      <div class="field"><label>Rate per 1 LKR</label><input id="ccRate" type="number" step="0.000001" placeholder="0.0032"></div>
    </div>
    <button class="btn primary wide" onclick="saveCurrency()">Save currency</button>
  </div>
</section>

<section class="page" id="backup">
  <div class="panel"><h2>Backup</h2><div class="muted" style="margin-bottom:10px">Downloads every table, including accounts and transactions. Keep the file private.</div><button class="btn primary wide" onclick="downloadBackup()">Download backup</button></div>
  <div class="panel"><h2>Restore</h2><div class="muted" style="margin-bottom:10px">Restoring replaces all current data.</div>
    <input type="file" id="restoreFile" accept="application/json" style="margin-bottom:10px">
    <button class="btn danger wide" onclick="restoreBackup()">Restore from file</button>
  </div>
</section>
</main>
</div></div>
<div class="toast" id="toast"></div>

<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let TOKEN=localStorage.getItem('sxr_token')||'',ME=null,STORE=[],ORDERS=[],USERS=[],CURS=[],PRICE_ROWS=[],CUR_PAGE='';

function toast(m){const t=$('toast');t.textContent=m;t.classList.add('show');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove('show'),2600)}

async function api(path,o={}){
  const h={'Content-Type':'application/json'};
  if(TOKEN)h.Authorization='Bearer '+TOKEN;
  const method=o.method||(o.body!==undefined?'POST':'GET');
  let r;
  try{r=await fetch(path,{method,headers:h,body:o.body!==undefined?JSON.stringify(o.body):undefined})}
  catch(e){return {ok:false,status:0,data:{error:'Network error. Check your connection.'}}}
  let data={};try{data=await r.json()}catch(e){}
  if(r.status===401&&path!=='/api/login')logout(true);
  return {ok:r.ok,status:r.status,data};
}

/* login */
function showLogin(){
  $('app').style.display='none';
  $('loginScreen').classList.remove('leaving');$('loginScreen').style.display='';
  $('splash').classList.add('hidden');
}
function toggleMenu(force){
  const open=typeof force==='boolean'?force:!$('settingsMenu').classList.contains('open');
  $('settingsMenu').classList.toggle('open',open);$('settingsBackdrop').classList.toggle('open',open);
}
function logout(silent){
  if(TOKEN)fetch('/api/logout',{method:'POST',headers:{Authorization:'Bearer '+TOKEN}}).catch(()=>{});
  TOKEN='';localStorage.removeItem('sxr_token');ME=null;toggleMenu(false);showLogin();
  if(silent)toast('Session ended. Log in again.');
}
$('logoutBtn').onclick=()=>logout(false);

async function boot(){
  const r=await api('/api/me');
  if(!r.ok)return false;
  ME=r.data;
  const admin=ME.role==='admin';
  $('balance').textContent=ME.balance_display;
  $('drawerName').textContent=ME.name;
  $('drawerAvatar').textContent=(ME.name||'S').charAt(0).toUpperCase();
  $('drawerRole').textContent=admin?'ADMIN':'RESELLER';
  $('roleLine').textContent=admin?'Admin · Glory FF Pro':'Reseller · Glory FF Pro';
  $('drawerBalance').textContent=ME.balance_display;
  document.querySelectorAll('.admin-only').forEach(e=>e.style.display=admin?'':'none');
  $('loginScreen').style.display='none';
  $('app').style.display='';
  $('app').classList.remove('entering');void $('app').offsetWidth;$('app').classList.add('entering');
  showPage('gloryshop');
  return true;
}

$('loginForm').addEventListener('submit',async e=>{
  e.preventDefault();
  $('loginErr').textContent='';
  $('loginLoading').classList.add('show');$('loginSubmit').disabled=true;
  const r=await api('/api/login',{body:{username:$('loginName').value.trim(),password:$('loginPass').value}});
  $('loginLoading').classList.remove('show');$('loginSubmit').disabled=false;
  if(!r.ok){
    $('loginErr').textContent=r.data.error||'Login failed.';
    $('loginScreen').querySelector('.lx-card').animate([{transform:'translateX(-8px)'},{transform:'translateX(8px)'},{transform:'translateX(0)'}],{duration:260});
    return;
  }
  TOKEN=r.data.token;localStorage.setItem('sxr_token',TOKEN);
  $('loginPass').value='';
  $('splashName').textContent=r.data.user.name;
  $('splash').classList.remove('hidden','out');
  await new Promise(res=>setTimeout(res,1100));
  const ok=await boot();
  if(!ok){showLogin();return}
  $('splash').classList.add('out');
  setTimeout(()=>$('splash').classList.add('hidden'),500);
});

/* pages */
const LOADERS={gloryshop:()=>{loadStore();loadOrders()},wallet:loadTx,profile:loadProfile,
  gloryadmin:loadAdminGlory,gloryprices:loadPriceUsers,accounts:loadAccounts,currencies:loadCurrencies,backup:()=>{}};
function showPage(id){
  document.querySelectorAll('.page').forEach(p=>p.classList.toggle('active',p.id===id));
  document.querySelectorAll('.settings-menu .mi').forEach(b=>b.classList.toggle('active',b.dataset.page===id));
  CUR_PAGE=id;
  const f=LOADERS[id];if(f)f();
}
document.querySelectorAll('.settings-menu .mi[data-page]').forEach(b=>b.addEventListener('click',()=>{toggleMenu(false);showPage(b.dataset.page)}));

async function refreshMe(){const r=await api('/api/me');if(r.ok){ME=r.data;$('balance').textContent=ME.balance_display;$('drawerBalance').textContent=ME.balance_display;}}

/* store */
async function loadStore(){
  const r=await api('/api/store');
  if(!r.ok)return toast(r.data.error||'Could not load the store.');
  STORE=r.data.regions;
  $('storeWallet').textContent=r.data.balance_display;
  $('storeCount').textContent=STORE.length;
  $('storeCards').innerHTML=STORE.map((x,i)=>`<div class="panel" style="margin:0"><b>${esc(x.region_name)}</b> <span class="muted">· ${esc(x.tier)}</span><div style="font-size:20px;font-weight:800;margin:8px 0">${esc(x.price_display)}</div><button class="btn wide" onclick="pickRegion(${i})">Select</button></div>`).join('')||'<div class="empty">No regions are enabled for your account yet.</div>';
  const old=$('buyRegion').value;
  $('buyRegion').innerHTML=STORE.map(x=>`<option value="${esc(x.id)}">${esc(x.region_name)} · ${esc(x.tier)} · ${esc(x.price_display)}</option>`).join('')||'<option value="">No regions</option>';
  if(STORE.some(x=>x.id===old))$('buyRegion').value=old;
  updateBuyPrice();
}
function pickRegion(i){$('buyRegion').value=STORE[i].id;updateBuyPrice();$('buyClan').focus()}
function updateBuyPrice(){const x=STORE.find(v=>v.id===$('buyRegion').value);$('buyPrice').textContent=x?'Price: '+x.price_display+' · '+x.tier+' credit':'Choose a region.'}
$('buyRegion').addEventListener('change',updateBuyPrice);

async function buyGlory(){
  const region=$('buyRegion').value,clan=$('buyClan').value.trim();
  if(!region||!clan)return toast('Choose a region and enter a clan ID.');
  if(!/^[A-Za-z0-9_-]{1,40}$/.test(clan))return toast('Invalid clan ID.');
  const x=STORE.find(v=>v.id===region);
  if(!x)return toast('Refresh the store first.');
  if(!confirm(`Launch ${x.region_name} for ${x.price_display}?`))return;
  const rid=(crypto.randomUUID?crypto.randomUUID():Date.now()+'-'+Math.random().toString(36).slice(2));
  $('buyMsg').textContent='Launching…';
  const r=await api('/api/buy',{body:{region,clan_id:clan,request_id:rid}});
  $('buyMsg').textContent=r.ok?`Launched. Group ID: ${r.data.group_id}`:(r.data.error||'Purchase failed.');
  if(r.ok){$('buyClan').value='';await refreshMe();loadStore();loadOrders();loadTx()}
}

/* groups */
function statusTag(s){
  const v=String(s||'unknown').toLowerCase();
  const on=['active','running','online','enabled','started'].includes(v);
  return `<span style="color:${on?'#22c55e':'#ef4444'};font-weight:700">● ${esc(s||'unknown')}</span>`;
}
async function loadOrders(){
  const r=await api('/api/orders');
  if(!r.ok){const m=r.data.error||'Could not load groups.';$('myGroups').textContent=m;return}
  ORDERS=r.data.orders;
  const admin=ME&&ME.role==='admin';
  const table=(admin)=>ORDERS.length?`<div class="tablewrap"><table><thead><tr><th>Region</th><th>Clan</th><th>Group</th>${admin?'<th>Owner</th>':''}<th>Status</th><th>Actions</th></tr></thead><tbody>${ORDERS.map((o,i)=>`<tr><td>${esc(o.region_name)}</td><td>${esc(o.clan_id)}</td><td class="mono">${esc(o.group_id)}</td>${admin?`<td>${esc(o.user)}</td>`:''}<td>${statusTag(o.status)}</td><td style="white-space:nowrap"><button class="btn" onclick="groupAction(${i},'get-glory')">Glory</button> <button class="btn" onclick="groupAction(${i},'get-clan-info')">Clan info</button> <button class="btn" onclick="groupAction(${i},'restart')">Restart</button> <button class="btn" onclick="groupAction(${i},'stop')">Stop</button>${admin?` <button class="btn danger" onclick="groupAction(${i},'delete')">Delete</button>`:''}</td></tr>`).join('')}</tbody></table></div>`:'<div class="empty">No groups yet.</div>';
  $('myGroups').innerHTML=table(false);
  if($('adminGroups'))$('adminGroups').innerHTML=table(admin);
}
async function groupAction(i,a){
  const o=ORDERS[i];if(!o)return;
  if(['stop','restart','delete'].includes(a)&&!confirm(a.toUpperCase()+' this group?'+(a==='delete'?' This is permanent.':'')))return;
  const r=await api('/api/group-action',{body:{group_id:o.group_id,action:a}});
  if(!r.ok)return toast(r.data.error||'Action failed.');
  if(a==='get-glory'||a==='get-clan-info')alert(JSON.stringify(r.data,null,2));else toast('Done.');
  loadOrders();
}

/* wallet */
async function loadTx(){
  await refreshMe();
  $('walletBal').textContent=ME?ME.balance_display:'—';
  const r=await api('/api/transactions');
  if(!r.ok)return toast(r.data.error||'Could not load transactions.');
  const rows=r.data.transactions,admin=ME&&ME.role==='admin';
  $('txBox').innerHTML=rows.length?`<div class="tablewrap"><table><thead><tr><th>When (UTC)</th>${admin?'<th>Account</th>':''}<th>Type</th><th>Amount</th><th>Note</th></tr></thead><tbody>${rows.map(t=>`<tr><td>${esc(t.created)}</td>${admin?`<td>${esc(t.user)}</td>`:''}<td>${esc(t.kind)}</td><td style="color:${t.amount<0?'#ff8ea0':'#22c55e'}">${esc(t.display)}</td><td>${esc(t.note)}</td></tr>`).join('')}</tbody></table></div>`:'<div class="empty">No transactions yet.</div>';
}

/* profile */
function loadProfile(){
  if(!ME)return;
  $('profName').textContent=ME.name;
  $('profRole').textContent=ME.role==='admin'?'Admin':'Reseller';
}
async function changePassword(){
  const r=await api('/api/password',{body:{old:$('pwOld').value,new:$('pwNew').value}});
  $('pwMsg').textContent=r.ok?'Password changed.':(r.data.error||'Failed.');
  if(r.ok){$('pwOld').value='';$('pwNew').value=''}
}

/* admin: glory */
async function loadAdminGlory(){
  const r=await api('/api/admin/overview');
  if(!r.ok){$('gloryStats').innerHTML=`<div class="notice" style="grid-column:1/-1">${esc(r.data.error||'Could not reach FFGlory.')}</div>`;$('cpList').innerHTML='';return}
  const a=r.data.account||{},g=r.data.groups||[],p=r.data.pricing||{},c=r.data.coupons||[];
  const stat=(k,v)=>`<div class="stat"><small>${k}</small><strong>${esc(v)}</strong></div>`;
  $('gloryStats').innerHTML=stat('Basic credits',a.basic_credits??0)+stat('Premium credits',a.premium_credits??0)+stat('Max groups',a.max_groups??'—')+stat('Groups on account',g.length)+stat('Regions',(p.regions||[]).length);
  $('cpList').innerHTML=c.length?c.map(x=>`<div class="download-item"><div><b class="mono">${esc(x.code)}</b><div class="muted">Basic ${esc(x.basic_credits)} · Premium ${esc(x.premium_credits)} · ${esc(x.status)}</div></div>${x.status==='active'?`<button class="btn danger" onclick="cancelCoupon('${esc(x.code)}')">Cancel</button>`:''}</div>`).join(''):'<div class="muted">No coupons.</div>';
  loadOrders();
}
async function createCoupon(){
  const r=await api('/api/admin/coupons',{body:{basic_credits:Number($('cpBasic').value),premium_credits:Number($('cpPremium').value)}});
  $('cpMsg').textContent=r.ok?'Coupon created: '+(r.data.code||'ok'):(r.data.error||'Failed.');
  if(r.ok)loadAdminGlory();
}
async function cancelCoupon(code){
  if(!confirm('Cancel coupon '+code+'?'))return;
  const r=await api('/api/admin/coupons/cancel',{body:{code}});
  toast(r.ok?'Coupon cancelled.':(r.data.error||'Failed.'));
  loadAdminGlory();
}

/* admin: prices */
async function loadPriceUsers(){
  const r=await api('/api/admin/users');
  if(!r.ok)return toast(r.data.error||'Could not load accounts.');
  USERS=r.data.users;
  const keep=$('pricesUser').value;
  $('pricesUser').innerHTML='<option value="">Default prices (all resellers)</option>'+USERS.filter(u=>u.role==='reseller').map(u=>`<option value="${esc(u.name)}">${esc(u.name)}</option>`).join('');
  if([...$('pricesUser').options].some(o=>o.value===keep))$('pricesUser').value=keep;
  loadPriceTable();
}
async function loadPriceTable(){
  const user=$('pricesUser').value;
  const r=await api('/api/admin/regions'+(user?'?user='+encodeURIComponent(user):''));
  if(!r.ok)return toast(r.data.error||'Could not load regions.');
  PRICE_ROWS=r.data.regions;
  const isDef=!user;
  $('priceTable').innerHTML=PRICE_ROWS.length?`<table><thead><tr><th>Region</th><th>Tier</th><th>On</th><th>${isDef?'Price (LKR)':'Override (LKR)'}</th></tr></thead><tbody>${PRICE_ROWS.map((x,i)=>`<tr><td>${esc(x.region_name)}<div class="muted">${esc(x.region_code)}</div></td><td>${esc(x.tier)}</td><td><input type="checkbox" id="pe_${i}" ${x.enabled?'checked':''} style="width:auto"></td><td><input id="pp_${i}" type="number" min="0" step="0.01" value="${(isDef||x.has_override)?esc(x.price):''}" placeholder="${isDef?'':'default '+esc(x.default_price)}"></td></tr>`).join('')}</tbody></table>`:'<div class="empty">No regions returned by FFGlory.</div>';
}
async function savePrices(){
  const user=$('pricesUser').value;
  const regions=PRICE_ROWS.map((x,i)=>{const raw=$('pp_'+i).value.trim();return {id:x.id,enabled:$('pe_'+i).checked,price:raw===''?null:Number(raw)}});
  const r=await api('/api/admin/regions',{body:{user,regions}});
  $('priceMsg').textContent=r.ok?'Prices saved.':(r.data.error||'Save failed.');
  if(r.ok)loadPriceTable();
}

/* admin: accounts */
async function loadAccounts(){
  const r=await api('/api/admin/users');
  if(!r.ok)return toast(r.data.error||'Could not load accounts.');
  USERS=r.data.users;CURS=r.data.currencies;
  $('nrCur').innerHTML='<option value="">None (LKR)</option>'+CURS.map(c=>`<option value="${esc(c.code)}">${esc(c.code)} · ${esc(c.name)}</option>`).join('');
  $('accountList').innerHTML=USERS.length?`<table><thead><tr><th>Account</th><th>Role</th><th>Currency</th><th>Wallet (LKR)</th><th>Overrides</th><th>Actions</th></tr></thead><tbody>${USERS.map((x,i)=>{const adm=x.role==='admin';return `<tr><td><b>${esc(x.name)}</b><div class="muted">${esc(x.created||'')}</div></td><td><span class="tag">${esc(x.role)}</span></td>
    <td>${adm?'<span class="muted">—</span>':`<select style="width:auto" onchange="setCurrency(${i},this.value)"><option value="" ${x.currency?'':'selected'}>None (LKR)</option>${CURS.map(c=>`<option value="${esc(c.code)}" ${c.code===x.currency?'selected':''}>${esc(c.code)} · ${esc(c.name)}</option>`).join('')}</select>`}</td>
    <td>${adm?'—':esc(Number(x.balance).toFixed(2))}</td><td>${adm?'—':x.overrides}</td>
    <td style="white-space:nowrap">${adm?'':`<button class="btn" onclick="topUp(${i})">Top up</button> `}<button class="btn" onclick="setUserPassword(${i})">Password</button> <button class="btn" onclick="renameUser(${i})">Username</button>${adm?'':` <button class="btn danger" onclick="deleteReseller(${i})">Delete</button>`}</td></tr>`}).join('')}</tbody></table>`:'<div class="empty">No accounts yet.</div>';
}
async function addReseller(){
  const r=await api('/api/admin/resellers',{body:{username:$('nrUser').value.trim(),password:$('nrPass').value,currency:$('nrCur').value}});
  $('nrMsg').textContent=r.ok?'Reseller added.':(r.data.error||'Failed.');
  if(r.ok){$('nrUser').value='';$('nrPass').value='';loadAccounts()}
}
async function setCurrency(i,code){
  const r=await api('/api/admin/resellers/'+encodeURIComponent(USERS[i].name)+'/edit',{body:{currency:code}});
  toast(r.ok?'Currency saved.':(r.data.error||'Failed.'));
  loadAccounts();
}
async function topUp(i){
  const v=prompt('Amount in LKR for '+USERS[i].name+' (use a minus sign to deduct)');
  if(v===null)return;
  const note=prompt('Note (optional)')||'';
  const r=await api('/api/admin/wallet',{body:{name:USERS[i].name,amount:Number(v),note}});
  toast(r.ok?'Wallet now LKR '+r.data.balance.toFixed(2):(r.data.error||'Failed.'));
  loadAccounts();
}
async function setUserPassword(i){
  const pw=prompt('New password for '+USERS[i].name+' (min 6 characters)');
  if(!pw)return;
  const r=await api('/api/admin/users/'+encodeURIComponent(USERS[i].name)+'/password',{body:{password:pw}});
  toast(r.ok?'Password updated.':(r.data.error||'Failed.'));
}
async function renameUser(i){
  const v=prompt('New username for '+USERS[i].name+' (3-40 characters)',USERS[i].name);
  if(!v||v.trim()===USERS[i].name)return;
  const r=await api('/api/admin/users/'+encodeURIComponent(USERS[i].name)+'/rename',{body:{username:v.trim()}});
  toast(r.ok?'Username changed.':(r.data.error||'Failed.'));
  loadAccounts();
}
async function deleteReseller(i){
  if(!confirm('Delete reseller '+USERS[i].name+'? Their order and transaction history is kept.'))return;
  const r=await api('/api/admin/resellers/'+encodeURIComponent(USERS[i].name),{method:'DELETE'});
  toast(r.ok?'Reseller deleted.':(r.data.error||'Failed.'));
  loadAccounts();
}

/* admin: currencies */
async function loadCurrencies(){
  const r=await api('/api/admin/currencies');
  if(!r.ok)return toast(r.data.error||'Could not load currencies.');
  CURS=r.data.currencies;
  $('curList').innerHTML=CURS.length?`<table><thead><tr><th>Code</th><th>Name</th><th>Rate per 1 LKR</th><th></th></tr></thead><tbody>${CURS.map(c=>`<tr><td>${esc(c.code)}</td><td>${esc(c.name)}</td><td>${esc(c.rate)}</td><td><button class="btn danger" onclick="deleteCurrency('${esc(c.code)}')">Remove</button></td></tr>`).join('')}</tbody></table>`:'<div class="empty">No currencies yet. Accounts without a currency use LKR.</div>';
}
async function saveCurrency(){
  const r=await api('/api/admin/currencies',{body:{code:$('ccCode').value.trim().toUpperCase(),name:$('ccName').value.trim(),rate:Number($('ccRate').value)}});
  toast(r.ok?'Currency saved.':(r.data.error||'Failed.'));
  if(r.ok)loadCurrencies();
}
async function deleteCurrency(code){
  if(!confirm('Remove '+code+'? Resellers using it fall back to LKR.'))return;
  const r=await api('/api/admin/currencies/'+encodeURIComponent(code),{method:'DELETE'});
  toast(r.ok?'Currency removed.':(r.data.error||'Failed.'));
  loadCurrencies();
}

/* admin: backup */
async function downloadBackup(){
  const r=await fetch('/api/admin/backup',{headers:{Authorization:'Bearer '+TOKEN}});
  if(!r.ok)return toast('Backup failed.');
  const blob=await r.blob();
  const a=document.createElement('a');
  a.href=URL.createObjectURL(blob);a.download='scrapy-xiter-backup.json';a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),4000);
}
async function restoreBackup(){
  const f=$('restoreFile').files[0];
  if(!f)return toast('Choose a backup file first.');
  if(!confirm('Restore will REPLACE all current data. Continue?'))return;
  let data;
  try{data=JSON.parse(await f.text())}catch(e){return toast('That file is not valid JSON.')}
  const r=await api('/api/admin/restore',{body:data});
  toast(r.ok?'Restore complete.':(r.data.error||'Restore failed.'));
  if(r.ok)boot();
}

/* start */
if(TOKEN){boot().then(ok=>{if(!ok)showLogin()})}else{showLogin()}

</script>
</body></html>
'''


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=False)
