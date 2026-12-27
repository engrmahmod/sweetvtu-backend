#!/usr/bin/env python3
"""Offline tests for electricity-token extraction (2026-12-27 incident:
successful Kano prepaid purchase, token missing in app AND website).

Runs the REAL app.py against a throwaway SQLite DB in /tmp with provider
calls monkeypatched. No network, no real money, invented accounts only.
"""
import json, os, shutil, sys
from datetime import datetime, timedelta

WORK = "/tmp/panther-power-token-test"
shutil.rmtree(WORK, ignore_errors=True); os.makedirs(WORK)
shutil.copy(os.path.expanduser("~/workspace/sweetvtu-backend/app.py"), WORK + "/app.py")
os.environ.update(ADMIN_KEY="test-admin-key", DATABASE_URL="", FRONTEND_ORIGIN="*")
for k in list(os.environ):
    if k.startswith(("BREVO", "SMTP", "VTPASS", "PAYSTACK", "XPOUCH", "LEGIT",
                     "BILAL", "FATIZARA", "MONNIFY", "BACKUP")):
        del os.environ[k]
sys.path.insert(0, WORK)
import app as B
from werkzeug.security import generate_password_hash

PASS = FAIL = 0; failures = []
def check(name, cond, extra=""):
    global PASS, FAIL
    if cond: PASS += 1; print(f"  ok  {name}")
    else: FAIL += 1; failures.append(name); print(f"FAIL  {name} {extra}")

# ---- extractor fixtures ----
print("== extractor ==")
E = B._power_token_from_meta
check("top-level token", E({'token': '11112222333344445555'}) == '11112222333344445555')
check("data.token", E({'data': {'token': '22223333444455556666'}}) == '22223333444455556666')
check("raw.data.pin", E({'raw': {'data': {'pin': '33334444555566667777'}}}) == '33334444555566667777')
check("electricity_token", E({'electricity_token': '44445555666677778888'}) == '44445555666677778888')
check("token_code", E({'data': {'token_code': '55556666777788889999'}}) == '55556666777788889999')
check("numeric token coerced", E({'token': 12345678901234567890}) == '12345678901234567890')
check("Token: prefix stripped", E({'token': 'Token : 66667777888899990000'}) == '66667777888899990000')
check("stored meta json string", E(json.dumps({'token': '', 'raw': {'data': {'pin': '77778888999900001111'}}})) == '77778888999900001111')
check("content.transactions.token", E({'content': {'transactions': {'token': '88889999000011112222'}}}) == '88889999000011112222')
check("no token -> ''", E({'status': 'success'}) == '' and E(None) == '' and E('junk') == '')

# ---- buy paths against fake providers ----
B.run("INSERT INTO users(name,username,phone,email,pass_hash,tx_pin_hash,"
      "email_verified,wallet,created,blocked) VALUES(?,?,?,?,?,?,?,?,?,?)",
      ("Test Person", "testperson", "08030000001", "testperson@gmail.com",
       generate_password_hash("password123"), generate_password_hash("1234"),
       1, 100000, B.now_iso(), 0))
UID = B.q("SELECT id FROM users WHERE username='testperson'")[0]["id"]

def history_token(ref):
    rows = B.q("SELECT meta FROM transactions WHERE reference=?", (ref,))
    return E(rows[0]["meta"]) if rows else None

print("== LegitDataWay buy: nested data.pin ==")
B.legitdataway_post = lambda ep, pl: {'status': 'success', 'request-id': 'lw-1',
                                      'data': {'pin': 'Token: 10102020303040405050'}}
ok, info = B.debit_and_buy_legitdataway(UID, 2000, "Electricity 2000 (prepaid) -> 00000000000",
                                        'power', 'kano-electric', '/power', {})
check("buy ok + token in response", ok and info.get('token') == '10102020303040405050', info)
check("token stored in meta", history_token(info['reference']) == '10102020303040405050')

print("== Bilal buy: numeric top-level token ==")
B.bilal_post = lambda ep, pl: {'status': 'success', 'request-id': 'bl-1',
                               'token': 20203030404050506060}
ok, info = B.debit_and_buy_bilal(UID, 2000, "Electricity 2000 (prepaid) -> 00000000000",
                                 'power', 'kano-electric', '/power', {})
check("numeric token returned as string",
      ok and info.get('token') == '20203030404050506060' and isinstance(info['token'], str), info)

print("== Fatizara buy: data.electricity_token ==")
B.fatizara_post = lambda ep, pl: {'status': 'success', 'request-id': 'fz-1',
                                  'data': {'electricity_token': '30304040505060607070'}}
ok, info = B.debit_and_buy_fatizara(UID, 2000, "Electricity 2000 (prepaid) -> 00000000000",
                                    'power', 'kano-electric', '/power', {})
check("fatizara token extracted", ok and info.get('token') == '30304040505060607070', info)

print("== non-power buy never mines a pin field ==")
B.legitdataway_post = lambda ep, pl: {'status': 'success', 'request-id': 'lw-2',
                                      'data': {'pin': '99998888777766665555'}}
ok, info = B.debit_and_buy_legitdataway(UID, 500, "MTN airtime", 'airtime', 'mtn', '/airtime', {})
check("airtime response token empty", ok and info.get('token') == '', info)
_meta = json.loads(B.q("SELECT meta FROM transactions WHERE reference=?",
                       (info['reference'],))[0]["meta"])
check("airtime stored token field empty (raw kept for admin only)",
      _meta.get('token') == '', _meta)

print("== pending -> webhook settles with nested token ==")
B.legitdataway_post = lambda ep, pl: {'status': 'pending', 'request-id': 'lw-pending-1'}
ok, info = B.debit_and_buy_legitdataway(UID, 2000, "Electricity 2000 (prepaid) -> 00000000000",
                                        'power', 'kano-electric', '/power', {})
check("pending keeps debit, no token yet", (not ok) and info.get('pending') is True
      and info.get('token') == '', info)
pref = info['reference']
c = B.app.test_client()
r = c.post('/api/legitdataway/webhook',
           json={'request-id': 'lw-pending-1', 'status': 'success',
                 'data': {'token_code': '40405050606070708080'}})
check("webhook accepted", r.status_code == 200 and r.get_json().get('ok') is True, r.get_json())
row = B.q("SELECT status, meta FROM transactions WHERE reference=?", (pref,))[0]
check("webhook marks successful", row['status'] == 'successful', row['status'])
check("webhook token recoverable from meta", E(row['meta']) == '40405050606070708080', row['meta'])

print("== /api/history carries token string for power rows ==")
tok = "rawtesttoken123"
now = datetime.now(B.LAGOS)
B.run("INSERT INTO tokens(token,user_id,created,expires_at,last_seen,client) "
      "VALUES(?,?,?,?,?,?)",
      (B._token_hash(tok), UID, B.now_iso(),
       (now + timedelta(days=1)).isoformat(timespec="seconds"), B.now_iso(), "web"))
r = c.get('/api/history', headers={'Authorization': 'Bearer ' + tok})
j = r.get_json()
power = [t for t in j.get('transactions', []) if t.get('type') == 'power']
check("history ok", r.status_code == 200 and j.get('ok') is True, j)
check("every power row has string token key",
      bool(power) and all(isinstance(t.get('token'), str) for t in power), power)
check("webhook-settled token in history",
      any(t.get('reference') == pref and t.get('token') == '40405050606070708080'
          for t in power), power)
check("nested-pin token in history",
      any(t.get('token') == '10102020303040405050' for t in power), power)

print(f"\n{PASS} passed, {FAIL} failed")
if failures:
    print("failures:", failures); sys.exit(1)
