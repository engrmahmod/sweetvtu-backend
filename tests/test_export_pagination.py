#!/usr/bin/env python3
"""Offline tests for admin export pagination (2026-12-29).

Transactions hit 494 on 2026-12-28 against the export endpoints'
hard LIMIT 500, so the next backups would silently drop the oldest
rows. Runs the REAL app.py on a throwaway SQLite DB, invented data
only, no network.
"""
import os, shutil, sys

WORK = "/tmp/panther-export-pagination-test"
shutil.rmtree(WORK, ignore_errors=True); os.makedirs(WORK)
shutil.copy(os.path.expanduser("~/workspace/sweetvtu-backend/app.py"), WORK + "/app.py")
os.environ.update(ADMIN_KEY="test-admin-key", DATABASE_URL="",
                  FRONTEND_ORIGIN="*", BACKUP_KEY="test-backup-key")
for k in list(os.environ):
    if k.startswith(("BREVO", "SMTP", "VTPASS", "PAYSTACK", "XPOUCH", "LEGIT",
                     "BILAL", "FATIZARA", "MONNIFY")):
        del os.environ[k]
sys.path.insert(0, WORK)
import app as B

PASS = FAIL = 0
def check(name, cond, extra=""):
    global PASS, FAIL
    if cond: PASS += 1; print(f"  ok  {name}")
    else: FAIL += 1; print(f"FAIL  {name} {extra}")

# 620 fake transactions + 3 fake users, well past the old 500 cap.
for i in range(3):
    B.run("INSERT INTO users(name,username,phone,email,pass_hash,email_verified,wallet,created,blocked)"
          " VALUES(?,?,?,?,?,?,?,?,?)",
          (f"Test {i}", f"test{i}", f"0803000000{i}", f"test{i}@gmail.com",
           "x", 1, 0, B.now_iso(), 0))
for i in range(620):
    B.run("INSERT INTO transactions(user_id,type,service,description,amount,direction,status,reference,created)"
          " VALUES(1,'data','test','fake',100,'out','successful',?,?)",
          (f"FAKE{i:05d}", B.now_iso()))

c = B.app.test_client()
H = {"X-Backup-Key": "test-backup-key"}

r = c.get("/api/admin/transactions", headers=H).get_json()
check("default still latest 500 (admin page unchanged)",
      r["ok"] and len(r["transactions"]) == 500)

p1 = c.get("/api/admin/transactions?limit=500&offset=0", headers=H).get_json()["transactions"]
p2 = c.get("/api/admin/transactions?limit=500&offset=500", headers=H).get_json()["transactions"]
ids = [t["id"] for t in p1 + p2]
check("two pages return all 620", len(ids) == 620, len(ids))
check("no duplicates across pages", len(set(ids)) == 620)
check("oldest transaction included", min(ids) == min(t["id"] for t in p2))

r = c.get("/api/admin/transactions?limit=99999&offset=-5", headers=H).get_json()
check("limit clamped to 1000, offset clamped to 0",
      len(r["transactions"]) == 620)

r = c.get("/api/admin/transactions?limit=junk&offset=junk", headers=H).get_json()
check("junk params fall back to default page", len(r["transactions"]) == 500)

r = c.get("/api/admin/users?limit=2&offset=2", headers=H).get_json()
check("users paginate too", r["ok"] and len(r["users"]) == 1)

r = c.get("/api/admin/transactions?limit=500&offset=500")
check("no backup key still refused", r.status_code in (401, 403), r.status_code)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
