import sqlite3,time
from helpdesk import day as local_day
def day():return local_day(time.time())
from gateway_lab import STAFF
CAP=200
def provision(path, registry):
    # Only called by the offline lab initializer, never on a service restart.
    with path.open("xb"):
        pass
    db = sqlite3.connect(path)
    try:
        with db:
            db.execute("CREATE TABLE scope(run TEXT PRIMARY KEY)")
            db.execute("INSERT INTO scope VALUES(?)", (registry["run"],))
            db.execute("CREATE TABLE uses(id TEXT PRIMARY KEY,staff TEXT NOT NULL,day TEXT NOT NULL)")
            db.execute("CREATE INDEX totals ON uses(staff,day)")
            db.executemany("INSERT INTO uses VALUES (?,?,?)",
                [(f"fixture-{u}-{i}", u, day()) for u in STAFF for i in range(CAP - 1)])
    finally:
        db.close()


def counts(path):
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        return dict(db.execute("SELECT staff,count(*) FROM uses WHERE day=? GROUP BY staff", (day(),)))
    finally:
        db.close()


def book(path, task, registry):
    try:
        db = sqlite3.connect(path.as_uri() + "?mode=rw", timeout=5, uri=True)
        try:
            db.execute("PRAGMA synchronous=FULL")
            with db:
                db.execute("BEGIN IMMEDIATE")
                if db.execute("SELECT run FROM scope").fetchall() != [(registry["run"],)]:
                    return "ledger"
                if task["expires"] <= time.time():
                    return "expiry"
                if db.execute("SELECT 1 FROM uses WHERE id=?", (task["id"],)).fetchone():
                    return "replay"
                now = day()
                user = task["user"]
                used = db.execute("SELECT COUNT(*) FROM uses WHERE staff=? AND day=?", (user, now)).fetchone()[0]
                if used >= CAP:
                    return "limit"
                db.execute("INSERT INTO uses VALUES(?,?,?)", (task["id"], user, now))
            return "ok"
        finally:
            db.close()
    except sqlite3.Error:
        return "ledger"
