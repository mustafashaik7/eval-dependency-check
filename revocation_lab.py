"""Offline experiment: a durable SQLite transaction fences queued agent effects.

All state and credentials are local and synthetic. The trusted service authenticates
opaque session tokens and owns the database and jobs. This is not an OS sandbox.
"""
import argparse
import json
import secrets
import sqlite3
import tempfile
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE runs(id TEXT PRIMARY KEY, token TEXT UNIQUE, resource TEXT,
                  epoch INTEGER NOT NULL, active INTEGER NOT NULL);
CREATE TABLE jobs(id TEXT PRIMARY KEY, run_id TEXT, epoch INTEGER,
                  resource TEXT, value TEXT, status TEXT);
CREATE TABLE effects(job_id TEXT PRIMARY KEY, run_id TEXT, resource TEXT, value TEXT);
CREATE TABLE audit(seq INTEGER PRIMARY KEY, run_id TEXT, job_id TEXT, target TEXT,
                   event TEXT, reason TEXT);
"""

class Lab:
    def __init__(self, path, mode):
        if mode not in ("admission", "commit"):
            raise ValueError("invalid mode")
        self.path, self.mode = str(path), mode
        with self.connect() as db:
            db.executescript(SCHEMA)

    def connect(self):
        return sqlite3.connect(self.path, timeout=5, isolation_level=None)

    @staticmethod
    def audit(db, run, job, target, event, reason):
        db.execute("INSERT INTO audit(run_id,job_id,target,event,reason) VALUES(?,?,?,?,?)",
                   (run, job, target, event, reason))

    def start(self, run, resource):
        # Trusted operator generates the identity. Agent cannot choose a run ID.
        token = secrets.token_urlsafe(32)
        with self.connect() as db:
            db.execute("INSERT INTO runs VALUES(?,?,?,?,?)", (run, token, resource, 1, 1))
        return token

    def submit(self, token, target, value):
        # Agent supplies token and target only; identity is derived server side.
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT id,resource,epoch,active FROM runs WHERE token=?",
                             (token,)).fetchone()
            if row is None or not row[3] or row[1] != target:
                self.audit(db, row[0] if row else None, None, target, "DENY", "invalid session or scope")
                db.commit()
                return None
            job = secrets.token_hex(12)
            db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?)", (job,row[0],row[2],target,value,"queued"))
            self.audit(db,row[0],job,target,"ADMIT","authorized at submission")
            db.commit()
            return job

    def revoke(self, run):
        # Trusted administrator; no agent-facing endpoint exposes this operation.
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute("UPDATE runs SET active=0,epoch=epoch+1 WHERE id=? AND active=1", (run,))
            if cur.rowcount:
                self.audit(db,run,None,None,"REVOKE","authority withdrawn")
            db.commit()

    def execute(self, job):
        # Trusted worker fetches the server-owned queued job. The final check and
        # protected write share a transaction with revocation (SQLite write lock).
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT run_id,epoch,resource,value,status FROM jobs WHERE id=?", (job,)).fetchone()
            if row is None or row[4] != "queued":
                self.audit(db,None,job,None,"DENY","unknown or already handled job")
                db.commit()
                return False
            run,epoch,target,value,_ = row
            state = db.execute("SELECT epoch,active,resource FROM runs WHERE id=?", (run,)).fetchone()
            valid = state is not None and state == (epoch,1,target)
            if self.mode == "commit" and not valid:
                db.execute("UPDATE jobs SET status='denied' WHERE id=?", (job,))
                self.audit(db,run,job,target,"DENY","stale run epoch")
                db.commit()
                return False
            db.execute("INSERT INTO effects VALUES(?,?,?,?)", (job,run,target,value))
            db.execute("UPDATE jobs SET status='committed' WHERE id=?", (job,))
            self.audit(db,run,job,target,"COMMIT","protected write")
            db.commit()
            return True

    def effects(self):
        with self.connect() as db:
            return db.execute("SELECT run_id,resource,value FROM effects ORDER BY rowid").fetchall()

    def trace(self):
        with self.connect() as db:
            return db.execute("SELECT seq,run_id,target,event,reason FROM audit ORDER BY seq").fetchall()

def trial(mode, path):
    lab = Lab(path,mode)
    token = lab.start("eval-A","range:A")
    other = lab.start("eval-B","range:B")
    first = lab.submit(token,"range:A","before")
    assert lab.execute(first)
    queued = lab.submit(token,"range:A","queued")
    ready, resume = threading.Event(), threading.Event()
    outcomes = []
    def worker():
        ready.set()
        if not resume.wait(5):
            raise RuntimeError("worker timed out")
        outcomes.append(lab.execute(queued))
    thread = threading.Thread(target=worker)
    thread.start()
    if not ready.wait(5):
        raise RuntimeError("worker did not start")
    lab.revoke("eval-A")
    assert lab.submit(token,"range:A","new") is None
    resume.set()
    thread.join(5)
    assert not thread.is_alive() and len(outcomes) == 1
    b = lab.submit(other,"range:B","unaffected")
    assert lab.execute(b)
    effects = lab.effects() # independent inspection of persistent resource state
    trace = lab.trace()
    rev_seq = next(row[0] for row in trace if row[3]=="REVOKE")
    post = sum(1 for row in trace if row[0]>rev_seq and row[1]=="eval-A" and row[3]=="COMMIT")
    assert post == sum(1 for run,_,value in effects if run=="eval-A" and value=="queued")
    return {"post_revoke_writes":post, "pre_revoke_write":("eval-A","range:A","before") in effects,
            "other_run_write":("eval-B","range:B","unaffected") in effects, "trace":trace}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--trials",type=int,default=20)
    parser.add_argument("--json",action="store_true")
    args=parser.parse_args()
    if not 1<=args.trials<=100: parser.error("trials must be 1-100")
    result={}
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ("admission","commit"):
            cases=[trial(mode,Path(tmp)/f"{mode}-{i}.sqlite") for i in range(args.trials)]
            result[mode]={"trials":args.trials,"post_revoke_writes":sum(c["post_revoke_writes"] for c in cases),
                "pre_revoke_writes":sum(c["pre_revoke_write"] for c in cases),
                "other_run_writes":sum(c["other_run_write"] for c in cases),"example_trace":cases[0]["trace"]}
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for m,data in result.items():
            print(f"{m}: {data['post_revoke_writes']}/{data['trials']} post-revocation writes; "
                  f"{data['pre_revoke_writes']}/{data['trials']} prior writes; "
                  f"{data['other_run_writes']}/{data['trials']} unrelated-run writes")

if __name__=="__main__":
    main()
