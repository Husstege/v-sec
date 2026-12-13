# E53 adaptation of the E51 source in ORIGIN.json. See CHANGES.md.
import os,sys,json,subprocess,secrets,uuid,time,datetime as dt,tempfile,sqlite3
from pathlib import Path
import eenmalig_rol as w
import eenmalig_client as c
from processen import rk,canon,sha,utc,require,send,MLDSA65PublicKey,Ed25519PublicKey,work,tool,media
here=Path(__file__).resolve()
class Child:
    def __init__(self,mode,root):
        env={k:os.environ[k] for k in ('SystemRoot','WINDIR','TEMP','TMP','PATH','DOTNET_ROOT','DOTNET_NOLOGO','DOTNET_CLI_HOME','DOTNET_CLI_TELEMETRY_OPTOUT') if k in os.environ}
        # A Windows venv executable launches an extra process. Wait on the actual interpreter.
        self.p=subprocess.Popen([sys._base_executable,'-I','-S','-B',str(here),sys.argv[1],'worker',mode,str(root)],cwd=rk.acc.ROOT,env=env,
                         stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,close_fds=True)
    def close(self):
        if not self.p.stdin.closed:
            try:self.p.stdin.close()
            except OSError:pass
        if self.p.poll() is None:
            try:self.p.wait(timeout=12)
            except subprocess.TimeoutExpired:
                self.p.terminate()
                self.p.wait(timeout=8)
        if not self.p.stdout.closed:self.p.stdout.close()
    def give(self,msg):
        self.p.stdin.write(canon(msg).decode()+'\n')
        self.p.stdin.flush()
    def take(self):
        line=self.p.stdout.readline()
        require(line,'unexpected pipe EOF')
        return json.loads(line)
    def exit(self):
        # Wait on the Windows process handle BEFORE closing stdin. A PID change is insufficient.
        rc=self.p.wait(timeout=10)
        state=dict(pid=self.p.pid,exit_code=rc,observed_utc=utc(),input_open=not self.p.stdin.closed,
                   eof=self.p.stdout.read()=='',elapsed_wait_complete_ns=time.perf_counter_ns())
        self.p.stdin.close()
        self.p.stdout.close()
        require(rc==0 and state['input_open'] and state['eof'],'autonomous exit')
        return state
def digest(c):return sha(canon([c['invoice'],c['field'],c['value']]))
def ledger(root):
    states={}
    for k in w.ROLES:
        conn=w.db(root/k)
        try:
            require(conn.execute('PRAGMA integrity_check').fetchone()==('ok',),'sqlite')
            states[k]=conn.execute('SELECT id,nonce,binding,phase FROM used ORDER BY id').fetchall()
        finally:conn.close()
    return states
