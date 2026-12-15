"""Local setup, trusted operator console and demonstrations."""
import os,sys,time,json,tempfile,subprocess
from pathlib import Path
from core.base import HOME,inventory
from core.service import Session,init,operator,decide
from api import serve
from vsec import Client
def demo(full):
    with tempfile.TemporaryDirectory() as tmp:
        home=Path(tmp)/'demo'
        init(home,True)
        s=Session(home)
        try:
            with serve(s) as port:
                print('E60 · LOCAL SIMULATION · automatic synthetic approval',flush=True)
                for owner,task,fields in [('sales','customer_contact',['naam','telefoon']),('finance','customer_finance',['openstaand_bedrag','iban'])]:
                    c=Client(home/'clients'/(owner+'.json'),port)
                    print(owner,c.health())
                    r=c.wait_and_receive(c.request(task,'00000427',fields))
                    body=c.verify(r['receipt'])
                    print('  ',r['status'],r['data'],body['bytes'],'encrypted bytes')
                    print('   Repeat:',c.receive(r['id'])['status'])
                    print('   Mixed:',c.request(task,'00000427',[fields[0],'restricted'])['status'])
                    c.close()
                if full:
                    for user,command in [('assistant',[sys.executable,'-B','examples/assistant.py']),
                        ('finance',['dotnet','examples/administration/bin/Release/net8.0/Demo.dll']),
                        ('planner',['node','examples/planner.ts'])]:
                        print(user,flush=True)
                        subprocess.run(command,check=True,env=dict(os.environ,VSEC_PORT=str(port),
                            VSEC_PROFILE=str(home/'clients'/(user+'.json'))))
        finally:s.close()
def main():
    mode=sys.argv[1]
    if mode=='check':
        print('Frozen reference:',inventory(),'files. Software simulation ready.')
        return
    if mode in ['quick','examples']:return demo(mode=='examples')
    home=HOME/'.runtime'/'operator-lab'
    if mode=='serve' and not home.exists():init(home)
    s=Session(home)
    try:
        if mode=='serve':
            print('LOCAL SIMULATION. Pending requests require a separate operator. Ctrl+C to stop.')
            print('Profiles:',home/'clients')
            with serve(s,8760):
                while True:time.sleep(1)
        elif mode=='operator':
            with s.transaction() as db:
                pending=[json.loads(r[0]) for r in db.execute("SELECT task FROM req WHERE state IN ('pending_approval','authorized')")]
            if not pending:print('No pending or approved requests.')
            for t in pending:
                print(json.dumps(t,indent=2))
                answer=input('APPROVE, REVOKE or Enter to skip: ')
                if answer in ('APPROVE','REVOKE'):
                    print(decide(s,t['id'],answer=='APPROVE',operator(home)))
        elif mode=='assistant':
            subprocess.run([sys.executable,'-B','examples/assistant.py'],check=True,
                env=dict(os.environ,VSEC_PORT='8760',VSEC_PROFILE=str(home/'clients/assistant.json')))
        else: raise ValueError('unknown mode')
    except KeyboardInterrupt:pass
    finally:s.close()
if __name__=='__main__':main()
