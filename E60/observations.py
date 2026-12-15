"""Extra software sample, local process only. No inspection of other processes."""
from contextlib import redirect_stderr,redirect_stdout
from pathlib import Path
import tempfile,io,time,json,sys,ctypes
from core.base import HOME,wire
from core.service import Session,init
from vsec import Client
from api import serve
def peak():
    if sys.platform!='win32':return None
    class Counters(ctypes.Structure):
        _fields_=[('size',ctypes.c_ulong),('faults',ctypes.c_ulong)]+[('v'+str(i),ctypes.c_size_t) for i in range(8)]
    c=Counters()
    c.size=ctypes.sizeof(c)
    if ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(-1),ctypes.byref(c),c.size):return c.v0

def sample():
    captured=io.StringIO()
    with tempfile.TemporaryDirectory() as tmp,redirect_stdout(captured),redirect_stderr(captured):
        root=Path(tmp)/'session'
        init(root,True)
        s=Session(root)
        rows=[]
        try:
            with serve(s) as port:
                for owner,task,fields in [('sales','customer_contact',['naam','telefoon']),('finance','customer_finance',['openstaand_bedrag','iban'])]:
                    c=Client(root/'clients'/(owner+'.json'),port)
                    a=c.request(task,'00000427',fields)
                    b=c.call('requests/'+a['id']+'/receive',{})
                    from vsec import unpack
                    decoded=unpack(b,c.cfg,a['id'],dict(task=task,record='00000427',fields=fields))
                    if any(value in captured.getvalue() for value in decoded.values()):raise ValueError('log match')
                    rows.append(dict(owner=owner,request_json_bytes=len(wire(dict(task=task,record='00000427',fields=fields))),
                        decision_json_bytes=len(wire(a)),delivery_json_bytes=len(wire(b)),payload_bytes=sum(len(v.encode()) for v in decoded.values()),
                        encrypted_field_bytes=c.verify(b['receipt'])['bytes'],log_value_matches=0))
                    c.close()
        finally:s.close()
    return dict(mode='simulation',scope='same Python process, canonical JSON bodies, headers excluded, aggregate peak including setup',
                output_chars=len(captured.getvalue()),peak_working_set_bytes=peak(),samples=rows)
if __name__=='__main__':
    data=sample()
    print(data)
    (HOME/'results'/('observation-'+str(time.time_ns())+'.json')).write_text(json.dumps(data,indent=2))
