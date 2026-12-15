"""Fixed source inventory. Hardware also requires a local Git object matching the public kit."""
import hashlib,sys,subprocess,re,json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def sha(data):return hashlib.sha256(data).hexdigest()
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def verify(commit=None):
    raw=(ROOT/'FILES.sha256').read_bytes()
    entries={}
    for line in raw.decode('ascii').splitlines():
        h,f=line.split('  ',1)
        need(f not in entries and re.fullmatch('[a-zA-Z0-9._/-]+',f) and (ROOT/f).resolve().is_relative_to(ROOT),'inventory')
        entries[f]=h
    current={}
    for p in ROOT.rglob('*'):
        need(not p.is_symlink() and not p.is_junction(),'no linked paths')
        f=p.relative_to(ROOT).as_posix()
        if f.startswith(('results/','dep/.local/')) or f=='FILES.sha256':continue
        if p.is_file():current[f]=sha(p.read_bytes())
    need(entries==current,'Unexpected or modified kit files. Use a fresh extraction.')
    need(entries['E59_PROTOCOL.md']=='b8afd09c29768ccac69be5061b7cfecf8564607c57f40390d0b5372fa9de73df','protocol')
    if commit:
        need(re.fullmatch('[a-f0-9]{40}',commit),'full public Git SHA required')
        root=subprocess.check_output(['git','rev-parse','--show-toplevel'],cwd=ROOT,text=True).strip()
        names=subprocess.check_output(['git','ls-tree','-r',commit,'--','E59'],cwd=root,text=True).splitlines()
        blobs={n.split('\t',1)[1][4:]:n.split()[2] for n in names}
        for f in [*entries,'FILES.sha256']:
            b=(ROOT/f).read_bytes()
            need(blobs.get(f)==hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),'Git mismatch '+f)
    return entries

def main():
    mode=sys.argv[1]
    need(mode in ('quick','simulation','hardware','verify'),'unknown mode')
    verify()
    sys.path.insert(0,str(ROOT/'dep'))
    import launch
    launch.setup()
    cmd=[sys.executable,'-I','-S','-B','-u']
    def argument(i,prompt):
        value=sys.argv[i] if len(sys.argv)>i and sys.argv[i] else input(prompt)
        return str(Path(value.strip().strip('"')).resolve())
    if mode=='verify':
        path=argument(2,'Evidence ZIP: ')
        table=argument(3,'Original v0.4 customer table: ')
        extra=[argument(4,'Segments: ')] if len(sys.argv)>4 and sys.argv[4] else []
        subprocess.run(cmd+[str(ROOT/'audit59.py'),path,table]+extra,check=True)
        return
    args=[] if mode=='quick' else [argument(2,'Full path to telnova-v0.4-customers.parquet outside the kit: ')]
    if mode=='hardware':
        commit=input('Paste the full public Git commit AFTER checking publication time: ').strip()
        need(commit,'public commit required')
        verify(commit)
        args.append(commit)
    launch.build()
    subprocess.run(cmd+[str(ROOT/'runner.py'),mode]+args,check=True)
if __name__=='__main__':main()
