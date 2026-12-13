"""V-SEC E53. Local source and runtime integrity checks, before launch and after measurement."""
from pathlib import Path
import hashlib,json,sys
ROOT=Path(__file__).resolve().parent
BASELINE='616e0e8166771b1dad39db523e8b6ab396cd806e'
PROTOCOL='2bf0cb974ae6e88717e2ca319347ab77eef266609f96fd3a73c5309f12feafd9'
def require(ok,why):
    if not ok: raise ValueError(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def load(path):return json.loads(Path(path).read_bytes())
def write(path,data):
    with Path(path).open('x',encoding='utf-8',newline='\n') as f:
        json.dump(data,f,indent=2,sort_keys=True)
def source():
    hashes=load(ROOT/'SOURCE.json')
    require(hashes['PROTOCOL.md']==PROTOCOL,'protocol')
    for f,expected in hashes.items():
        path=ROOT/f
        require(path.resolve().is_relative_to(ROOT) and path.is_file() and digest(path.read_bytes())==expected,'source: '+f)
    all_files=[p for p in ROOT.iterdir() if p.is_file()]
    for sub in ('basis','src'):
        all_files.extend(p for p in (ROOT/sub).rglob('*') if p.is_file())
    for p in all_files:
        n=p.relative_to(ROOT).as_posix()
        require(n in hashes or n=='SOURCE.json','unlisted source: '+n)
    for p in ROOT.iterdir():
        if p.is_dir():require(p.name in ('basis','src','build','metingen','.local'),'unexpected folder: '+p.name)
    return dict(hashes,**{'SOURCE.json':digest((ROOT/'SOURCE.json').read_bytes())})
def inventory(folder):
    root=ROOT/folder
    return {p.relative_to(ROOT).as_posix():digest(p.read_bytes()) for p in sorted(root.rglob('*')) if p.is_file()}
def packages():
    actual=inventory('.local/packages')
    require(actual and actual==load(ROOT/'.local/packages.json'),'changed Python dependencies')
    return actual
def runtime():
    files={}
    for t in ('tool','media'):
        files.update(inventory('build/'+t+'/bin'))
    expected={'build/'+t+'/bin/'+name+suffix for t,name in [('tool','Tool'),('media','Vsec.MediaChunkPack')] for suffix in ('.deps.json','.dll','.runtimeconfig.json')}
    require(set(files)==expected,'unexpected .NET build outputs')
    return files
def footprint():
    s=source()
    s.update(runtime())
    s.update(packages())
    require(s==load(ROOT/'.local/frozen.json'),'runtime or source changed since build')
    return s
def verify_report_sources(report):
    recorded=report['hashes']
    require(report.get('experiment')=='E53' and report['commit']==BASELINE,'wrong version')
    for f,v in source().items(): require(recorded.get(f)==v,'source differs: '+f)
    require(report['build_sha256']==digest(json.dumps(recorded,sort_keys=True,separators=(',',':')).encode()),'build digest')
    require(all(recorded.get(f) for f in ('build/tool/bin/Tool.dll','build/media/bin/Vsec.MediaChunkPack.dll')),'missing fingerprints')
def check_cases(report):
    expected=[('before',0),('first',2),('after',0),('repeat',0),('new-nonce',0),('amount',0),('iban',0),('428',0),('destination',0)]
    require([(r['tag'],r['shares']) for r in report['cases']]==expected,'nine requests')

