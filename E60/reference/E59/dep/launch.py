"""Check the extracted kit and isolate pinned dependencies before running E55."""
from pathlib import Path
import sys,hashlib,subprocess,os,json,platform

ROOT=Path(__file__).resolve().parent
LOCAL=ROOT/'.local'
PACKAGES=LOCAL/'packages'

def check(ok,why):
    if not ok: raise RuntimeError(why)
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def inventory(folder):
    return {p.relative_to(folder).as_posix():digest(p) for p in folder.rglob('*') if p.is_file()}
def setup():
    check(sys.platform=='win32' and sys.version_info[:2]==(3,12) and platform.machine().lower() in ('amd64','x86_64') and sys.maxsize>2**32,'Windows x64 and Python 3.12 x64 required.')
    check(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'Use the .cmd launchers.')
    listing=ROOT/'FILES.sha256'
    files={}
    for line in listing.read_text(encoding='ascii').splitlines():
        h,n=line.split('  ',1)
        check((ROOT/n).resolve().is_relative_to(ROOT) and digest(ROOT/n)==h,'Kit file changed: '+n)
        files[n]=h
    check(set(inventory(ROOT/'base'))=={n[5:] for n in files if n.startswith('base/')},'Unexpected E53 base files')
    check({p.name for p in ROOT.iterdir()}<=set(files)|{'base','FILES.sha256','.local','results'},'Extract to an empty folder. Keep extra files outside the kit folder.')
    LOCAL.mkdir(exist_ok=True)
    lock=LOCAL/'packages.json'
    if not lock.exists():
        check(not PACKAGES.exists(),'Incomplete setup. Extract again into a new empty folder.')
        print('Installing six pinned dependencies from PyPI into this folder. No keys required.',flush=True)
        args=[sys.executable,'-I','-B','-m','pip','--isolated','--disable-pip-version-check','install','--only-binary=:all:','--require-hashes','--no-compile','--target',str(PACKAGES),'-r',str(ROOT/'requirements.txt')]
        if os.environ.get('E55_WHEELS'):args+=['--no-index','--find-links',os.environ['E55_WHEELS']]
        subprocess.run(args,cwd=ROOT,check=True)
        lock.write_text(json.dumps(inventory(PACKAGES),sort_keys=True),encoding='ascii')
    check(inventory(PACKAGES)==json.loads(lock.read_text(encoding='ascii')),'Installed files have changed. Use a new folder.')

def run(mode,*args):
    subprocess.run([sys.executable,'-I','-S','-B',str(ROOT/'trial.py'),mode,*args],cwd=ROOT,check=True)

def build():
    env=dict(os.environ,DOTNET_NOLOGO='1',DOTNET_CLI_TELEMETRY_OPTOUT='1',DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE='1')
    sdk=subprocess.check_output(['dotnet','--list-sdks'],text=True,env=env)
    versions=[row.split()[0] for row in sdk.splitlines() if row.startswith('8.0.') and '-' not in row.split()[0]]
    check(versions,'.NET 8 SDK required.')
    build=LOCAL/'build'
    build.mkdir(exist_ok=True)
    (build/'global.json').write_text(json.dumps({'sdk':{'version':versions[-1],'rollForward':'disable'}}))
    for name in ['Scale.csproj','Scale.cs','Observer.cs']:(build/name).write_bytes((ROOT/name).read_bytes())
    (build/'NuGet.Config').write_text('<configuration><packageSources><clear/></packageSources></configuration>')
    subprocess.run(['dotnet','build','Scale.csproj','-c','Release','-o',str(LOCAL/'bin'),'-p:NuGetAudit=false',
        '-p:Deterministic=true','-p:ContinuousIntegrationBuild=true','-p:UseAppHost=false','-p:ImportDirectoryBuildProps=false','-p:ImportDirectoryBuildTargets=false',
        '-p:PathMap='+str(build)+'=/src','-v:q'],check=True,cwd=build,env=env)

def main():
    mode=sys.argv[1]
    check(mode in ('simulation','hardware','verify'),'unknown command')
    setup()
    if mode=='verify':
        path=(sys.argv[2] if len(sys.argv)>2 else '') or input('Paste the path of a public E55 1.0 measurement ZIP and press Enter. ')
        run(mode,str(Path(path.strip().strip('"')).resolve()))
        return
    if mode=='hardware':
        previous=LOCAL/'simulation.json'
        check(previous.exists(),'Run 1-Simulation.cmd first.')
        record=json.loads(previous.read_bytes())
        kind=record['input']
    else:
        kind=(sys.argv[2] if len(sys.argv)>2 and sys.argv[2] else input('Type V04 for TelNova v0.4, FULL for generated data or QUICK for 512 generated rows. ')).strip().lower()
        kind={'full':'generated','v04':'telnova-v0.4'}.get(kind,kind)
    check(kind in ('quick','generated','telnova-v0.4'),'input')
    source=[]
    if kind=='telnova-v0.4':
        path=Path(input('Path to the TelNova v0.4 customer table outside this folder: ').strip().strip('"')).resolve()
        check(not path.is_relative_to(ROOT) and digest(path)=='2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7','v0.4 input hash')
        source=[str(path)]
    if mode=='hardware':
        archive=ROOT/'results'/kind/'simulation'/record['name']
        check(archive.is_file() and digest(archive)==record['sha256'],'prior simulation')
        run('verify',str(archive),*source)
        check(kind=='telnova-v0.4','Hardware is enabled only after a successful V04 simulation.')
    print('Workload',kind,'| mode',mode,flush=True)
    build()
    folder=ROOT/'results'/kind/mode
    before=set(folder.glob('*.zip'))
    run(mode,kind,*source)
    fresh=set(folder.glob('*.zip'))-before
    check(len(fresh)==1,'new measurement')
    p=fresh.pop()
    if mode=='simulation':
        (LOCAL/'simulation.json').write_text(json.dumps(dict(name=p.name,sha256=digest(p),input=kind)),encoding='ascii')
if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        print('STOPPED:',exc)
        sys.exit(1)
