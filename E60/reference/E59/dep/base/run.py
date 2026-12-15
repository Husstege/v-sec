"""E53. Build and verify from a clean extracted source distribution."""
import os,subprocess,sys,platform,shutil,zipfile,json,datetime
from pathlib import Path
base=Path(__file__).resolve().parent
sys.path.insert(0,str(base))
from lock53 import ROOT,BASELINE,source,footprint,inventory,packages,runtime,load,write,digest,require
here=ROOT/'.local'
def call(args,cwd=ROOT):
    subprocess.run(args,cwd=cwd,check=True)
def configure():
    require(sys.version_info[:2]==(3,12) and platform.system()=='Windows' and sys.maxsize>2**32,'Windows and Python 3.12 x64 required')
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'start via launcher or python -I -S -B')
    source()
    here.mkdir(exist_ok=True)
    os.environ.update(DOTNET_ADD_GLOBAL_TOOLS_TO_PATH='0',DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE='1',DOTNET_CLI_HOME=str(here/'cli'),DOTNET_NOLOGO='1',DOTNET_CLI_TELEMETRY_OPTOUT='1',NUGET_PACKAGES=str(here/'nuget'),DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1')
def setup(wheels):
    if (here/'packages.json').exists():
        packages()
        return
    target=here/'packages'
    require(not target.exists(),'Incomplete installation. Extract the ZIP into a new empty folder.')
    args=[sys.executable,'-I','-B','-m','pip','--isolated','--disable-pip-version-check','install','--only-binary=:all:','--no-cache-dir','--require-hashes','--no-compile','--target',str(target),'-r',str(ROOT/'requirements.txt')]
    if wheels:args.extend(['--no-index','--find-links',str(Path(wheels).resolve())])
    call(args)
    write(here/'packages.json',inventory('.local/packages'))
def build():
    if (here/'frozen.json').exists():
        footprint()
        return
    require(not (ROOT/'build').exists(),'Incomplete build. Use a new empty folder.')
    sdks=subprocess.check_output(['dotnet','--list-sdks'],text=True)
    versions=[l.split()[0] for l in sdks.splitlines() if l.startswith('8.0.') and '-' not in l.split()[0]]
    require(versions,'.NET 8 SDK required')
    sdk=versions[-1]
    builddir=ROOT/'build'
    builddir.mkdir()
    write(builddir/'global.json',{'sdk':{'version':sdk,'rollForward':'disable'}})
    cfg=builddir/'NuGet.Config'
    cfg.write_text('<configuration><packageSources><clear/></packageSources></configuration>',encoding='ascii')
    for name in ('media','tool'):
        path=builddir/name
        shutil.copytree(ROOT/'src'/name,path)
        print('Building:',name,flush=True)
        args=['-p:ImportDirectoryBuildProps=false','-p:ImportDirectoryBuildTargets=false','-p:UseAppHost=false','-p:UseSharedCompilation=false','-p:DebugType=None','-p:Deterministic=true','-p:PathMap='+str(path)+'=/src','-p:NuGetAudit=false']
        call(['dotnet','restore','--configfile',str(cfg),*args],path)
        call(['dotnet','build','--no-restore','-c','Release','-o',str(path/'bin'),'-v:q',*args],path)
    (here/'sdk.txt').write_text(sdk,encoding='ascii')
    write(here/'frozen.json',{**source(),**runtime(),**packages()})
    footprint()
def verify(target):
    packages()
    sys.path.insert(0,str(here/'packages'))
    from controle import verify as check
    with zipfile.ZipFile(target) as z:
        names=z.namelist()
        require(len(set(names))==len(names) and sum(x.file_size for x in z.infolist())<32_000_000,'invalid archive')
        require(z.testzip() is None,'bad zip')
        data=z.read('report.json')
        report=json.loads(data)
        meta=json.loads(z.read('manifest.json'))
        require(meta['commit']==BASELINE and meta['arm']==report['mode'] and meta['run_id']==report['run_id'],'manifest identity')
        require(meta['files']=={n:digest(z.read(n)) for n in ('report.json','controle.json')},'manifest hashes')
        require(z.read('SOURCE.json')==(ROOT/'SOURCE.json').read_bytes(),'different release')
        for n in source():
            if '/' not in n and (n.endswith('.py') or n in ('PROTOCOL.md','ORIGIN.json','LICENSE','NOTICE','LICENSE-DOCS.md','CHANGES.md')):
                part=('adapter/' if n.endswith('.py') and n!='controle.py' else '')+n
                require(z.read(part)==(ROOT/n).read_bytes(),'different adapter: '+n)
        result=check(ROOT,data)
        require(result==json.loads(z.read('controle.json')),'different verification')
    print('VERIFIED',result['arm'],result['run'],digest(target.read_bytes()),flush=True)
    return report
def fingerprint():
    return digest(json.dumps(footprint(),sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())
def start(mode):
    trial=[sys.executable,'-I','-S','-B',str(ROOT/'eindproef.py')]
    if mode=='hardware':
        record=load(here/'simulated.json')
        require(record['fingerprint']==fingerprint(),'new simulation required')
        old=ROOT/'metingen'/'simulation'/(record['run']+'.zip')
        require(digest(old.read_bytes())==record['zip'] and verify(old)['mode']=='simulation','simulation required')
    else:
        call([*trial,'check'])
    folder=ROOT/'metingen'/mode
    known=set(folder.glob('*.zip'))
    call([*trial,mode])
    fresh=set(folder.glob('*.zip'))-known
    require(len(fresh)==1,'new archive missing or ambiguous')
    target=fresh.pop()
    report=verify(target)
    require(report['mode']==mode and report['hashes']==footprint(),'post-run identity')
    if mode=='simulation':
        rec=here/'simulated.json'
        if not rec.exists():
            write(rec,{'fingerprint':fingerprint(),'run':target.stem,'zip':digest(target.read_bytes())})
    print('E53 PASS',mode,'|',target,flush=True)
def main():
    configure()
    mode=sys.argv[1]
    if mode=='verify':
        setup(sys.argv[3] if len(sys.argv)>3 else None)
        verify(Path(sys.argv[2]))
    elif mode=='hardware':
        require((here/'simulated.json').is_file(),'Run 1-Software.cmd first.')
        start(mode)
    elif mode=='simulation':
        print('E53 | Software preflight with simulated keys. No PIN needed.',flush=True)
        setup(sys.argv[2] if len(sys.argv)>2 else None)
        build()
        start(mode)
    else: raise ValueError('simulation / hardware / verify')
if __name__=='__main__':
    try:main()
    except Exception as e:
        print('E53 STOP |',type(e).__name__,str(e)[:320],flush=True)
        sys.exit(1)

