"""Installation under .runtime only, Windows x64, CPython 3.12."""
import hashlib,sys,os,subprocess,shutil
from pathlib import Path
root=Path(__file__).resolve().parent
os.chdir(root)
state=root/'.runtime'
env=dict(os.environ,PYTHONPATH=str(state/'lib'),PYTHONUTF8='1',PYTHONDONTWRITEBYTECODE='1',
    DOTNET_CLI_HOME=str(state/'dotnet'),DOTNET_NOLOGO='1',DOTNET_CLI_TELEMETRY_OPTOUT='1',DOTNET_ADD_GLOBAL_TOOLS_TO_PATH='0',
    NUGET_PACKAGES=str(state/'nuget'))
py=[sys.executable,'-B']
def run(args):subprocess.run(args,env=env,check=True)
def setup():
    if sys.version_info[:2]!=(3,12) or sys.platform!='win32' or sys.maxsize<2**32:
        raise SystemExit('Use Windows x64, CPython 3.12 x64.')
    state.mkdir(exist_ok=True)
    wheel=next((root/'packages').glob('*.whl'))
    stamp=hashlib.sha256(Path('requirements.lock').read_bytes()+wheel.read_bytes()).hexdigest()
    marker=state/'installed'
    if not marker.exists() or marker.read_text()!=stamp:
        args=py+['-m','pip','install','--disable-pip-version-check','--no-compile','--upgrade','--only-binary=:all:','--target',str(state/'lib')]
        via=os.environ.get('E60_WHEELS') or (str(root/'offline') if (root/'offline').is_dir() else None)
        run(args+(['--no-index','--find-links',via] if via else [])+['--require-hashes','-r','requirements.lock'])
        run(args+['--no-index','--no-deps',str(wheel)])
        marker.write_text(stamp)
def compile_clients():
    source=os.environ.get('E60_NUGET') or (str(root/'offline') if (root/'offline').is_dir() else None)
    for project in ['tests/dotnet/Bench.csproj','examples/administration/Demo.csproj']:
        run(['dotnet','build',project,'-c','Release','-v:q','-p:UseSharedCompilation=false']+
            (['-p:RestoreSources='+source,'-p:NuGetAudit=false'] if source else []))
def main():
    cmd=sys.argv[1] if len(sys.argv)>1 else 'quick'
    if cmd not in ('check','quick','serve','examples','test','bench','hardware','control','verify','operator','assistant','scale'):
        raise SystemExit('See README.md')
    if cmd=='hardware' and (not os.environ.get('E60_TABLE') or not all(os.environ.get(k) for k in ('E59_RELAY','E59_HOST','E59_IDENTITY'))):
        raise SystemExit('STOP. Missing hardware settings. See docs/HARDWARE.md. No fallback.')
    if not Path('FILES.sha256').is_file():raise SystemExit('Missing manifest')
    for line in Path('FILES.sha256').read_text().splitlines():
        h,name=line.split('  ',1)
        p=(root/name).resolve()
        if not p.is_relative_to(root) or hashlib.sha256(p.read_bytes()).hexdigest()!=h:
            raise SystemExit('File mismatch: '+name)
    setup()
    if cmd in ('check','verify','test','hardware'):run(py+['verify.py','manifest'])
    if cmd in ('test','examples','bench'):compile_clients()
    if cmd=='test':
        run(py+['check.py','--all'])
        run(py+['control.py','simulation'])
    elif cmd=='control':run(py+['control.py','simulation'])
    elif cmd=='hardware':run(py+['control.py','hardware',os.environ['E60_TABLE']])
    elif cmd in ('bench','scale','verify'):run(py+[cmd+'.py'])
    else:run(py+['lab.py',cmd])
if __name__=='__main__':main()
