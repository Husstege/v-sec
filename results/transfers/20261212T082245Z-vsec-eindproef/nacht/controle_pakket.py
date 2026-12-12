"""Offline check of the signed evidence in this specific 12 December software lab archive.
Use a trusted copy of this script and a separately verified ZIP digest.
The optional E49 check requires existing Git objects, never downloads anything.
"""
import argparse,sys,stat,os,zipfile,hashlib,subprocess,tempfile,json,re,platform,importlib.metadata
from pathlib import Path,PurePosixPath
PINS={
  "controle_actualiteit.py": "f3bd90ad1a13f47a1020a2eba46e2a36bbae86a946ee4c5952a11f3f995d97de",
  "controle_combinatie.py": "82a6cd0320e76218c5a37a0e127a5d6277af2d00d7c437d1a1af918d82d5626d",
  "controle_dubbel.py": "e2eb892091497a1fa8ab1bc24e79c52e166877269bc6d65a3bf8f9bc2ca4da1d",
  "controle_e49.py": "c670d05efabe8d33dce4af4652ac8a8fd4f771cd5f70120c6e0ed2ed664e0ecd",
  "controle_eenmalig.py": "746ea06c86b46c7ea82fa625e7b1f917d0e131a9bb75e3828e798cf728132bc4",
  "controle_herstel.py": "f37ce4fbdc31501574edffd8871b424d8d511e79d7e6dd898465a8db4806d84e",
  "controle_lengte.py": "44f6348c1129dcca138ad0c0657d38915f65450c6b8a8f91a3d2ace4cff688ce",
  "controle_ontvangst.py": "d38d0be8591624c28440133e8373e08a36e2e0a20cb56986ae06cad219151b3f",
  "controle_processen.py": "d2aaab6e09a3efd2fba4fed3b090936b47536d5059adf01d8f3cac8eb9d17c03",
  "controle_verwijzingen.py": "cb2704715eb4ad7293000c77c71ba46898e2b57387a290007c049ba134f00c10",
  "controle_volgorde.py": "b235b3a8a28d4a836509c78d5d4467697dac01d60a03c060dc09756fd18062ab",
  "narekenen.py": "5d4975e647ebef33ff27a52ce269a56067eda76dbfb644ca43df6da0d34573c0",
  "zelftest_combinatie.py": "e0f18e81b2ed2847d0f0247692170c0ca8139c020cf32a297eccda01ff9c785f",
  "zelftest_herstel.py": "07da4902924e108b89b802ba60c48789f7e2f676dc2e60142a30e272da45faeb",
  "zelftest_ontvangst.py": "34946a02deee7212a6366931fd99ad5ac4c6e1de6c776d1f86f3ed4c87646747",
  "controle_wachttijd.py": "245b62dceb6c42065b7c81f29b994e380510576c147b6f193ce5fd5ebf1565a6",
  "zelftest_wachttijd.py": "8025feafbbbcadd4125b39bb6d9f69d607674e8a6e7593e52f3f50bfae816c18"
}
def digest(b):return hashlib.sha256(b).hexdigest()
def need(x,reason):
    if not x:raise ValueError(reason)
def load(zipdata):
    import io
    with zipfile.ZipFile(io.BytesIO(zipdata)) as z:
        info=z.infolist()
        need(len(info)<500 and sum(i.file_size for i in info)<200000000,'unexpected package size')
        names=set()
        for i in info:
            name=i.filename
            need(re.fullmatch(r'[a-zA-Z0-9._/-]+',name) and name.casefold() not in names and not i.is_dir(),'archive name')
            need(not stat.S_ISLNK(i.external_attr>>16),'symlink')
            names.add(name.casefold())
            need(all(v and not v.endswith('.') and not re.fullmatch(r'(?i:con|nul|aux|prn|com\d|lpt\d)',v.split('.')[0]) for v in name.split('/')),'relative path')
        docs={i.filename:z.read(i) for i in info}
    manifest=docs.pop('SHA256SUMS.txt').decode('utf-8').splitlines()
    need(manifest==[digest(docs[n])+'  '+n for n in sorted(docs)],'manifest')
    for f,sha in PINS.items():need(digest(docs[f])==sha,f+' source')
    return docs
def checks(repo):
    if repo is not None:
        yield 'controle_e49.py',[str(repo)],'controle-E49.json',False
    session='Sessie-20261212T000901Z'
    budget='Budget-20261212T001108Z.json'
    l1='Links-20261212T002447Z'
    l2='Lengte-20261212T002659Z'
    yield 'narekenen.py',[session,budget],'Nacontrole-sessie-budget.json',False
    for worker,folder in [('processen','Processen-20261212T001506Z'),('verwijzingen',l1),('verwijzingen',l2),
                          ('eenmalig','Eenmalig-20261212T004047Z'),('dubbel','Dubbel-20261212T004509Z')]:
        yield 'controle_'+worker+'.py',[folder],folder+'-controle.json',False
    yield 'controle_lengte.py',[l1,l2],l2+'-lengtecontrole.json',False
    for worker,folder in [('volgorde','Volgorde-20261212T005445Z'),('herstel','Herstel-20261212T012342Z'),
                          ('actualiteit','Actualiteit-20261212T015319Z'),('ontvangst','Ontvangst-20261212T022459Z'),
                          ('combinatie','Combinatie-20261212T025457Z'),('wachttijd','Wachttijd-20261212T035334Z')]:
        yield 'controle_'+worker+'.py',[folder],folder+'-controle.json',True
        if worker in ('herstel','ontvangst','combinatie','wachttijd'):
            yield 'zelftest_'+worker+'.py',[folder],folder+'-zelftest.json',True
def run(args):
    raw=args.zip.read_bytes()
    need(digest(raw)==args.sha256.lower(),'outer SHA-256')
    docs=load(raw)
    repo=args.repo.resolve(strict=True) if args.repo is not None else None
    tests=list(checks(repo))
    exclude={n for _,_,n,_ in checks(Path('.'))}
    result=dict(package=args.zip.name,sha256=digest(raw),manifest_files=len(docs),verified_checkers=len(PINS),
                python=platform.python_version(),versions={p:importlib.metadata.version(p) for p in ('cryptography','fido2')},
                git_check=bool(repo),excluded_fields=['controle-E49.json.utc'] if repo else [],tests=[],passed=False)
    env={k:os.environ[k] for k in ('SystemRoot','WINDIR','TEMP','TMP','PATH','PYTHONPATH','HOME','USERPROFILE') if k in os.environ}
    env.update(GIT_TERMINAL_PROMPT='0',GIT_NO_LAZY_FETCH='1',GIT_ALLOW_PROTOCOL='file',PYTHONUTF8='1')
    with tempfile.TemporaryDirectory(prefix='vsec-verify-') as tmp:
        work=Path(tmp)
        for n,b in docs.items():
            if n in exclude:continue
            if n.endswith('.py') and n not in PINS and n not in {
                'processen.py','volgorde.py','vaste_lengte.py','verwijzingen.py','eenmalig.py','eenmalig_rol.py',
                'eenmalig_client.py','herstel.py','actualiteit.py','ontvangst.py','ontvangst_rol.py','combi_rol.py','combinatie.py',
                'wachttijd.py','wachttijd_rol.py'}:continue
            path=work/n
            need(path.resolve().is_relative_to(work.resolve()),'boundary')
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('xb') as f:f.write(b)
        for code,params,out,stdout in tests:
            need(code in PINS and not (work/out).exists(),'independent output')
            p=subprocess.run([sys.executable,'-s','-B',code,*params],cwd=work,env=env,stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE,timeout=120,stdin=subprocess.DEVNULL)
            row=dict(test=code,result_file=out,exit_code=p.returncode,equal=False)
            result['tests'].append(row)
            if p.returncode:
                row['error']=p.stderr.decode('utf-8','replace')[-650:]
                continue
            try:
                fresh=json.loads(p.stdout if stdout else (work/out).read_bytes())
                original=json.loads(docs[out])
                if code=='controle_e49.py':
                    original.pop('utc')
                    fresh.pop('utc')
                fmt=lambda x:json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
                row['equal']=fmt(fresh)==fmt(original)
                row['computed_digest']=digest(fmt(fresh))
                if not row['equal']:row['expected_digest']=digest(fmt(original))
            except (KeyError,ValueError,OSError) as exc:row['error']=type(exc).__name__+' '+str(exc)[:120]
        result['passed']=len(tests)==17+int(bool(repo)) and all(row['equal'] for row in result['tests'])
    need(digest(args.zip.read_bytes())==result['sha256'],'archive changed')
    return result
if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('zip',type=Path)
    ap.add_argument('--sha256',required=True)
    ap.add_argument('--repo',type=Path)
    report=run(ap.parse_args())
    print(json.dumps(report,indent=2))
    sys.exit(0 if report['passed'] else 1)
