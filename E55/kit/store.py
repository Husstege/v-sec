"""V-SEC E55. Local test provisioning. Only the provisioning worker receives raw role secrets."""
import sys,os,time,hashlib,subprocess,struct,json,shutil,datetime
from pathlib import Path
ROOT=Path(__file__).resolve().parent
FULL=6_200_000
ORIGINAL='2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7'
ACTIVE=['openstaand_bedrag','iban','naam','telefoon']
NAMES=ACTIVE+['restricted']
WIDTH=[48,56,168,48,704]
PART=1_550_000
FIELDS='bsn naam email iban telefoon postcode straat huisnummer stad postcode4 woonplaats_id woonplaats geslacht stedelijkheid omgevingsadressendichtheid inkomen_segment levensfase markt_segment customer_id klantsinds geboortedatum abonnement_mobiel_type abonnement_mobiel_maandbedrag abonnement_mobiel_data_gb abonnement_mobiel_snelheid_mbps abonnement_mobiel_segment abonnement_mobiel_contractvorm abonnement_mobiel_startdatum abonnement_mobiel_status toestel_model toestel_imei toestel_lease_maandbedrag toestel_restschuld toestel_merk toestel_klasse toestel_contractduur_maanden abonnement_vast_type abonnement_vast_maandbedrag abonnement_vast_snelheid_mbps abonnement_vast_segment abonnement_vast_contractvorm abonnement_vast_startdatum abonnement_vast_status tv_extra_pakket combivoordeel_actief data_verbruik_mb belminuten sms_aantal internationaal_actief roaming_eu_afgelopen_30d laatste_login_mytelnova betaalmethode openstaand_bedrag incassostatus mytelnova_app_actief opzegreden opzegdatum klanttevredenheid_nps'.split()
REST=[n for n in FIELDS if n not in ACTIVE]
def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def sha(b):return hashlib.sha256(b).hexdigest()
def file_for(folder,n):
    return folder/'data'/('segment-%02d.vsec'%(1+(n-1)//PART))
def slot(folder,n,field):
    j=NAMES.index(field)
    with file_for(folder,n).open('rb') as stream:
        stream.seek(((n-1)%PART)*1024+sum(WIDTH[:j]))
        block=stream.read(WIDTH[j])
    need(len(block)==WIDTH[j],'short record')
    return block
def value(b):
    n=int.from_bytes(b[:2],'little')
    need(0<n<=len(b)-2 and not any(b[n+2:]),'length/padding')
    return b[2:n+2]
def sql_batches(path,total):
    import duckdb
    need(duckdb.__version__=='2.0.1','DuckDB version')
    with duckdb.connect(':memory:',config={'threads':4,'memory_limit':'2GB','max_temp_directory_size':'0B','autoinstall_known_extensions':'false','autoload_known_extensions':'false'}) as c:
        c.execute('set enable_progress_bar=false')
        c.execute('set preserve_insertion_order=true')
        if path:
            c.execute('load parquet')
            cols=c.execute('select * from read_parquet(?) limit 0',[str(path)]).description
            need([x[0] for x in cols]==FIELDS,'schema mismatch')
            sql='select customer_id,encode(openstaand_bedrag::decimal(18,2)::varchar),encode(iban),encode(naam),encode(telefoon),encode(json_array('+','.join(REST)+')) from read_parquet(?)'
            c.execute(sql,[str(path)])
        else:
            # Generated fixtures retain the field layout, with inert tokens outside the four active fields.
            rest=','.join('id' if f=='customer_id' else "'T%02d'"%i for i,f in enumerate(REST))
            sql="""select id,encode((i%90000)::varchar||'.00'),encode('TEST-IBAN-'||id),encode('Test Customer '||id),
                        encode('NO-CALL-'||id),encode(json_array("""+rest+"""))
                        from (select i,printf('%08d',i) id from range(1,?) t(i))"""
            c.execute(sql,[total+1])
        while rows:=c.fetchmany(8192):yield rows
def build(folder,mode,path,store,raw):
    total=512 if mode=='quick' else FULL
    need(mode in ('quick','generated','telnova-v0.4') and bool(path)==(mode=='telnova-v0.4'),'input')
    need(not folder.exists(),'Use a new empty run location.')
    need(shutil.disk_usage(folder.parent).free>total*2048+1_000_000_000,'Insufficient space.')
    if path:
        print('Checking the original customer table...',flush=True)
        need(digest(path)==ORIGINAL,'TelNova customer table hash mismatch')
    folder.mkdir()
    data=folder/'data'
    data.mkdir()
    start=time.monotonic()
    exe=ROOT/'.local'/'bin'/'Scale.dll'
    args=['dotnet',str(exe),str(data),store,str(total)]
    truth={}
    count=0
    encoder=struct.Struct('<H18sH26sH138sH18sH674s')
    need(encoder.size==884,'format')
    with subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as proc:
        try:
            proc.stdin.write(b''.join(raw))
            for rows in sql_batches(path,total):
                buf=bytearray()
                for customer,b,i,n,t,rest in rows:
                    count+=1
                    need(customer==f'{count:08d}','unexpected customer order')
                    need(0<len(b)<=18 and 0<len(i)<=26 and 0<len(n)<=138 and 0<len(t)<=18 and 0<len(rest)<=674,'invalid field size')
                    buf.extend(encoder.pack(len(b),b,len(i),i,len(n),n,len(t),t,len(rest),rest))
                    if count in (1,427,total):
                        truth[customer]=dict(zip(NAMES,[sha(x) for x in (b,i,n,t,rest)]))
                proc.stdin.write(buf)
                if count%524288==0:print(f'Input: {count:,}/{total:,}',flush=True)
            need(count==total,'wrong count')
        finally:proc.stdin.close()
        result=proc.stdout.read()
        need(proc.wait()==0,'writer or readback failed')
    report=json.loads(result)
    need(report['verified']==total and report['units']==total*5 and report['active']==total*4 and report['bytes']==total*1024,'counts')
    if path:need(digest(path)==ORIGINAL,'source changed')
    for part in report['parts']:
        f=data/part['name']
        need(f.stat().st_size==part['bytes'],'size')
        part['sha256']=digest(f)
    report.update(store=store,input=mode,original_sha256=ORIGINAL if path else None,columns=58,restricted_columns=54,
        source={n:digest(ROOT/n) for n in ('Scale.cs','Scale.csproj','store.py','PROTOCOL.md')},writer=digest(exe),
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),seconds=time.monotonic()-start)
    file=folder/'store.json'
    file.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('FULL READBACK OK',mode,total,report['units'],'units',flush=True)
    return report,truth
