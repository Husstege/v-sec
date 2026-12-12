import json,secrets
from pathlib import Path
rng=secrets.SystemRandom()
statuses=['SETTLED']*7+['PENDING','ON_HOLD','OVERDUE']*8
rng.shuffle(statuses)
rows=[]
for i,(state,cents) in enumerate(zip(['SETTLED']+statuses,rng.sample(range(10000,99999),32)),427):
    for f,v in [('status',state),('amount',f'EUR {cents//100}.{cents%100:02d}'),('iban','TEST-'+secrets.token_hex(12))]:
        rows.append(dict(invoice=i,field=f,value=v))
Path('private/truth.json').write_text(json.dumps(rows))
