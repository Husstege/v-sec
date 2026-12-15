"""Synthetic organisation for a planning integration. No personal data."""
import json
from pathlib import Path
def fixture():
    roles=['planning','workshop','finance','coaching','administration']
    staff=[dict(code=f'S{i:02}',role=roles[(i-1)%5]) for i in range(1,26)]
    tasks=['workshop_plan','invoice_status','customer_contact']
    sites=[f'W{i:02}' for i in range(1,11)]
    return dict(staff=staff,workshops=sites,tasks=tasks,
        participants=[dict(code=f'P{i:03}',workshop=sites[(i-1)%10],capacity=1+i%3,days=['MO WE','TU TH','MO FR'][i%3]) for i in range(1,501)],
        weeks=[dict(week=i,coordinator=staff[(i-1)%5*5]['code']) for i in range(1,53)])
if __name__=='__main__':print(json.dumps(fixture(),indent=2))
