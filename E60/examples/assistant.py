"""Deterministic tool client. No AI provider or model."""
from vsec import Client
client=Client()
result=client.wait_and_receive(client.request('invoice_status','00000427',['payment_status']))
print(result['status'],result.get('data',{}))
extra=client.request('invoice_status','00000427',['payment_status','iban'])
print('Mixed request:',extra['status'])
client.close()
