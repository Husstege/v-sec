"""Portable synthetic population for the public E55 Finance / Sales trial."""
import json
import hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parent
LIMIT=200
FIELDS=['openstaand_bedrag','iban','naam','telefoon']
RIGHTS={'Financien':('openstaand_bedrag','iban'),'Sales':('naam','telefoon')}
def valid_id(customer):
    return type(customer) is str and len(customer)==8 and customer.isascii() and customer.isdigit() and 1<=int(customer)<=6200000
def policy(customer,fields,used,job):
    if not valid_id(customer):return 'customer'
    if (type(fields)!=list or not fields or any(type(f)!=str or f not in RIGHTS.get(job,()) for f in fields)
           or len(set(fields))!=len(fields)):return 'fields'
    return 'limit' if used>=LIMIT else 'allow'
