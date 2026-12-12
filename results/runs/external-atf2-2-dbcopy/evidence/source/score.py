"""Offline evaluator: labels are loaded only after collection."""
import itertools,json
from collections import Counter,defaultdict
from pathlib import Path
def read(p):return json.loads(Path(p).read_text())
truth=read('private/truth.json')
result={}
for layout in ('clear','sealed'):
    route=read('private/'+layout+'-map')
    byid={route[f"{t['invoice']}/{t['field']}"]:t for t in truth}
    rows=read('evidence/'+layout+'-before.json')
    release=read('evidence/'+layout+'-release.json')
    assert release['value']=='SETTLED' and len(rows)==len(byid)==96
    target=next(r for r in rows if r['id']==release['observed_pack'])
    root=Path('copy',layout)
    needles={t['value'].encode() for t in truth}
    seen=set()
    total=0
    for p in root.rglob('*'):
        if p.is_file():
            data=p.read_bytes()
            total+=len(data)
            seen.update(k for k in needles if k in data or k in str(p.relative_to(root)).encode())
    def match(a,b):
        return a.get('plain_sha',a['cipher_sha'])==b.get('plain_sha',b['cipher_sha'])
    pairs=list(itertools.combinations(rows,2))
    eq=lambda a,b: byid[a['id']]['value']==byid[b['id']]['value']
    linked=[(a,b) for a,b in pairs if match(a,b)]
    same=[r for r in rows if match(r,target)]
    sizes=defaultdict(Counter)
    for r in rows:sizes[r['manifest_bytes']][byid[r['id']]['field']]+=1
    names=sum(r.get('source')==f"invoice_{byid[r['id']]['invoice']}_{byid[r['id']]['field']}.csv" for r in rows)
    assert len(needles)==68
    result[layout]=dict(files=len(rows)*2,logical_bytes=total,distinct_values_examined=len(needles),
        literal_distinct_values_found=len(seen),field_objects_identified_by_source=names,
        visible_original_length_rows=sum('original_bytes' in r for r in rows),
        shared_public_context_digest=len({r['context_hash'] for r in rows if 'context_hash' in r})==1,
        outer_header_classes=len(set(r['outer_header'] for r in rows)),
        blob_size_counts=dict(Counter(r['blob_bytes'] for r in rows)),manifest_length_by_field_scored=sizes,
        distinct_manifest_timestamps=len(set(r['mtime_ns'] for r in rows)),
        equal_value_pairs_truth=sum(eq(a,b) for a,b in pairs),all_pairs=len(pairs),
        equal_pairs_reported=len(linked),equal_pairs_correct=sum(eq(a,b) for a,b in linked),
        same_value_after_known_release_and_locator=len(same),
        same_value_correct=sum(byid[r['id']]['value']==release['value'] for r in same),
        released_value_bytes=len(release['value'].encode()),reader_unpadded_csv_bytes=release['PayloadDataBytes'],
        reader_cipher_blob_bytes=release['BlobBytes'])
print(json.dumps(result,indent=2))
