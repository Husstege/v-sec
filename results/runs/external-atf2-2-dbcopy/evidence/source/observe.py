"""Input is only a copied store. No truth, keys, operator routing table or release."""
import hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1])
rows=[]
for d in sorted(root.iterdir()):
    fs=list(f for f in d.rglob('*') if f.is_file())
    assert len(fs)==2
    blob,=d.glob('chunks/*.blob')
    manifest,=d.glob('vsecmedia-manifest.*')
    mb=manifest.read_bytes()
    row=dict(id=d.name,files=len(fs),blob_bytes=blob.stat().st_size,
             manifest_bytes=len(mb),outer_header=blob.read_bytes()[:20].hex(),
             cipher_sha=hashlib.sha256(blob.read_bytes()).hexdigest(),
             mtime_ns=manifest.stat().st_mtime_ns,
             manifest_form=manifest.suffix)
    if manifest.suffix=='.json':
        m=json.loads(mb.decode('utf-8-sig'))
        row.update(source=m['source_file_name'],plain_sha=m['original_sha256'],
                   original_bytes=m['original_bytes'],context_hash=m['hardware_context_sha256'])
    rows.append(row)
print(json.dumps(rows,indent=2))
