import sys,json,secrets,datetime as dt,subprocess,tempfile
from pathlib import Path
import verwijzingen as v
from processen import require
from processen import sha,utc,rk,work,tool,media
here=Path(__file__).resolve()

MARK=b'# VSEC_DATALENSE_INDEX_PADDING'
def fixed(raw):
    if MARK in raw or len(raw)+len(MARK)>128:raise ValueError('unsupported synthetic test row')
    return (raw+MARK).ljust(128,b' ')
def measure(folder):
    manifests=[f for f in folder.iterdir() if f.is_file()]
    chunks=[f for f in (folder/'chunks').iterdir() if f.is_file()]
    require(len(manifests)==len(chunks)==1,'inventory')
    return dict(manifest=manifests[0].stat().st_size,chunk=chunks[0].stat().st_size,total=manifests[0].stat().st_size+chunks[0].stat().st_size)
def make(src,folder,ctx):
    r=subprocess.run(['dotnet',str(media),'pack-fast-v12',str(src),str(folder),'--hardware-context-stdin','--seal-manifest','--chunk-kb','256'],
        input=ctx.hex()+'\n',capture_output=True,text=True,timeout=75)
    require(r.returncode==0,'writer')
    return measure(folder),v.readpack(folder,ctx)
