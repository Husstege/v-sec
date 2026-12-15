"""Local-only V-SEC Developer Preview API."""
import contextlib, json, socket, threading, time, sys
from fastapi import FastAPI,Depends,HTTPException
from fastapi.security import HTTPBearer
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel,ConfigDict,Field
from typing import Annotated,Literal
import uvicorn
from core.service import Session,Missing,verify,public
class Task(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    task:str=Field(pattern='^[a-z_]{1,48}$')
    record:str=Field(pattern='^[0-9]{8}$')
    fields:list[Annotated[str,Field(pattern='^[a-z_]{1,48}$')]]=Field(min_length=1,max_length=16)
class Receipt(BaseModel):
    model_config=ConfigDict(extra='forbid')
    body:str=Field(max_length=8192)
    signature:str=Field(pattern='^[a-f0-9]{128}$')
class Decision(BaseModel):
    id:str
    status:Literal['pending_approval','authorized','delivered','expired','cancelled','revoked','limit','denied','already_used']
    receipt:Receipt|None=None
    envelope:str|None=None
def make(service):
    app=FastAPI(title='V-SEC E60 local preview',version='1.2.0-preview.1',docs_url=None,redoc_url=None,openapi_url=None)
    def client(auth=Depends(HTTPBearer(auto_error=False))):
        c=service.auth(auth.credentials) if auth else None
        if not c:raise HTTPException(401,'session required')
        return c
    @app.exception_handler(Missing)
    async def missing(request,exc):return JSONResponse({'error':'unavailable'},404)
    @app.exception_handler(RequestValidationError)
    async def invalid(request,exc):return JSONResponse({'error':'invalid request'},422)
    @app.get('/v1/health')
    async def health():return {'ok':True}
    @app.get('/v1/version')
    async def version():return {'version':app.version,'mode':service.bridge.mode if service.bridge else 'simulation'}
    @app.post('/v1/requests',response_model=Decision,response_model_exclude_none=True)
    def submit(t:Task,c=Depends(client)):return service.request(c,t.model_dump())
    @app.get('/v1/requests/{rid}',response_model=Decision,response_model_exclude_none=True)
    def status(rid:str,c=Depends(client)):return service.action(c,rid,'status')
    @app.post('/v1/requests/{rid}/cancel',response_model=Decision,response_model_exclude_none=True)
    def cancel(rid:str,c=Depends(client)):return service.action(c,rid,'cancel')
    @app.post('/v1/requests/{rid}/receive',response_model=Decision,response_model_exclude_none=True)
    def receive(rid:str,c=Depends(client)):return service.action(c,rid,'receive')
    @app.get('/v1/receipts/{rid}',response_model=Receipt)
    def receipt(rid:str,c=Depends(client)):return service.action(c,rid,'receipt')
    @app.post('/v1/receipts/verify')
    def check(p:Receipt,c=Depends(client)):
        try:
            t=verify(public(service.signer),p.model_dump())
            return {'valid':t['owner']==c['owner'] and t['store']==service.cfg['store']}
        except Exception:return {'valid':False}
    return app

@contextlib.contextmanager
def serve(service,port=0):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',port))
        server=uvicorn.Server(uvicorn.Config(make(service),access_log=False,log_level='critical',
                      proxy_headers=False,ws='none',lifespan='off',timeout_keep_alive=300))
        thread=threading.Thread(target=server.run,kwargs={'sockets':[sock]},daemon=True)
        thread.start()
        for i in range(500):
            if server.started:break
            if not thread.is_alive():raise RuntimeError('server startup')
            time.sleep(.01)
        if not server.started:raise TimeoutError()
        try:yield sock.getsockname()[1]
        finally:
            server.should_exit=True
            thread.join(10)
