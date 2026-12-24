"""Opaque mailbox relay. Pair credentials authorize routing only, not vault actions."""
import re, sqlite3, os, time, json, secrets, hashlib, hmac, base64
from pathlib import Path
from contextlib import contextmanager
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ID=re.compile(r"^[a-f0-9]{32}$")
MAX=100_000
def b64(b):return base64.urlsafe_b64encode(b).decode()
def unb64(s):return base64.urlsafe_b64decode(s.encode())
def hash_token(s):return hashlib.sha256(s.encode()).hexdigest()
def generate_pair():
    return {"pair":secrets.token_hex(16),"client_token":secrets.token_urlsafe(32),"device_token":secrets.token_urlsafe(32),"request_key":b64(os.urandom(32)),"response_key":b64(os.urandom(32))}
def aad(pair,rid,direction,expires):
    return json.dumps(["mcp-vault-relay-v1",pair,rid,direction,expires],separators=(",",":")).encode()
def seal(key,pair,rid,direction,expires,payload):
    n=os.urandom(12)
    raw=json.dumps(payload,separators=(",",":")).encode()
    return b64(n+AESGCM(unb64(key)).encrypt(n,raw,aad(pair,rid,direction,expires)))
def open_envelope(key,pair,rid,direction,expires,data):
    raw=unb64(data)
    return json.loads(AESGCM(unb64(key)).decrypt(raw[:12],raw[12:],aad(pair,rid,direction,expires)))

class Mailbox:
    def __init__(self,path):
        self.path=str(path)
        with self.tx() as c:
            c.execute("create table if not exists pairs (id text primary key, client text, device text, revoked integer default 0)")
            c.execute("create table if not exists boxes (pair text, id text, expires integer, request text, response text, primary key(pair,id))")
    @contextmanager
    def tx(self):
        c=sqlite3.connect(self.path,timeout=10)
        c.row_factory=sqlite3.Row
        try:
            c.execute("BEGIN IMMEDIATE");yield c;c.commit()
        except BaseException:c.rollback();raise
        finally:c.close()
    def provision(self,pair,client_token,device_token):
        if not ID.fullmatch(pair) or min(len(client_token),len(device_token))<32:raise ValueError("invalid pair")
        with self.tx() as c:c.execute("insert into pairs(id,client,device) values(?,?,?)",(pair,hash_token(client_token),hash_token(device_token)))
    def revoke(self,pair):
        with self.tx() as c:c.execute("update pairs set revoked=1 where id=?",(pair,))
    def auth(self,c,pair,credential,role):
        row=c.execute("select * from pairs where id=? and revoked=0",(pair,)).fetchone()
        if not row or not credential.startswith("Bearer ") or len(credential)>256 or not hmac.compare_digest(row[role],hash_token(credential[7:])):raise HTTPException(401,"unauthorized")

class Envelope(BaseModel):
    model_config=ConfigDict(extra="forbid")
    expires:int
    data:str

def create_relay(box):
    app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
    from .bounds import bounded_body,RequestBudget
    ingress=RequestBudget()
    from starlette.responses import JSONResponse
    app.add_middleware(bounded_body,limit=MAX+1024)
    @app.middleware("http")
    async def authenticate(req,call_next):
        if not ingress.allow():return JSONResponse({"error":"rate_limit"},429)
        pieces=req.url.path.strip("/").split("/")
        if len(pieces)>=3 and pieces[0]=="pairs":
            role="device" if pieces[2]=="pending" or (pieces[2]=="responses" and req.method=="POST") else "client"
            try:
                with box.tx() as c:box.auth(c,pieces[1],req.headers.get("authorization",""),role)
            except HTTPException:return JSONResponse({"error":"unauthorized"},401)
        return await call_next(req)
    def valid(pair,rid,e=None):
        if not ID.fullmatch(pair) or not ID.fullmatch(rid):raise HTTPException(400,"invalid id")
        if e and (not int(time.time())<e.expires<=int(time.time())+300 or not 1<=len(e.data)<=MAX):raise HTTPException(400,"invalid envelope")
    @app.post("/pairs/{pair}/requests/{rid}")
    def submit(pair:str,rid:str,e:Envelope,authorization:str=Header("")):
        valid(pair,rid,e)
        with box.tx() as c:
            box.auth(c,pair,authorization,"client")
            row=c.execute("select * from boxes where pair=? and id=?",(pair,rid)).fetchone()
            if row and (row["request"]!=e.data or row["expires"]!=e.expires):raise HTTPException(409,"duplicate mismatch")
            if not row:
                if c.execute("select count(*) from boxes").fetchone()[0]>=10000:raise HTTPException(503,"mailbox capacity")
                c.execute("insert into boxes values(?,?,?,?,null)",(pair,rid,e.expires,e.data))
        return {"accepted":True}
    @app.get("/pairs/{pair}/pending")
    def pending(pair:str,authorization:str=Header("")):
        if not ID.fullmatch(pair):raise HTTPException(400,"invalid pair")
        with box.tx() as c:
            box.auth(c,pair,authorization,"device")
            return [dict(r) for r in c.execute("select id,expires,request from boxes where pair=? and response is null and expires>? order by rowid limit 20",(pair,int(time.time())))]
    @app.post("/pairs/{pair}/responses/{rid}")
    def respond(pair:str,rid:str,e:Envelope,authorization:str=Header("")):
        valid(pair,rid,e)
        with box.tx() as c:
            box.auth(c,pair,authorization,"device")
            row=c.execute("select * from boxes where pair=? and id=?",(pair,rid)).fetchone()
            if not row or row["expires"]!=e.expires:raise HTTPException(404,"not pending")
            if row["response"] is not None and row["response"]!=e.data:raise HTTPException(409,"duplicate mismatch")
            c.execute("update boxes set response=? where pair=? and id=?",(e.data,pair,rid))
        return {"accepted":True}
    @app.get("/pairs/{pair}/responses/{rid}")
    def result(pair:str,rid:str,authorization:str=Header("")):
        valid(pair,rid)
        with box.tx() as c:
            box.auth(c,pair,authorization,"client")
            row=c.execute("select expires,response from boxes where pair=? and id=?",(pair,rid)).fetchone()
            if not row or row["expires"]<=int(time.time()):raise HTTPException(404,"missing or expired")
            return dict(row)
    return app
