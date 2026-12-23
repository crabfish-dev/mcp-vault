"""Paired device and agent clients. Relay does not receive vault session credentials."""
import os, secrets, time, json, sqlite3
from urllib.parse import urlsplit
import httpx
from .relay import seal,open_envelope,ID
from .core import VaultError,identifier

class RelayHTTP:
    def __init__(self,url,pair,token,transport=None):
        u=urlsplit(url)
        if u.scheme!="https" and not (u.scheme=="http" and u.hostname in ("127.0.0.1","localhost")):raise ValueError("HTTPS required")
        if not ID.fullmatch(pair):raise ValueError("invalid pair")
        self.http=httpx.Client(base_url=url,headers={"Authorization":"Bearer "+token},follow_redirects=False,trust_env=False,timeout=10,transport=transport)
        self.prefix="/pairs/"+pair
    def call(self,method,path,body=None):
        r=self.http.request(method,self.prefix+path,json=body)
        if r.status_code!=200:raise RuntimeError("relay rejected: "+str(r.status_code))
        return r.json()

class RelayClient:
    def __init__(self,url,pair,client_token,request_key,response_key,transport=None):
        self.h=RelayHTTP(url,pair,client_token,transport)
        self.pair=pair;self.req=request_key;self.res=response_key
    def send(self,method,**args):
        rid=secrets.token_hex(16);expiry=int(time.time())+120
        data=seal(self.req,self.pair,rid,"request",expiry,{"operation":method,"args":args})
        self.h.call("POST","/requests/"+rid,{"expires":expiry,"data":data})
        return rid,expiry
    def result(self,rid,expiry):
        r=self.h.call("GET","/responses/"+rid)
        if r["expires"]!=expiry or int(time.time())>=expiry:raise RuntimeError("expired or mismatched response")
        if r["response"] is None:return None
        return open_envelope(self.res,self.pair,rid,"response",expiry,r["response"])
    def submit_receipt(self,method,**args):
        rid,expiry=self.send(method,**args)
        return {"relay_id":rid,"expires":expiry,"status":"queued","execution_confirmed":False}
    def check_receipt(self,rid,expiry):
        if not ID.fullmatch(rid) or type(expiry) is not int:raise ValueError("invalid receipt")
        if time.time()>=expiry:return {"relay_id":rid,"status":"expired_unconfirmed","execution_confirmed":False}
        try:r=self.result(rid,expiry)
        except httpx.HTTPError:return {"relay_id":rid,"status":"relay_unreachable","execution_confirmed":False}
        except Exception:return {"relay_id":rid,"status":"unavailable_unconfirmed","execution_confirmed":False}
        if r is None:return {"relay_id":rid,"status":"queued_or_processing","execution_confirmed":False}
        return {"relay_id":rid,"status":"response_received","execution_confirmed":r.get("status")=="succeeded","result":r}
    def rpc(self,method,**args):
        rid,expiry=self.send(method,**args)
        while time.time()<expiry:
            r=self.result(rid,expiry)
            if r is not None:return r
            time.sleep(.5)
        raise RuntimeError("relay timeout; reconcile before retry")

class Device:
    def __init__(self,url,pair,device_token,request_key,response_key,vault,session_token,transport=None):
        self.h=RelayHTTP(url,pair,device_token,transport)
        self.pair=pair;self.req=request_key;self.res=response_key
        self.v=vault;self.session=session_token
        with self.v.tx() as c:c.execute("create table if not exists relay_seen(pair text,id text,expires integer,request text,response text,primary key(pair,id))")
    def dispatch(self,payload,rid):
        if set(payload)!={"operation","args"} or not isinstance(payload["args"],dict):raise ValueError()
        op,a=payload["operation"],payload["args"]
        if op=="request" and set(a)=={"ref","operation"}:return self.v.request(self.session,a["ref"],a["operation"],rid)
        if op=="draft_campaign" and set(a)=={"account_id","objective","budget_minor","currency"}:
            from .campaign_draft import draft
            return draft(self.v,self.session,**a)
        if op=="meta_campaign" and set(a)=={"resource_id"}:
            from .meta_campaign import read
            return read(self.v,self.session,a["resource_id"],rid)
        if op=="meta_ads" and set(a)=={"resource_id"}:
            from .meta_ads import read
            return read(self.v,self.session,a["resource_id"],rid)
        if op=="instagram" and set(a)=={"resource_id"}:
            from .instagram import read
            return read(self.v,self.session,a["resource_id"],rid)
        if op=="meta_page" and set(a)=={"page_id"}:
            from .meta import read
            return read(self.v,self.session,a["page_id"],rid)
        if op=="cloudflare_zone" and set(a)=={"zone_id"}:
            from .cloudflare import read
            return read(self.v,self.session,a["zone_id"],rid)
        if op=="propose" and set(a)=={"base_sha","files","message"}:
            from .proposals import propose
            return propose(self.v,self.session,a["base_sha"],a["files"],a["message"],rid)
        if op=="status" and set(a)=={"request_id"}:
            identifier(a["request_id"])
            with self.v.tx() as c:
                s=self.v.session(c,self.session)
                r=c.execute("select id,status,expires from request where id=? and session=? and agent=?",(a["request_id"],s["id"],s["agent"])).fetchone()
                if not r:raise VaultError("not_found",404)
                return {"request_id":r["id"],"status":"expired" if r["expires"]<=int(time.time()) and r["status"] in ("pending","approved") else r["status"]}
        if op=="execute" and set(a)=={"request_id"}:return self.v.execute(self.session,a["request_id"])
        raise ValueError()
    def process(self,item):
        rid,expiry,data=item["id"],item["expires"],item["request"]
        if not ID.fullmatch(rid) or not int(time.time())<expiry<=int(time.time())+300:return None
        try:payload=open_envelope(self.req,self.pair,rid,"request",expiry,data)
        except Exception:return None
        # Claim durable before dispatch. Crash after claim means no new execution; reconcile via status.
        with self.v.tx() as c:
            row=c.execute("select * from relay_seen where pair=? and id=?",(self.pair,rid)).fetchone()
            if row:
                if row["request"]!=data or row["expires"]!=expiry:return None
                if row["response"] is None:return None
                response=row["response"]
            else:
                c.execute("insert into relay_seen values(?,?,?,?,null)",(self.pair,rid,expiry,data))
                response=None
        if response is None:
            try:result=self.dispatch(payload,rid)
            except VaultError as e:result={"status":"rejected","code":e.code}
            except Exception:result={"status":"rejected","code":"invalid_operation"}
            response=seal(self.res,self.pair,rid,"response",expiry,result)
            with self.v.tx() as c:c.execute("update relay_seen set response=? where pair=? and id=?",(response,self.pair,rid))
        if int(time.time())>=expiry:return None
        self.h.call("POST","/responses/"+rid,{"expires":expiry,"data":response})
        return True
    def poll(self):
        return [self.process(i) for i in self.h.call("GET","/pending")]
