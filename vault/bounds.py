"""Finite ingress and upstream buffering. No provider response text in errors."""
import asyncio,time,threading
import httpx
from starlette.responses import JSONResponse

class RequestBudget:
    """Fixed memory, process-wide soft rate cap; not distributed DoS protection."""
    def __init__(self,limit=120):
        self.lock=threading.Lock();self.limit=limit;self.window=0;self.count=0
    def allow(self):
        with self.lock:
            window=int(time.monotonic()//60)
            if self.window!=window:self.window=window;self.count=0
            self.count+=1
            return self.count<=self.limit

class bounded_body:
    def __init__(self,app,limit=1_000_000):
        self.app=app
        self.limit=limit
        self.budget=RequestBudget()
        self.safety_budget=RequestBudget(30)
    async def __call__(self,scope,receive,send):
        if scope["type"]!="http":return await self.app(scope,receive,send)
        budget=self.safety_budget if scope.get("vault_owner_safety") else self.budget
        if not budget.allow():return await JSONResponse({"error":"rate_limit"},429)(scope,receive,send)
        headers=dict(scope.get("headers",[]))
        try:
            if int(headers.get(b"content-length",b"0"))>self.limit:
                return await JSONResponse({"error":"body_too_large"},413)(scope,receive,send)
        except ValueError:return await JSONResponse({"error":"invalid_length"},400)(scope,receive,send)
        # Called after route authentication; only buffer methods with a body.
        if scope.get("method") not in ("POST","PUT","PATCH"):
            return await self.app(scope,receive,send)
        chunks=[];count=0;deadline=time.monotonic()+15
        try:
            while True:
                msg=await asyncio.wait_for(receive(),max(0,deadline-time.monotonic()))
                if msg["type"]!="http.request":return
                chunk=msg.get("body",b"");count+=len(chunk)
                if count>self.limit:return await JSONResponse({"error":"body_too_large"},413)(scope,receive,send)
                chunks.append(chunk)
                if not msg.get("more_body",False):break
        except TimeoutError:return await JSONResponse({"error":"body_timeout"},408)(scope,receive,send)
        sent=False
        async def replay():
            nonlocal sent
            if not sent:
                sent=True
                return {"type":"http.request","body":b"".join(chunks),"more_body":False}
            return await receive()
        return await self.app(scope,replay,send)

def bounded_request(client,method,path,**kwargs):
    deadline=time.monotonic()+20
    with client.stream(method,path,**kwargs) as response:
        parts=[];size=0
        if response.headers.get("content-encoding","identity").lower()!="identity":
            raise httpx.RemoteProtocolError("compressed upstream response rejected")
        for chunk in response.iter_bytes(chunk_size=8192):
            size+=len(chunk)
            if size>1_000_000 or time.monotonic()>deadline:
                raise httpx.RemoteProtocolError("upstream response limit")
            parts.append(chunk)
        return httpx.Response(response.status_code,headers=response.headers,content=b"".join(parts))
