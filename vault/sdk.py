"""Use-only client; scoped session token stays in the caller's configuration."""
import uuid
from urllib.parse import urlsplit
import httpx
class Client:
    def __init__(self,base_url,session_token):
        u=urlsplit(base_url)
        if u.scheme!="https" and not (u.scheme=="http" and u.hostname in ("127.0.0.1","localhost")):
            raise ValueError("HTTPS required outside loopback")
        self.http=httpx.Client(base_url=base_url,headers={"Authorization":"Bearer "+session_token},follow_redirects=False,timeout=10,trust_env=False)
    def request(self,ref,operation="demo.verify",request_id=None):
        r=self.http.post("/agent/requests",json={"ref":ref,"operation":operation,"request_id":request_id or uuid.uuid4().hex})
        return self.result(r)
    def draft_campaign(self,account_id,objective,budget_minor,currency):
        return self.result(self.http.post("/agent/meta_campaign/draft",json={"account_id":account_id,"objective":objective,"budget_minor":budget_minor,"currency":currency}))
    def meta_campaign_summary(self,resource_id,request_id=None):
        return self.result(self.http.post("/agent/meta_campaign/summary",json={"page":resource_id,"request_id":request_id or uuid.uuid4().hex}))
    def meta_ads_summary(self,resource_id,request_id=None):
        return self.result(self.http.post("/agent/meta_ads/summary",json={"page":resource_id,"request_id":request_id or uuid.uuid4().hex}))
    def instagram_summary(self,resource_id,request_id=None):
        return self.result(self.http.post("/agent/instagram/summary",json={"page":resource_id,"request_id":request_id or uuid.uuid4().hex}))
    def meta_page(self,page,request_id=None):
        return self.result(self.http.post("/agent/meta/page",json={"page":page,"request_id":request_id or uuid.uuid4().hex}))
    def cloudflare_zone(self,zone,request_id=None):
        return self.result(self.http.post("/agent/cloudflare/zone",json={"zone":zone,"request_id":request_id or uuid.uuid4().hex}))
    def propose(self,base_sha,files,message,request_id=None):
        return self.result(self.http.post("/agent/proposals",json={"base_sha":base_sha,"files":files,"message":message,"request_id":request_id or uuid.uuid4().hex}))
    def execute(self,request_id):return self.result(self.http.post("/agent/requests/"+request_id+"/execute"))
    @staticmethod
    def result(r):
        if r.status_code>=300:return {"status":"rejected","http_status":r.status_code}
        return r.json()
