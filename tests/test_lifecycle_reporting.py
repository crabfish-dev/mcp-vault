from vault.executor import LocalExecutor
import tempfile,unittest,json
from unittest.mock import patch
from starlette.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
import httpx
from vault.core import Vault,VaultError
from vault.remote import create_remote
from vault import meta_ads,instagram,meta
from vault.meta_ads import fetch_page as real_ads_fetch
from vault.instagram import fetch_page as real_ig_fetch
from vault.lifecycle import retire
from vault.proposals import configure,propose
A="a"*40;ACCOUNT="12345";IG="67890";FAKE="SYNTHETIC_ADS_TOKEN_NOT_REAL";OTHER="SYNTHETIC_IG_TOKEN_NOT_REAL"
class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory();self.v=Vault(self.d.name,key_provider="dev-file",executor=LocalExecutor());self.o=self.v.bootstrap()
        self.pem=rsa.generate_private_key(public_exponent=65537,key_size=2048).private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption())
        self.v.import_github_key(self.o,"key",self.pem)
        meta_ads.import_token(self.v,self.o,"ads",FAKE);instagram.import_token(self.v,self.o,"ig",OTHER)
        self.v.register(self.o,"agent");self.s=self.v.open_session(self.o,"agent","ctx",ttl=600,purpose="github.publish");self.t=self.s["session_token"]
        configure(self.v,self.o,self.s["session_id"],dict(app_id=1,installation_id=2,key_ref="key",owner="fake",repo="sample",base_branch="main",base_sha=A,branch_prefix="mcp-vault/demo-",paths=["README.md"],auto=True,create_pr=True,max_changes=2))
        meta_ads.grant(self.v,self.o,self.s["session_id"],"ads",ACCOUNT);instagram.grant(self.v,self.o,self.s["session_id"],"ig",IG)
    def tearDown(self):self.d.cleanup()
    def ads_fetch(self,page,token,kind="good"):
        def handler(req):
            self.assertEqual(req.method,"GET");self.assertEqual(req.url.host,"graph.facebook.com");self.assertEqual(req.url.path,"/v25.0/act_"+ACCOUNT+"/insights")
            self.assertEqual(req.url.params["date_preset"],"last_7d");self.assertEqual(req.url.params["level"],"account")
            self.assertNotIn(token,str(req.url));self.assertEqual(req.headers["authorization"],"Bearer "+FAKE)
            if kind=="redirect":return httpx.Response(302,headers={"Location":"https://evil.invalid"})
            row={"account_id":ACCOUNT if kind!="wrong" else "999","account_currency":"USD","spend":"12.30","clicks":"12","impressions":"100","name":FAKE}
            if kind=="bad":row["spend"]=FAKE
            return httpx.Response(200,json={"data":[] if kind=="empty" else [row],"paging":{"next":"evil"} if kind=="paged" else {}})
        return real_ads_fetch(page,token,httpx.MockTransport(handler))
    def test_mcp_roles_and_retirement(self):
        h={"Authorization":"Bearer "+self.t,"Accept":"application/json, text/event-stream","Content-Type":"application/json"}
        with TestClient(create_remote(self.v,["testserver"])) as c:
            def call(name,args,i):
                r=c.post("/mcp",headers=h,json={"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":name,"arguments":args}})
                return json.loads(r.json()["result"]["content"][0]["text"])
            with patch("vault.meta_ads.fetch_page",side_effect=self.ads_fetch):
                r=call("meta_ads_summary",{"resource_id":ACCOUNT},1);self.assertEqual(r["result"]["spend"],"12.30");self.assertNotIn(FAKE,str(r))
                self.assertEqual(call("meta_ads_summary",{"resource_id":"222"},2)["status"],"rejected")
                retired=retire(self.v,self.o,"meta_ads","ads");self.assertFalse(retired["provider_revocation_confirmed"])
                self.assertEqual(call("meta_ads_summary",{"resource_id":ACCOUNT},3)["status"],"rejected")
            def ig_fetch(page,token):
                def handler(req):
                    self.assertEqual(req.url.path,"/v25.0/"+IG);self.assertEqual(req.url.params["fields"],"id,followers_count")
                    return httpx.Response(200,json={"id":IG,"followers_count":9,"access_token":OTHER})
                return real_ig_fetch(page,token,httpx.MockTransport(handler))
            with patch("vault.instagram.fetch_page",side_effect=ig_fetch):
                r=call("instagram_summary",{"resource_id":IG},4);self.assertEqual(r["result"]["followers_count"],9);self.assertNotIn(OTHER,str(r))
            self.assertEqual(propose(self.v,self.t,A,{"README.md":"x"},"demo","github")["status"],"approved")
            retire(self.v,self.o,"github","key")
            with self.assertRaises(VaultError):self.v.execute(self.t,"github")
            with self.assertRaises(VaultError):self.v.import_github_key(self.o,"key",self.pem)
            with self.assertRaises(VaultError):meta_ads.import_token(self.v,self.o,"ads",FAKE)
            meta_ads.import_token(self.v,self.o,"ads-new",FAKE)
            with self.assertRaises(VaultError):meta_ads.grant(self.v,self.o,self.s["session_id"],"ads-new",ACCOUNT)
            with self.assertRaises(VaultError):retire(self.v,self.t,"instagram","ig")
    def test_campaign_reporting_and_local_draft(self):
        from vault import meta_campaign
        from vault.campaign_draft import draft
        meta_campaign.import_token(self.v,self.o,"campaign",FAKE)
        meta_campaign.grant(self.v,self.o,self.s["session_id"],"campaign",ACCOUNT+":77")
        real=meta_campaign.fetch_page
        def fixture(page,token):
            def handler(req):
                self.assertEqual(req.url.path,"/v25.0/77/insights");self.assertEqual(req.url.params["level"],"campaign")
                return httpx.Response(200,json={"data":[{"account_id":ACCOUNT,"campaign_id":"77","account_currency":"USD","spend":"3.00","impressions":"20","clicks":"2"}]})
            return real(page,token,httpx.MockTransport(handler))
        with patch("vault.meta_campaign.fetch_page",side_effect=fixture):
            r=meta_campaign.read(self.v,self.t,ACCOUNT+":77");self.assertEqual(r["result"]["campaign_id"],"77")
            with self.assertRaises(VaultError):meta_campaign.read(self.v,self.t,ACCOUNT+":99")
        with patch("httpx.Client") as network:
            r=draft(self.v,self.t,ACCOUNT,"OUTCOME_TRAFFIC",500,"USD")
            self.assertFalse(r["provider_mutation"]);self.assertFalse(r["creation_allowed"]);self.assertEqual(r["planned_status"],"PAUSED")
            network.assert_not_called()
            with self.assertRaises(VaultError):draft(self.v,self.t,"999","OUTCOME_TRAFFIC",500,"USD")
            with self.assertRaises(VaultError):draft(self.v,self.t,ACCOUNT,"OUTCOME_TRAFFIC",-1,"USD")
    def test_ads_fail_closed(self):
        for kind in ("redirect","wrong","bad","empty","paged"):
            with patch("vault.meta_ads.fetch_page",side_effect=lambda page,token:self.ads_fetch(page,token,kind)):
                r=meta_ads.read(self.v,self.t,ACCOUNT);self.assertEqual(r["status"],"failed");self.assertNotIn(FAKE,str(r))
        self.assertNotIn(FAKE,json.dumps(self.v.overview(self.o)))
