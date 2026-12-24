from vault.executor import LocalExecutor
import unittest,tempfile,time,threading,socket,os,json
from pathlib import Path
import uvicorn,httpx
from vault.core import Vault
from vault.relay import Mailbox,create_relay,generate_pair,seal,open_envelope
from vault.relay_client import RelayClient,Device
class RelayTests(unittest.TestCase):
    def setup_server(self):
        with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        self.url=f"http://127.0.0.1:{port}"
        self.server=uvicorn.Server(uvicorn.Config(create_relay(self.box),host="127.0.0.1",port=port,log_level="error",access_log=False))
        self.thread=threading.Thread(target=self.server.run,daemon=True);self.thread.start()
        for _ in range(100):
            if self.server.started:break
            time.sleep(.05)
        else:self.fail("relay not started")
    def stop(self):
        self.server.should_exit=True;self.thread.join(5)
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.box=Mailbox(Path(self.temp.name,"relay.sqlite"))
        self.k=generate_pair();self.box.provision(**{k:self.k[k] for k in ("pair","client_token","device_token")})
        self.v=Vault(Path(self.temp.name,"vault"),key_provider="dev-file",executor=LocalExecutor());self.o=self.v.bootstrap();self.v.put(self.o,"demo","SYNTHETIC_SECRET")
        self.v.register(self.o,"agent");self.s=self.v.open_session(self.o,"agent","context");self.v.allow(self.o,self.s["session_id"],"demo","demo.verify")
        self.setup_server();self.connect()
    def connect(self):
        common={k:self.k[k] for k in ("pair","request_key","response_key")}
        self.client=RelayClient(self.url,**common,client_token=self.k["client_token"])
        self.device=Device(self.url,**common,device_token=self.k["device_token"],vault=self.v,session_token=self.s["session_token"])
    def tearDown(self):
        self.stop();self.temp.cleanup()
    def send(self,op,**args):
        rid,exp=self.client.send(op,**args);self.device.poll();return self.client.result(rid,exp)
    def test_end_to_end_restart_replay(self):
        req=self.send("request",ref="demo",operation="demo.verify");rid=req["request_id"]
        self.assertEqual(req["status"],"pending")
        self.assertEqual(self.send("execute",request_id=rid)["status"],"rejected")
        self.v.decide(self.o,rid,True)
        self.assertEqual(self.send("status",request_id=rid)["status"],"approved")
        wire,exp=self.client.send("execute",request_id=rid)
        # Restart relay from same on-disk mailbox before worker polls.
        self.stop();self.setup_server();self.connect()
        item=self.device.h.call("GET","/pending")[0]
        self.assertTrue(self.device.process(item))
        self.assertTrue(self.device.process(item))
        self.assertEqual(self.client.result(wire,exp)["status"],"succeeded")
        self.assertEqual(self.send("execute",request_id=rid)["status"],"rejected")
        raw=Path(self.box.path).read_bytes()
        for value in ("SYNTHETIC_SECRET",self.s["session_token"],self.k["request_key"],self.k["response_key"]):self.assertNotIn(value.encode(),raw)
    def test_nonblocking_receipt(self):
        from unittest.mock import patch
        from vault.meta import import_token,grant
        import_token(self.v,self.o,"meta","SYNTHETIC_META_TEST_TOKEN");grant(self.v,self.o,self.s["session_id"],"meta","12345")
        r=self.client.submit_receipt("meta_page",page_id="12345")
        self.assertEqual(r["status"],"queued");self.assertFalse(r["execution_confirmed"])
        status=self.client.check_receipt(r["relay_id"],r["expires"])
        self.assertEqual(status["status"],"queued_or_processing");self.assertFalse(status["execution_confirmed"])
        with patch("vault.meta.fetch_page",return_value={"page_id":"12345","followers_count":1}):
            self.device.poll()
        result=self.client.check_receipt(r["relay_id"],r["expires"])
        self.assertEqual(result["status"],"response_received");self.assertTrue(result["execution_confirmed"])
        self.assertEqual(result["result"]["result"]["followers_count"],1)
        self.assertEqual(self.client.check_receipt(r["relay_id"],int(time.time())-1)["status"],"expired_unconfirmed")
    def test_invalid_pair_and_tamper(self):
        rid,exp=self.client.send("request",ref="demo",operation="demo.verify")
        item=self.device.h.call("GET","/pending")[0]
        self.assertIsNone(self.device.process({**item,"request":item["request"][:-4]+"AAAA"}))
        self.assertIsNone(self.device.process({**item,"expires":exp-1}))
        self.assertEqual(self.v.overview(self.o)["requests"],[])
        with self.assertRaises(RuntimeError):
            self.device.h.call("GET","/responses/"+rid)
        self.assertTrue(self.device.process(item))
        self.box.revoke(self.k["pair"])
        with self.assertRaises(RuntimeError):self.client.result(rid,exp)
    def test_expiry_and_session_revocation(self):
        rid,exp=self.client.send("request",ref="demo",operation="demo.verify")
        item=self.device.h.call("GET","/pending")[0]
        self.assertIsNone(self.device.process({**item,"expires":int(time.time())-1}))
        self.v.revoke(self.o,self.s["session_id"])
        self.device.process(item)
        self.assertEqual(self.client.result(rid,exp)["code"],"unauthorized")
        self.assertEqual(self.send("read_secret",ref="demo")["status"],"rejected")
