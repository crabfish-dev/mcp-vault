"""One command, temporary synthetic-only broker and actual HTTP entrypoint."""
import tempfile
from .core import Vault
def main():
    from fastapi.testclient import TestClient
    from .api import create_app
    with tempfile.TemporaryDirectory(prefix="vault-synthetic-") as d:
        v=Vault(d,"dev-file")
        owner=v.bootstrap();v.register(owner,"demo");v.put(owner,"fake","NOT_A_REAL_SECRET")
        s=v.open_session(owner,"demo","local-first-run");v.allow(owner,s["session_id"],"fake","demo.verify")
        h={"Authorization":"Bearer "+s["session_token"]};o={"Authorization":"Bearer "+owner}
        with TestClient(create_app(v)) as client:
            req=client.post("/agent/requests",headers=h,json={"ref":"fake","operation":"demo.verify","request_id":"first-run"})
            assert req.status_code==200
            assert client.post("/agent/requests/first-run/execute",headers=h).status_code==403
            assert client.post("/owner/requests/first-run/decision",headers=o,json={"approve":True}).status_code==200
            result=client.post("/agent/requests/first-run/execute",headers=h)
            assert result.json()["status"]=="succeeded"
            assert client.post("/agent/requests/first-run/execute",headers=h).status_code==403
            assert v.verify_audit(owner)
        print("PASS: synthetic request, denial, owner approval, execution, replay rejection and audit. Temporary state removed.")
if __name__=="__main__":main()
