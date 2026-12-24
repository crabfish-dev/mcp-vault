"""Fixed operation dispatch. Future remote attested executor is NOT implemented."""
class LocalExecutor:
    name="local-process"
    def __init__(self,allow_provider=True):self.allow_provider=allow_provider
    def _guard(self):
        if not self.allow_provider:raise RuntimeError("dev-file cannot execute provider operations")
    def publish(self,job,pem):
        self._guard()
        from .github import publish
        return publish(job,pem)
    def zone(self,resource,token):
        self._guard()
        from .cloudflare import fetch_zone
        return fetch_zone(resource,token)
    def page(self,resource,token):
        self._guard()
        from .meta import fetch_page
        return fetch_page(resource,token)
    def ads(self,resource,token):
        self._guard()
        from .meta_ads import fetch_page
        return fetch_page(resource,token)
    def campaign(self,resource,token):
        self._guard()
        from .meta_campaign import fetch_page
        return fetch_page(resource,token)
    def instagram(self,resource,token):
        self._guard()
        from .instagram import fetch_page
        return fetch_page(resource,token)
