"""S3 客户端池化测试：按配置/进程/超时作用域复用客户端并限制缓存规模。"""
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

from django.test import override_settings

from src.util import s3Utils


def test_s3_client_pool_is_config_process_and_timeout_scoped(monkeypatch):
    """客户端按配置、进程与超时参数作用域复用，缓存上限与 fork/密钥轮换后重建生效。"""
    import urllib3
    clients=[]; pools=[]
    def create_client(endpoint,**kwargs):
        """桩函数：记录并返回假 Minio 客户端。"""
        client=SimpleNamespace(endpoint=endpoint,kwargs=kwargs);clients.append(client);return client
    def create_pool(**kwargs):
        """桩函数：记录并返回假 urllib3 连接池。"""
        pool=SimpleNamespace(**kwargs);pools.append(pool);return pool
    monkeypatch.setattr(s3Utils,'Minio',create_client)
    monkeypatch.setattr(urllib3,'PoolManager',create_pool)
    pid=[100]
    monkeypatch.setattr(s3Utils.os,'getpid',lambda:pid[0])
    config={'ENDPOINT':'s3-a.example:9000','ACCESS_KEY':'test-a','SECRET_KEY':'test-secret-a','SECURE':True}
    try:
        with override_settings(S3=config):
            first=s3Utils.get_s3_client()
            with ThreadPoolExecutor(max_workers=8) as pool:
                # Django override_settings is process-wide; all threads must share the same eligible client.
                same=list(pool.map(lambda _:s3Utils.get_s3_client(),range(32)))
            assert all(item is first for item in same) and len(clients)==1 and len(pools)==1
            assert first.kwargs['http_client'].maxsize==32
            assert first.kwargs['http_client'].timeout.connect_timeout==3.0
            assert first.kwargs['http_client'].retries.total==0
            assert s3Utils.get_s3_client(connect_timeout=3.0,read_timeout=30.0,retries=0) is first
            special=s3Utils.get_s3_client(connect_timeout=1.0,read_timeout=2.0,retries=2)
            assert special is not first and special.kwargs['http_client'].retries.total==2
            for i in range(1,12):s3Utils.get_s3_client(connect_timeout=float(i)+10)
            assert len(s3Utils._s3_clients)<=s3Utils._S3_CLIENT_CACHE_MAX
            pid[0]=101
            child=s3Utils.get_s3_client();assert child is not first
            s3Utils._reset_s3_client_cache_after_fork();assert s3Utils.get_s3_client() is not child
            prior=s3Utils.get_s3_client()
            with override_settings(S3={**config,'SECRET_KEY':'test-secret-b'}):
                rotated=s3Utils.get_s3_client();assert rotated is not prior and rotated.kwargs['secret_key']=='test-secret-b'
            assert s3Utils.get_s3_client() is not prior
            with override_settings(S3={**config,'ENDPOINT':'s3-b.example:9000','SECURE':False}):
                endpoint=s3Utils.get_s3_client();assert endpoint.endpoint=='s3-b.example:9000' and endpoint.kwargs['secure'] is False
    finally:
        s3Utils._reset_s3_client_cache_after_fork()
