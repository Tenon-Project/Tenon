from types import SimpleNamespace
from unittest.mock import Mock, patch

from django.test import SimpleTestCase, TestCase

from src.apps.container_image.api.registry_account_manager import _update_default_hub, _verify_registry_connection
from src.apps.container_image.models import DockerRegistryAccount
from src.apps.container_image.utils.hub_proxy import HUB_REGISTRY, HubProxySession, official_hub_url, registry_account_matches, hub_proxy_route
from src.apps.container_image.utils.public_registry import PublicRegistryClient, RegistryImportError, parse_image_reference
from src.apps.core.outbound.proxy import ProxyRoute


class DockerHubProxyTests(SimpleTestCase):
    def test_only_fixed_hub_domains_defer_dns(self):
        with patch('src.apps.container_image.utils.public_registry.assert_outbound_host') as dns:
            self.assertEqual(parse_image_reference('hello-world:latest', hub_proxy=True)['registry'], HUB_REGISTRY)
            dns.assert_not_called()
            parse_image_reference('quay.io/example/app:v1', hub_proxy=True)
            dns.assert_called_once_with('quay.io')

    def test_hub_endpoint_allowlist(self):
        self.assertEqual(official_hub_url('https://auth.docker.io/token'), 'auth.docker.io')
        self.assertEqual(official_hub_url('https://production.cloudfront.docker.com/blob', blob=True), 'production.cloudfront.docker.com')
        for url in ('http://registry-1.docker.io/v2/', 'https://registry-1.docker.io:444/', 'https://registry-1.docker.io@evil.test/', 'https://127.0.0.1/', 'https://auth.docker.io/other', 'https://evil.test/blob'):
            with self.assertRaises(ValueError):
                official_hub_url(url, blob=True)

    def test_account_scope_and_registry_binding(self):
        account = SimpleNamespace(registry_url='docker.io', scope='global', is_default=True, proxy_url='socks5://192.168.1.10:1080', encrypted_proxy_credentials='')
        self.assertTrue(registry_account_matches(HUB_REGISTRY, account))
        self.assertFalse(registry_account_matches('quay.io', account))
        self.assertEqual(hub_proxy_route(account).url, account.proxy_url)
        account.scope = 'node'
        self.assertFalse(registry_account_matches(HUB_REGISTRY, account))
        with self.assertRaises(ValueError):
            hub_proxy_route(account)

    def test_proxy_verification_never_falls_back(self):
        route = ProxyRoute('http://192.168.1.10:8888')
        session = Mock()
        session.get.side_effect = [Mock(status_code=401, headers={'WWW-Authenticate':'Bearer realm="https://auth.docker.io/token",service="registry.docker.io"'}), Mock(status_code=200, json=lambda: {'token':'fixture'}), Mock(status_code=200)]
        with patch('src.apps.container_image.api.registry_account_manager.HubProxySession', return_value=session) as proxied, patch('src.apps.container_image.api.registry_account_manager.requests.Session') as direct:
            self.assertTrue(_verify_registry_connection('docker.io','https','user','test-pat',proxy_route=route)[0])
            proxied.assert_called_once_with(route)
            direct.assert_not_called()
            self.assertFalse(_verify_registry_connection('quay.io','https','user','test-pat',proxy_route=route)[0])

    def test_blob_redirect_keeps_proxy_but_never_bearer_on_cdn(self):
        route = ProxyRoute('socks5://192.168.1.10:1080')
        client = PublicRegistryClient(HUB_REGISTRY,'library/hello-world',proxy_route=route)
        client.token = 'fixture-token'
        response = Mock(status_code=307, headers={'Location':'https://production.cloudfront.docker.com/blob?signature=x'})
        final = Mock(status_code=200, headers={})
        with patch.object(client.session,'request',side_effect=[response,final]) as req:
            self.assertIs(client._request('GET','/v2/library/hello-world/blobs/sha256:abc',stream=True),final)
        self.assertIn('Authorization',req.call_args_list[0].kwargs['headers'])
        self.assertEqual(req.call_args_list[1].kwargs['headers'],{})
        self.assertTrue(req.call_args_list[1].kwargs['blob'])
        response.close.assert_called_once()
        self.assertEqual(client.clone().proxy_route,route)
        client.session.request = Mock(return_value=Mock(status_code=307,headers={'Location':'https://evil.test/blob'}))
        with self.assertRaises(RegistryImportError):
            client._request('GET','/v2/library/hello-world/blobs/sha256:abc',stream=True)
        self.assertEqual(client.session.request.call_count,1)


class DockerHubProxyAccountTests(TestCase):
    def test_default_hub_can_save_proxy_and_clear_secret_without_changing_identity(self):
        account = DockerRegistryAccount.objects.filter(is_default=True).first()
        if not account:
            account = DockerRegistryAccount.objects.create(name='Docker Hub', registry_url='docker.io', is_default=True)
        with patch('src.apps.container_image.api.registry_account_manager._verify_registry_connection', return_value=(True,'')), patch('src.apps.container_image.api.registry_account_manager.default_audit_publisher.write_audit'):
            result = _update_default_hub(account, {'proxy_url':'socks5://192.168.1.10:1080','proxy_username':'proxy-user','proxy_secret':'fixture-proxy-secret'}, 1)
            self.assertEqual(result.status_code,200)
            data = result.data['data']
            self.assertTrue(data['has_proxy_credentials'])
            self.assertNotIn('fixture-proxy-secret',str(data))
            account.refresh_from_db()
            self.assertEqual(hub_proxy_route(account).credentials,('proxy-user','fixture-proxy-secret'))
            result = _update_default_hub(account, {'registry_url':'evil.test'},1)
            self.assertEqual(result.status_code,400)
            result = _update_default_hub(account, {'proxy_url':'http://192.168.1.11:8080'},1)
            self.assertEqual(result.status_code,200)
            account.refresh_from_db()
            self.assertFalse(account.encrypted_proxy_credentials)
            self.assertEqual(account.registry_url,'docker.io')
