from unittest.mock import Mock, patch

from django.test import SimpleTestCase
import requests

from src.apps.container_image.api.registry_account_manager import _verify_registry_connection, REGISTRY_VERIFY_TIMEOUT


class DockerHubVerifyTests(SimpleTestCase):
    def test_official_challenge_uses_https_and_bounded_requests(self):
        session = Mock()
        session.get.side_effect = [
            Mock(status_code=401, headers={"WWW-Authenticate": 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io"'}),
            Mock(status_code=200, json=lambda: {"token": "test-token"}),
            Mock(status_code=200),
        ]
        with patch("src.apps.container_image.api.registry_account_manager.requests.Session", return_value=session):
            self.assertEqual(_verify_registry_connection("docker.io", "http", "qa-user", "qa-pat"), (True, ""))
        first, token, retry = session.get.call_args_list
        self.assertEqual(first.args[0], "https://registry-1.docker.io/v2/")
        self.assertEqual(token.args[0], "https://auth.docker.io/token")
        self.assertEqual(token.kwargs["auth"], ("qa-user", "qa-pat"))
        self.assertEqual(retry.kwargs["headers"], {"Authorization": "Bearer test-token"})
        for call in (first, token, retry):
            self.assertEqual(call.kwargs["timeout"], REGISTRY_VERIFY_TIMEOUT)
            self.assertFalse(call.kwargs["allow_redirects"])

    def test_nonofficial_challenge_does_not_receive_credentials(self):
        session = Mock()
        session.get.return_value = Mock(status_code=401, headers={"WWW-Authenticate": 'Bearer realm="https://untrusted.example/token"'})
        with patch("src.apps.container_image.api.registry_account_manager.requests.Session", return_value=session):
            ok, _ = _verify_registry_connection("docker.io", "https", "qa-user", "qa-pat")
        self.assertFalse(ok)
        self.assertEqual(session.get.call_count, 1)

    def test_network_timeout_returns_failure(self):
        session = Mock()
        session.get.side_effect = requests.Timeout()
        with patch("src.apps.container_image.api.registry_account_manager.requests.Session", return_value=session):
            ok, msg = _verify_registry_connection("docker.io", "https", "qa-user", "qa-pat")
        self.assertFalse(ok)
        self.assertIn("超时", msg)
