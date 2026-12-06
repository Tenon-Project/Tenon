from __future__ import annotations

import uuid
from types import SimpleNamespace

from django.test import TestCase
from unittest.mock import patch

from src.apps.container_image.models import ContainerImage
from src.apps.node_manager.services.docker_registry_auth import prepare_container_create_payload


class DockerRegistryAuthPayloadTests(TestCase):
    def setUp(self):
        from src.apps.permission_manager.services import PermissionSeedService
        from src.apps.user_manager.models import User
        from src.tests.security.fixtures import make_user_super_admin
        import hashlib

        PermissionSeedService().sync_tables(apply_default_groups=True)
        self.admin_user, _ = User.objects.update_or_create(
            id=1,
            defaults={
                'userName': 'admin',
                'realName': 'Administrator',
                'email': 'admin@test.com',
                'password': hashlib.md5('Admin@123456'.encode()).hexdigest(),
                'passwordSalt': 'testsalt_admin',
                'disable': False,
                'isNewUser': False,
            }
        )
        make_user_super_admin(self.admin_user)

    def _create_ready_image(self) -> ContainerImage:
        return ContainerImage.objects.create(
            name='backend-nginx',
            repository='library/nginx',
            tag='latest',
            architecture='x86_64',
            source_type='manual',
            status='ready',
            object_prefix=f'container-images/{uuid.uuid4()}/',
            creator=self.admin_user,
        )

    def test_prepare_container_create_payload_issues_registry_auth_and_strips_client_auth(self):
        image = self._create_ready_image()
        with patch(
            'src.apps.node_manager.services.docker_registry_auth.issue_pull_session_for_image',
            return_value=(SimpleNamespace(username='server-user'), 'server-secret'),
        ):
            payload = prepare_container_create_payload(
                {
                    'image': 'registry.local/library/nginx:latest',
                    'pull_missing': True,
                    'registry_image_id': str(image.id),
                    'registry_auth': {
                        'username': 'client-user',
                        'password': 'client-secret',
                        'registry': 'client.registry',
                    },
                },
                creator=self.admin_user,
            )

        self.assertNotIn('registry_image_id', payload)
        self.assertEqual(
            payload['registry_auth'],
            {
                'username': 'server-user',
                'password': 'server-secret',
                'registry': 'localhost:5000',
            },
        )

    def test_prepare_container_create_payload_ignores_client_auth_without_internal_image(self):
        payload = prepare_container_create_payload(
            {
                'image': 'nginx:latest',
                'pull_missing': True,
                'registry_auth': {
                    'username': 'client-user',
                    'password': 'client-secret',
                    'registry': 'client.registry',
                },
            },
            creator=self.admin_user,
        )

        self.assertNotIn('registry_auth', payload)
        self.assertNotIn('registry_image_id', payload)
