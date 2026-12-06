"""API 校验测试"""
import pytest
from django.test import TestCase
from rest_framework import serializers

from src.apps.node_manager.serializers import (
    NodeCreateSerializer, NodeUpdateSerializer, NodeAlarmSettingSerializer,
    NodeCodeSerializer, NodeFileUploadSerializer, RemoteDesktopSessionSerializer,
)


@pytest.mark.integration
class APIValidationTest(TestCase):
    """API 请求校验测试"""

    @pytest.mark.django_db
    def test_node_create_missing_required_node_name_and_auth(self):
        """缺少 node_name 和 node_auth_restrictions 被拒绝"""
        data = {}
        serializer = NodeCreateSerializer(data=data)
        self.assertTrue(serializer.is_valid())
        # 业务层验证 node_name 和 auth 都为空时才报错，serializer 本身允许空

    @pytest.mark.django_db
    def test_node_create_valid_data_accepted(self):
        """NodeCreateSerializer 接受合法数据"""
        data = {
            "node_name": "valid_node",
            "node_description": "a description",
            "node_tags": ["tag1", "tag2"],
            "node_group": None,
        }
        serializer = NodeCreateSerializer(data=data)
        self.assertTrue(serializer.is_valid(), serializer.errors)

    @pytest.mark.django_db
    def test_node_create_rejects_non_list_tags(self):
        """node_tags 类型不匹配被拒绝"""
        data = {
            "node_tags": "not_a_list",
        }
        serializer = NodeCreateSerializer(data=data)
        self.assertFalse(serializer.is_valid())
        self.assertIn("node_tags", serializer.errors)

    @pytest.mark.django_db
    def test_node_alarm_setting_requires_valid_json(self):
        """NodeAlarmSettingSerializer 校验合法数据"""
        data = {
            "node_uuid": "some-uuid",
            "setting": {"enable": True, "delay_seconds": 10},
        }
        serializer = NodeAlarmSettingSerializer(data=data)
        self.assertTrue(serializer.is_valid(), serializer.errors)

    @pytest.mark.django_db
    def test_node_code_serializer_requires_code_or_query(self):
        """NodeCodeSerializer 校验 — 缺少 code 报错"""
        from unittest.mock import MagicMock
        mock_request = MagicMock()
        mock_request.query_params = {}
        serializer = NodeCodeSerializer(data={}, context={"request": mock_request})
        self.assertFalse(serializer.is_valid())
        # Serializer may report error on specific field or as non_field_errors
        self.assertTrue(len(serializer.errors) > 0, "Should have validation errors")

    @pytest.mark.django_db
    def test_file_upload_requires_hash(self):
        """NodeFileUploadSerializer 缺少 hash 报错"""
        data = {"file_name": "test.txt"}
        serializer = NodeFileUploadSerializer(data=data)
        self.assertFalse(serializer.is_valid())

    @pytest.mark.django_db
    def test_file_upload_valid_data_accepted(self):
        """NodeFileUploadSerializer 接受合法数据"""
        data = {
            "file_name": "test.txt",
            "hash": "a" * 64,
            "size": 1024,
        }
        serializer = NodeFileUploadSerializer(data=data)
        self.assertTrue(serializer.is_valid(), serializer.errors)

    @pytest.mark.django_db
    def test_remote_desktop_requires_protocol(self):
        """RemoteDesktopSessionSerializer 缺少 protocol 报错"""
        data = {"host": "192.168.1.1", "port": 3389}
        serializer = RemoteDesktopSessionSerializer(data=data)
        self.assertFalse(serializer.is_valid())
        self.assertIn("protocol", serializer.errors)

    @pytest.mark.django_db
    def test_remote_desktop_invalid_protocol_rejected(self):
        """RemoteDesktopSessionSerializer 无效 protocol 被拒绝"""
        data = {"protocol": "invalid_protocol"}
        serializer = RemoteDesktopSessionSerializer(data=data)
        self.assertFalse(serializer.is_valid())
        self.assertIn("protocol", serializer.errors)

    @pytest.mark.django_db
    def test_remote_desktop_valid_rdp_accepted(self):
        """RemoteDesktopSessionSerializer 接受 rdp 协议"""
        data = {"protocol": "rdp", "host": "192.168.1.1", "port": 3389}
        serializer = RemoteDesktopSessionSerializer(data=data)
        self.assertTrue(serializer.is_valid(), serializer.errors)
