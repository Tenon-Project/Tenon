"""只连接显式启动的本机隔离 PostgreSQL 验收库。"""
import os
if os.environ.get('AGENT_ISOLATED_POSTGRES')!='1':
    raise RuntimeError('此配置仅用于隔离 PostgreSQL 验收')
from src.apps.agent.tests.browser_settings import *

_port=int(os.environ['AGENT_TEST_POSTGRES_PORT'])
if not 20000<=_port<=65535: raise RuntimeError('隔离数据库端口无效')
DATABASES={'default':{'ENGINE':'django.db.backends.postgresql','HOST':'127.0.0.1','PORT':str(_port),'NAME':'agent_acceptance','USER':'agent_test','PASSWORD':'agent-lifecycle-isolated','TEST':{'NAME':'test_agent_acceptance'}}}
