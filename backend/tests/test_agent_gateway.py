from pathlib import Path
from fastapi.testclient import TestClient
from azee.agent_gateway import create_agent_app
from azee.config import Settings


def test_agent_gateway_excludes_management(tmp_path):
    app=create_agent_app(Settings(database_url='sqlite:///'+str(tmp_path/'gateway.db'),state_dir=str(tmp_path/'state'),secret_key='synthetic-agent-gateway-key-'*4,admin_password='synthetic-gateway-password',frontend_dir=str(tmp_path/'missing')))
    try:
        with TestClient(app) as client:
            assert client.get('/api/health').status_code==200
            assert client.get('/').status_code==404
            assert client.get('/docs').status_code==404
            assert client.post('/api/auth/login',json={}).status_code==404
            assert client.get('/api/policies').status_code==404
            assert client.get('/api/agent/policies').status_code==401
            assert client.post('/api/agent/enroll',json={}).status_code==422
    finally:app.state.engine.dispose()
