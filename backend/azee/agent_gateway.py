"""Agent-only HTTPS surface. Management APIs stay on the local dashboard."""
from fastapi.responses import JSONResponse
from .main import create_app


def create_agent_app(settings=None):
    app=create_app(settings)
    @app.middleware('http')
    async def agent_routes_only(request,call_next):
        if request.url.path!='/api/health' and not request.url.path.startswith('/api/agent/'):
            return JSONResponse({'detail':'Not found'},status_code=404,headers={'Cache-Control':'no-store'})
        return await call_next(request)
    return app
