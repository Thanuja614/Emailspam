"""Server-rendered Jinja2 web presentation package."""

from app.web.pages import router as web_router

__all__ = ["web_router"]
