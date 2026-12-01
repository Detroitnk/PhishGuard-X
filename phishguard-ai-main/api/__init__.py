"""Starlette/Uvicorn ASGI REST API package for PhishGuard X."""

from .app import create_app

__all__ = ["create_app"]
