"""Entry point for uvicorn: `uvicorn taskapi.asgi:app`."""

from .main import create_app

app = create_app()
