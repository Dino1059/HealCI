"""WSGI entry point for a production server: `gunicorn healci.dashboard.wsgi:app`.

Run it with ONE worker process (threads are fine). Scan jobs and the KB cache live in this process's memory, so a second
worker would not see the first one's jobs."""
from ..config import load_config
from .app import create_app

app = create_app(load_config())
