import os
from dataclasses import dataclass

@dataclass(frozen=True)
class Settings:
    app_name: str = os.getenv('APP_NAME', 'WebVuln Hunter')
    secret_key: str = os.getenv('SECRET_KEY', '')
    database_url: str = os.getenv('DATABASE_URL', 'sqlite:///./webvuln_hunter.db')
    admin_username: str = os.getenv('ADMIN_USERNAME', 'admin')
    admin_password: str = os.getenv('ADMIN_PASSWORD', '')
    allow_remote_targets: bool = os.getenv('ALLOW_REMOTE_TARGETS', 'false').lower() == 'true'
    session_https_only: bool = os.getenv('SESSION_HTTPS_ONLY', 'false').lower() == 'true'
    request_timeout: float = float(os.getenv('REQUEST_TIMEOUT_SECONDS', '8'))
    max_pages: int = int(os.getenv('MAX_PAGES_PER_ASSESSMENT', '20'))

settings = Settings()
