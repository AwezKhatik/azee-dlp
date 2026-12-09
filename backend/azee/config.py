import os
import secrets
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AZEE_", env_file=".env", extra="ignore")
    environment: str = "development"
    database_url: str = "sqlite:///./.local/azee.db"
    state_dir: str = ".local"
    secret_key: str = ""
    admin_username: str = "admin"
    admin_password: str = ""
    oidc_issuer: str = ""
    oidc_audience: str = ""
    oidc_jwks_url: str = ""
    oidc_role_claim: str = "roles"
    frontend_dir: str = "frontend/dist"
    session_hours: int = 8
    max_upload_bytes: int = 5 * 1024 * 1024
    windows_agent_path: str = ".local/releases/Azee-DLP-Agent.exe"
    windows_agent_service_path: str = ".local/releases/Azee-DLP-Device-Service.exe"
    windows_agent_service_sha256: str = ""
    windows_agent_ocr_path: str = "outputs/azee-dlp-endpoint-ocr/Azee-DLP-Endpoint-EasyOCR.zip"
    windows_agent_ocr_sha256: str = ""
    agent_server_url: str = ""
    agent_ca_certificate: str = ""
    # Administrator deployment configuration only. Never accept a destination URL from an upload caller.
    managed_upload_targets: dict[str, str] = {}

    def prepare(self):
        path = Path(self.state_dir)
        path.mkdir(parents=True, exist_ok=True)
        if self.admin_password and len(self.admin_password) < 14:
            raise RuntimeError("Bootstrap administrator password must contain at least 14 characters")
        if self.environment == "production":
            if len(self.secret_key) < 40 or not self.database_url.startswith("postgresql"):
                raise RuntimeError("Production requires a strong AZEE_SECRET_KEY and PostgreSQL")
            if not self.admin_password and not self.oidc_issuer:
                raise RuntimeError("Configure enterprise identity or an explicit bootstrap password")
        if not self.secret_key:
            keyfile = path / "server-key"
            if not keyfile.exists():
                with keyfile.open("x", encoding="utf-8") as stream:
                    stream.write(secrets.token_urlsafe(48))
                os.chmod(keyfile, 0o600)
            self.secret_key = keyfile.read_text().strip()
        if not self.admin_password and self.environment == "development":
            passwordfile = path / "admin-password.txt"
            if not passwordfile.exists():
                with passwordfile.open("x", encoding="utf-8") as stream:
                    stream.write(secrets.token_urlsafe(24))
                os.chmod(passwordfile, 0o600)
            self.admin_password = passwordfile.read_text().strip()
        return self
