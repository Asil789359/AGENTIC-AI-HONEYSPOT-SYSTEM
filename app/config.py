"""
Configuration management for the AI Honeypot System
"""
import os
from pathlib import Path
from typing import List, Optional

from pydantic import BaseSettings, Field


class Settings(BaseSettings):
    """Application settings loaded from environment variables"""

    # Application settings
    app_name: str = Field(default="AI Honeypot System", env="APP_NAME")
    app_version: str = Field(default="1.0.0", env="APP_VERSION")
    debug: bool = Field(default=False, env="DEBUG")

    # Server settings
    host: str = Field(default="0.0.0.0", env="HOST")
    port: int = Field(default=8000, env="PORT")
    workers: int = Field(default=1, env="WORKERS")

    # Logging settings
    log_level: str = Field(default="INFO", env="LOG_LEVEL")
    log_file: str = Field(default="logs/honeypot.log", env="LOG_FILE")

    # Honeypot settings
    honeypot_interfaces: List[str] = Field(
        default=["eth0"], env="HONEYPOT_INTERFACES"
    )
    ssh_port: int = Field(default=2222, env="SSH_PORT")
    http_port: int = Field(default=8080, env="HTTP_PORT")
    ftp_port: int = Field(default=2121, env="FTP_PORT")

    # AI Agent settings
    threat_detection_model_path: str = Field(
        default="models/threat_detector.pkl", env="THREAT_MODEL_PATH"
    )
    anomaly_threshold: float = Field(default=0.8, env="ANOMALY_THRESHOLD")
    learning_rate: float = Field(default=0.001, env="LEARNING_RATE")

    # Database settings
    database_url: str = Field(
        default="sqlite:///./honeypot.db", env="DATABASE_URL"
    )

    # Security settings
    secret_key: str = Field(
        default="your-secret-key-change-in-production",
        env="SECRET_KEY"
    )
    allowed_hosts: List[str] = Field(
        default=["localhost", "127.0.0.1"], env="ALLOWED_HOSTS"
    )

    # Alert settings
    alert_email: Optional[str] = Field(default=None, env="ALERT_EMAIL")
    smtp_server: Optional[str] = Field(default=None, env="SMTP_SERVER")
    smtp_port: int = Field(default=587, env="SMTP_PORT")
    smtp_username: Optional[str] = Field(default=None, env="SMTP_USERNAME")
    smtp_password: Optional[str] = Field(default=None, env="SMTP_PASSWORD")

    # Network monitoring settings
    capture_interface: str = Field(default="eth0", env="CAPTURE_INTERFACE")
    packet_buffer_size: int = Field(default=65536, env="PACKET_BUFFER_SIZE")
    max_packets_per_second: int = Field(default=1000, env="MAX_PACKETS_PER_SEC")

    class Config:
        env_file = ".env"
        case_sensitive = False


# Global settings instance
settings = None


def get_settings() -> Settings:
    """Get the global settings instance"""
    global settings
    if settings is None:
        settings = Settings()
    return settings


def create_directories():
    """Create necessary directories for the application"""
    dirs = [
        "logs",
        "models",
        "data",
        "reports",
        Path(settings.log_file).parent if settings else "logs",
        Path(settings.threat_detection_model_path).parent if settings else "models",
    ]

    for dir_path in dirs:
        Path(dir_path).mkdir(parents=True, exist_ok=True)


# Initialize directories on import
if __name__ != "__main__":
    settings = get_settings()
    create_directories()
