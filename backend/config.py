"""
ForensiX - Application Configuration
Central configuration using Pydantic Settings
"""
from pydantic_settings import BaseSettings
from typing import List
import os


class Settings(BaseSettings):
    # Application
    APP_NAME: str = "ForensiX"
    APP_VERSION: str = "1.0.0"
    APP_DESCRIPTION: str = "Digital Forensics Platform - File Recovery & Advanced Analysis"
    DEBUG: bool = True
    
    # API
    API_V1_STR: str = "/api/v1"
    
    # Security
    SECRET_KEY: str = "forensix-super-secret-key-change-in-production-2024"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440  # 24 hours
    REFRESH_TOKEN_EXPIRE_DAYS: int = 30
    
    # Database
    DATABASE_URL: str = "sqlite:///./forensix.db"
    
    # CORS
    ALLOWED_ORIGINS: List[str] = [
        "http://localhost:3000",
        "http://localhost:5173",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:5173",
    ]
    
    # File Upload
    UPLOAD_DIR: str = "./uploads"
    MAX_FILE_SIZE: int = 10 * 1024 * 1024 * 1024  # 10GB
    ALLOWED_DISK_IMAGE_EXTENSIONS: List[str] = [".dd", ".img", ".iso", ".raw", ".bin", ".e01"]
    ALLOWED_PCAP_EXTENSIONS: List[str] = [".pcap", ".pcapng", ".cap"]
    ALLOWED_MEMORY_EXTENSIONS: List[str] = [".mem", ".raw", ".dmp", ".vmem"]
    
    # Forensic Tools
    EXIFTOOL_PATH: str = "exiftool"
    VOLATILITY_PATH: str = "vol"
    YARA_RULES_DIR: str = "./yara_rules"
    
    # Report Generation
    REPORTS_DIR: str = "./reports"
    
    # Pagination
    DEFAULT_PAGE_SIZE: int = 20
    MAX_PAGE_SIZE: int = 100
    
    # WebSocket
    WS_HEARTBEAT_INTERVAL: int = 30
    
    # Background Tasks
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/0"
    
    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FILE: str = "./logs/forensix.log"
    
    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()

# Ensure required directories exist
os.makedirs(settings.UPLOAD_DIR, exist_ok=True)
os.makedirs(os.path.join(settings.UPLOAD_DIR, "disk_images"), exist_ok=True)
os.makedirs(os.path.join(settings.UPLOAD_DIR, "memory_dumps"), exist_ok=True)
os.makedirs(os.path.join(settings.UPLOAD_DIR, "pcap_files"), exist_ok=True)
os.makedirs(os.path.join(settings.UPLOAD_DIR, "evidence"), exist_ok=True)
os.makedirs(settings.REPORTS_DIR, exist_ok=True)
os.makedirs(os.path.dirname(settings.LOG_FILE), exist_ok=True)
os.makedirs(settings.YARA_RULES_DIR, exist_ok=True)
