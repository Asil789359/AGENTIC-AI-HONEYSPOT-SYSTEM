"""
Data models for the AI Honeypot System
"""
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Any
from uuid import uuid4

from pydantic import BaseModel, Field
from sqlalchemy import Column, DateTime, Integer, String, Text, Float, JSON, create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

from .config import get_settings

Base = declarative_base()
settings = get_settings()


class ThreatLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AttackType(str, Enum):
    SSH_BRUTEFORCE = "ssh_bruteforce"
    HTTP_INJECTION = "http_injection"
    FTP_ANONYMOUS = "ftp_anonymous"
    PORT_SCAN = "port_scan"
    MALWARE_DOWNLOAD = "malware_download"
    UNKNOWN = "unknown"


class HoneypotService(str, Enum):
    SSH = "ssh"
    HTTP = "http"
    FTP = "ftp"
    TELNET = "telnet"


# SQLAlchemy Models
class AttackLog(Base):
    """Database model for storing attack logs"""
    __tablename__ = "attack_logs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    source_ip = Column(String(45), index=True)  # IPv6 support
    source_port = Column(Integer)
    destination_ip = Column(String(45))
    destination_port = Column(Integer)
    service = Column(String(20))
    attack_type = Column(String(50))
    threat_level = Column(String(20))
    payload = Column(Text, nullable=True)
    response = Column(Text, nullable=True)
    user_agent = Column(String(500), nullable=True)
    country = Column(String(100), nullable=True)
    metadata = Column(JSON, nullable=True)
    ai_analysis = Column(JSON, nullable=True)


class ThreatPattern(Base):
    """Database model for storing learned threat patterns"""
    __tablename__ = "threat_patterns"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    pattern_type = Column(String(50), index=True)
    pattern_data = Column(JSON)
    confidence_score = Column(Float)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    occurrence_count = Column(Integer, default=1)
    is_active = Column(Integer, default=1)


class SystemMetrics(Base):
    """Database model for storing system performance metrics"""
    __tablename__ = "system_metrics"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    cpu_usage = Column(Float)
    memory_usage = Column(Float)
    network_packets = Column(Integer)
    active_connections = Column(Integer)
    honeypot_uptime = Column(Float)
    alerts_generated = Column(Integer)


# Pydantic Models for API
class AttackLogCreate(BaseModel):
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int
    service: HoneypotService
    attack_type: AttackType
    threat_level: ThreatLevel
    payload: Optional[str] = None
    response: Optional[str] = None
    user_agent: Optional[str] = None
    country: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None


class AttackLogResponse(AttackLogCreate):
    id: str
    timestamp: datetime
    ai_analysis: Optional[Dict[str, Any]] = None


class ThreatPatternCreate(BaseModel):
    pattern_type: str
    pattern_data: Dict[str, Any]
    confidence_score: float


class ThreatPatternResponse(ThreatPatternCreate):
    id: str
    first_seen: datetime
    last_seen: datetime
    occurrence_count: int
    is_active: bool


class SystemMetricsCreate(BaseModel):
    cpu_usage: float
    memory_usage: float
    network_packets: int
    active_connections: int
    honeypot_uptime: float
    alerts_generated: int


class SystemMetricsResponse(SystemMetricsCreate):
    id: str
    timestamp: datetime


class PacketAnalysis(BaseModel):
    """Model for packet analysis results"""
    packet_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    source_ip: str
    destination_ip: str
    protocol: str
    length: int
    flags: Optional[List[str]] = None
    payload_hash: Optional[str] = None
    anomaly_score: float = 0.0
    features: Dict[str, Any] = Field(default_factory=dict)
    is_malicious: bool = False
    threat_level: ThreatLevel = ThreatLevel.LOW


class AIThreatAnalysis(BaseModel):
    """Model for AI threat analysis results"""
    analysis_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    attack_log_id: str
    model_version: str
    confidence_score: float
    predicted_threat_level: ThreatLevel
    attack_vector: str
    recommended_actions: List[str]
    explanation: str
    feature_importance: Dict[str, float] = Field(default_factory=dict)


class AlertCreate(BaseModel):
    """Model for creating alerts"""
    title: str
    description: str
    severity: ThreatLevel
    source: str
    attack_log_ids: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class AlertResponse(AlertCreate):
    id: str
    timestamp: datetime
    status: str = "active"
    acknowledged: bool = False
    resolved_at: Optional[datetime] = None


# Database setup
engine = create_engine(
    settings.database_url,
    connect_args={"check_same_thread": False} if "sqlite" in settings.database_url else {}
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def create_tables():
    """Create all database tables"""
    Base.metadata.create_all(bind=engine)


def get_db():
    """Get database session"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Initialize database on import
if __name__ != "__main__":
    create_tables()
