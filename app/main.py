"""
Main FastAPI application for the AI Honeypot System
"""
import asyncio
from contextlib import asynccontextmanager
from typing import List

from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from . import agents, honeypots, network_monitor
from .config import get_settings
from .logging_config import setup_logging, get_logger
from .models import (
    get_db,
    AttackLogResponse,
    ThreatPatternResponse,
    SystemMetricsResponse,
    AlertResponse,
    create_tables
)

# Setup logging
setup_logging()
logger = get_logger(__name__)
settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager"""
    logger.info("Starting AI Honeypot System")

    # Create database tables
    create_tables()
    logger.info("Database tables created")

    # Start honeypot services
    honeypot_tasks = []
    if settings.ssh_port:
        honeypot_tasks.append(asyncio.create_task(honeypots.start_ssh_honeypot()))
    if settings.http_port:
        honeypot_tasks.append(asyncio.create_task(honeypots.start_http_honeypot()))
    if settings.ftp_port:
        honeypot_tasks.append(asyncio.create_task(honeypots.start_ftp_honeypot()))

    # Start network monitoring
    network_task = asyncio.create_task(network_monitor.start_monitoring())

    # Start AI agents
    agent_task = asyncio.create_task(agents.start_agents())

    logger.info("All services started")

    yield

    # Shutdown
    logger.info("Shutting down AI Honeypot System")

    # Cancel all tasks
    for task in honeypot_tasks + [network_task, agent_task]:
        task.cancel()

    # Wait for tasks to complete
    await asyncio.gather(*honeypot_tasks, network_task, agent_task, return_exceptions=True)
    logger.info("All services stopped")


# Create FastAPI app
app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="AI-powered honeypot system for cybersecurity threat detection",
    lifespan=lifespan
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_hosts,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "message": "AI Honeypot System API",
        "version": settings.app_version,
        "status": "running"
    }


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy"}


@app.get("/api/v1/attack-logs", response_model=List[AttackLogResponse])
async def get_attack_logs(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    """Get attack logs with pagination"""
    from .models import AttackLog

    logs = db.query(AttackLog).offset(skip).limit(limit).all()
    return [
        AttackLogResponse(
            id=log.id,
            timestamp=log.timestamp,
            source_ip=log.source_ip,
            source_port=log.source_port,
            destination_ip=log.destination_ip,
            destination_port=log.destination_port,
            service=log.service,
            attack_type=log.attack_type,
            threat_level=log.threat_level,
            payload=log.payload,
            response=log.response,
            user_agent=log.user_agent,
            country=log.country,
            metadata=log.metadata,
            ai_analysis=log.ai_analysis
        ) for log in logs
    ]


@app.get("/api/v1/threat-patterns", response_model=List[ThreatPatternResponse])
async def get_threat_patterns(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    """Get learned threat patterns"""
    from .models import ThreatPattern

    patterns = db.query(ThreatPattern).offset(skip).limit(limit).all()
    return [
        ThreatPatternResponse(
            id=pattern.id,
            pattern_type=pattern.pattern_type,
            pattern_data=pattern.pattern_data,
            confidence_score=pattern.confidence_score,
            first_seen=pattern.first_seen,
            last_seen=pattern.last_seen,
            occurrence_count=pattern.occurrence_count,
            is_active=bool(pattern.is_active)
        ) for pattern in patterns
    ]


@app.get("/api/v1/system-metrics", response_model=List[SystemMetricsResponse])
async def get_system_metrics(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    """Get system performance metrics"""
    from .models import SystemMetrics

    metrics = db.query(SystemMetrics).offset(skip).limit(limit).all()
    return [
        SystemMetricsResponse(
            id=metric.id,
            timestamp=metric.timestamp,
            cpu_usage=metric.cpu_usage,
            memory_usage=metric.memory_usage,
            network_packets=metric.network_packets,
            active_connections=metric.active_connections,
            honeypot_uptime=metric.honeypot_uptime,
            alerts_generated=metric.alerts_generated
        ) for metric in metrics
    ]


@app.get("/api/v1/alerts", response_model=List[AlertResponse])
async def get_alerts(
    status: str = "active",
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    """Get alerts"""
    from .models import Alert

    alerts = db.query(Alert).filter(Alert.status == status).offset(skip).limit(limit).all()
    return [
        AlertResponse(
            id=alert.id,
            timestamp=alert.timestamp,
            title=alert.title,
            description=alert.description,
            severity=alert.severity,
            source=alert.source,
            attack_log_ids=alert.attack_log_ids,
            metadata=alert.metadata,
            status=alert.status,
            acknowledged=alert.acknowledged,
            resolved_at=alert.resolved_at
        ) for alert in alerts
    ]


@app.post("/api/v1/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: str,
    db: Session = Depends(get_db)
):
    """Acknowledge an alert"""
    from .models import Alert

    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert.acknowledged = True
    db.commit()

    return {"message": "Alert acknowledged"}


@app.get("/api/v1/dashboard/stats")
async def get_dashboard_stats(db: Session = Depends(get_db)):
    """Get dashboard statistics"""
    from .models import AttackLog, ThreatPattern, Alert, SystemMetrics
    from sqlalchemy import func

    # Get attack statistics
    attack_stats = db.query(
        func.count(AttackLog.id).label('total_attacks'),
        func.count(func.distinct(AttackLog.source_ip)).label('unique_attackers'),
        func.avg(func.case([(AttackLog.threat_level == 'critical', 1)], else_=0)).label('critical_rate')
    ).first()

    # Get recent alerts
    recent_alerts = db.query(Alert).order_by(Alert.timestamp.desc()).limit(5).all()

    # Get system status
    latest_metrics = db.query(SystemMetrics).order_by(SystemMetrics.timestamp.desc()).first()

    return {
        "attack_stats": {
            "total_attacks": attack_stats.total_attacks,
            "unique_attackers": attack_stats.unique_attackers,
            "critical_rate": float(attack_stats.critical_rate or 0)
        },
        "recent_alerts": [
            {
                "id": alert.id,
                "title": alert.title,
                "severity": alert.severity,
                "timestamp": alert.timestamp
            } for alert in recent_alerts
        ],
        "system_status": {
            "cpu_usage": latest_metrics.cpu_usage if latest_metrics else 0,
            "memory_usage": latest_metrics.memory_usage if latest_metrics else 0,
            "active_connections": latest_metrics.active_connections if latest_metrics else 0,
            "honeypot_uptime": latest_metrics.honeypot_uptime if latest_metrics else 0
        } if latest_metrics else None
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug,
        workers=settings.workers
    )
