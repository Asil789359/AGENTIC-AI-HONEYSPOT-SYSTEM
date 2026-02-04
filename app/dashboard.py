"""
Dashboard API
Provides monitoring and dashboard functionality
"""
import asyncio
from typing import Dict, Any, List
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..models import get_db, AttackLog, ThreatPattern, Alert, SystemMetrics, PacketAnalysis
from ..network_monitor import network_monitor
from ..agents import threat_agent, response_agent, learning_agent
from ..alert_system import alert_system
from ..logging_config import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])


@router.get("/stats")
async def get_dashboard_stats(db: Session = Depends(get_db)):
    """Get comprehensive dashboard statistics"""
    try:
        # Time range for recent data
        last_24h = datetime.utcnow() - timedelta(hours=24)
        last_1h = datetime.utcnow() - timedelta(hours=1)

        # Attack statistics
        attack_stats = db.query(
            db.func.count(AttackLog.id).label('total_attacks'),
            db.func.count(db.func.distinct(AttackLog.source_ip)).label('unique_attackers'),
            db.func.count(db.func.case([(AttackLog.threat_level == 'critical', 1)])).label('critical_attacks'),
            db.func.count(db.func.case([(AttackLog.threat_level == 'high', 1)])).label('high_attacks'),
            db.func.count(db.func.case([(AttackLog.threat_level == 'medium', 1)])).label('medium_attacks'),
            db.func.count(db.func.case([(AttackLog.threat_level == 'low', 1)])).label('low_attacks')
        ).filter(AttackLog.timestamp >= last_24h).first()

        # Recent attacks (last hour)
        recent_attacks = db.query(AttackLog).filter(
            AttackLog.timestamp >= last_1h
        ).count()

        # Service breakdown
        service_stats = db.query(
            AttackLog.service,
            db.func.count(AttackLog.id).label('count')
        ).filter(AttackLog.timestamp >= last_24h).group_by(AttackLog.service).all()

        # Top attacking IPs
        top_attackers = db.query(
            AttackLog.source_ip,
            db.func.count(AttackLog.id).label('attack_count')
        ).filter(AttackLog.timestamp >= last_24h).group_by(AttackLog.source_ip).order_by(
            db.desc('attack_count')
        ).limit(10).all()

        # Alert statistics
        alert_stats = await alert_system.get_alert_stats()

        # Network monitoring stats
        network_stats = network_monitor.get_stats()

        # AI Agent status
        agent_status = {
            'threat_agent': {
                'initialized': threat_agent.is_initialized if threat_agent else False,
                'running': threat_agent.is_running if threat_agent else False
            },
            'response_agent': {
                'initialized': response_agent.is_initialized if response_agent else False,
                'running': response_agent.is_running if response_agent else False
            },
            'learning_agent': {
                'initialized': learning_agent.is_initialized if learning_agent else False,
                'running': learning_agent.is_running if learning_agent else False
            }
        }

        # System metrics (latest)
        latest_metrics = db.query(SystemMetrics).order_by(
            SystemMetrics.timestamp.desc()
        ).first()

        return {
            'attack_stats': {
                'total_24h': attack_stats.total_attacks,
                'unique_attackers_24h': attack_stats.unique_attackers,
                'recent_1h': recent_attacks,
                'severity_breakdown': {
                    'critical': attack_stats.critical_attacks,
                    'high': attack_stats.high_attacks,
                    'medium': attack_stats.medium_attacks,
                    'low': attack_stats.low_attacks
                }
            },
            'service_breakdown': dict(service_stats),
            'top_attackers': [{'ip': ip, 'count': count} for ip, count in top_attackers],
            'alert_stats': alert_stats,
            'network_stats': network_stats,
            'agent_status': agent_status,
            'system_health': {
                'cpu_usage': latest_metrics.cpu_usage if latest_metrics else 0,
                'memory_usage': latest_metrics.memory_usage if latest_metrics else 0,
                'honeypot_uptime': latest_metrics.honeypot_uptime if latest_metrics else 0,
                'last_updated': latest_metrics.timestamp if latest_metrics else None
            },
            'timestamp': datetime.utcnow()
        }

    except Exception as e:
        logger.error(f"Error getting dashboard stats: {e}")
        raise HTTPException(status_code=500, detail="Failed to get dashboard statistics")


@router.get("/attacks/timeline")
async def get_attack_timeline(hours: int = 24, db: Session = Depends(get_db)):
    """Get attack timeline data"""
    try:
        start_time = datetime.utcnow() - timedelta(hours=hours)

        # Group attacks by hour
        timeline_data = db.query(
            db.func.strftime('%Y-%m-%d %H:00:00', AttackLog.timestamp).label('hour'),
            db.func.count(AttackLog.id).label('count'),
            AttackLog.threat_level
        ).filter(AttackLog.timestamp >= start_time).group_by(
            'hour', AttackLog.threat_level
        ).order_by('hour').all()

        # Organize by hour
        timeline = {}
        for hour, count, threat_level in timeline_data:
            if hour not in timeline:
                timeline[hour] = {'total': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0}

            timeline[hour]['total'] += count
            timeline[hour][threat_level] += count

        return {
            'timeline': timeline,
            'hours': hours,
            'timestamp': datetime.utcnow()
        }

    except Exception as e:
        logger.error(f"Error getting attack timeline: {e}")
        raise HTTPException(status_code=500, detail="Failed to get attack timeline")


@router.get("/attacks/geography")
async def get_attack_geography(db: Session = Depends(get_db)):
    """Get attack geography data (simplified - would need IP geolocation service)"""
    try:
        # This is a simplified version. In production, you'd use a geolocation service
        # to map IPs to countries/cities

        geo_data = db.query(
            AttackLog.source_ip,
            db.func.count(AttackLog.id).label('count')
        ).filter(AttackLog.timestamp >= datetime.utcnow() - timedelta(hours=24)).group_by(
            AttackLog.source_ip
        ).order_by(db.desc('count')).limit(50).all()

        # Mock geography data (replace with real geolocation)
        geography = []
        for ip, count in geo_data:
            # This would be replaced with actual geolocation lookup
            geography.append({
                'ip': ip,
                'count': count,
                'country': 'Unknown',  # Would be looked up
                'city': 'Unknown'      # Would be looked up
            })

        return {
            'geography': geography,
            'timestamp': datetime.utcnow()
        }

    except Exception as e:
        logger.error(f"Error getting attack geography: {e}")
        raise HTTPException(status_code=500, detail="Failed to get attack geography")


@router.get("/ai/insights")
async def get_ai_insights():
    """Get AI agent insights and performance metrics"""
    try:
        insights = {}

        # Threat agent insights
        if threat_agent and threat_agent.is_initialized:
            threat_insights = await threat_agent.get_insights()
            insights['threat_detection'] = threat_insights

        # Learning agent insights
        if learning_agent and learning_agent.is_initialized:
            learning_stats = await learning_agent.get_learning_stats()
            insights['learning'] = learning_stats

        # Response agent insights
        if response_agent and response_agent.is_initialized:
            response_stats = await response_agent.get_response_stats()
            insights['response'] = response_stats

        return {
            'insights': insights,
            'timestamp': datetime.utcnow()
        }

    except Exception as e:
        logger.error(f"Error getting AI insights: {e}")
        raise HTTPException(status_code=500, detail="Failed to get AI insights")


@router.get("/network/analysis")
async def get_network_analysis(hours: int = 1):
    """Get network traffic analysis"""
    try:
        # Get packet analysis data
        packet_data = await network_monitor.export_capture_data(hours)

        # Analyze patterns
        analysis = {
            'total_packets': len(packet_data),
            'malicious_packets': sum(1 for p in packet_data if p.get('is_malicious', False)),
            'protocols': {},
            'top_sources': {},
            'anomaly_trends': []
        }

        # Protocol breakdown
        for packet in packet_data:
            protocol = packet.get('protocol', 'unknown')
            analysis['protocols'][protocol] = analysis['protocols'].get(protocol, 0) + 1

        # Top source IPs
        for packet in packet_data:
            source = packet.get('source_ip', 'unknown')
            analysis['top_sources'][source] = analysis['top_sources'].get(source, 0) + 1

        # Sort and limit results
        analysis['top_sources'] = dict(sorted(
            analysis['top_sources'].items(),
            key=lambda x: x[1],
            reverse=True
        )[:10])

        return {
            'analysis': analysis,
            'time_range_hours': hours,
            'timestamp': datetime.utcnow()
        }

    except Exception as e:
        logger.error(f"Error getting network analysis: {e}")
        raise HTTPException(status_code=500, detail="Failed to get network analysis")


@router.get("/threats/patterns")
async def get_threat_patterns(db: Session = Depends(get_db)):
    """Get learned threat patterns"""
    try:
        patterns = db.query(ThreatPattern).filter(
            ThreatPattern.is_active == True
        ).order_by(ThreatPattern.confidence_score.desc()).limit(20).all()

        return {
            'patterns': [{
                'id': p.id,
                'type': p.pattern_type,
                'confidence': p.confidence_score,
                'occurrences': p.occurrence_count,
                'first_seen': p.first_seen,
                'last_seen': p.last_seen,
                'data': p.pattern_data
            } for p in patterns],
            'timestamp': datetime.utcnow()
        }

    except Exception as e:
        logger.error(f"Error getting threat patterns: {e}")
        raise HTTPException(status_code=500, detail="Failed to get threat patterns")


@router.get("/system/health")
async def get_system_health():
    """Get system health status"""
    try:
        health_status = {
            'overall_status': 'healthy',
            'components': {},
            'issues': [],
            'timestamp': datetime.utcnow()
        }

        # Check honeypot services
        health_status['components']['ssh_honeypot'] = {
            'status': 'running',  # Would check actual status
            'uptime': '24h'       # Would calculate actual uptime
        }

        health_status['components']['http_honeypot'] = {
            'status': 'running',
            'uptime': '24h'
        }

        health_status['components']['ftp_honeypot'] = {
            'status': 'running',
            'uptime': '24h'
        }

        # Check AI agents
        health_status['components']['threat_agent'] = {
            'status': 'running' if (threat_agent and threat_agent.is_running) else 'stopped',
            'initialized': threat_agent.is_initialized if threat_agent else False
        }

        health_status['components']['response_agent'] = {
            'status': 'running' if (response_agent and response_agent.is_running) else 'stopped',
            'initialized': response_agent.is_initialized if response_agent else False
        }

        health_status['components']['learning_agent'] = {
            'status': 'running' if (learning_agent and learning_agent.is_running) else 'stopped',
            'initialized': learning_agent.is_initialized if learning_agent else False
        }

        # Check network monitoring
        network_stats = network_monitor.get_stats()
        health_status['components']['network_monitor'] = {
            'status': 'running' if network_stats.get('start_time') else 'stopped',
            'packets_processed': network_stats.get('packets_processed', 0)
        }

        # Determine overall status
        component_statuses = [comp['status'] for comp in health_status['components'].values()]
        if 'stopped' in component_statuses:
            health_status['overall_status'] = 'degraded'
        if all(status == 'running' for status in component_statuses):
            health_status['overall_status'] = 'healthy'

        return health_status

    except Exception as e:
        logger.error(f"Error getting system health: {e}")
        raise HTTPException(status_code=500, detail="Failed to get system health")


# Include router in main app
def include_dashboard_routes(app):
    """Include dashboard routes in the main FastAPI app"""
    app.include_router(router)
