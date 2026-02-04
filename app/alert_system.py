"""
Alert System
Manages alerts and notifications for the AI Honeypot System
"""
import asyncio
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Dict, Any, List, Optional
from datetime import datetime
import json

from ..config import get_settings
from ..logging_config import get_logger
from ..models import SessionLocal, Alert, AlertResponse

logger = get_logger(__name__)
settings = get_settings()


class AlertSystem:
    """Alert management and notification system"""

    def __init__(self):
        self.alert_queue = asyncio.Queue()
        self.is_running = False
        self.notification_channels = {
            'email': self._send_email_alert,
            'log': self._log_alert,
            'webhook': self._send_webhook_alert
        }

    async def start(self):
        """Start the alert system"""
        self.is_running = True
        logger.info("Alert system started")

        # Start alert processing
        asyncio.create_task(self._process_alert_queue())

    async def stop(self):
        """Stop the alert system"""
        self.is_running = False
        logger.info("Alert system stopped")

    async def create_alert(self, alert_data: Dict[str, Any]) -> str:
        """Create a new alert"""
        try:
            db = SessionLocal()

            # Create alert record
            alert = Alert(
                title=alert_data['title'],
                description=alert_data['description'],
                severity=alert_data['severity'],
                source=alert_data['source'],
                attack_log_ids=alert_data.get('attack_log_ids', []),
                metadata=alert_data.get('metadata', {})
            )

            db.add(alert)
            db.commit()
            db.refresh(alert)
            db.close()

            # Queue alert for processing
            await self.alert_queue.put({
                'alert_id': str(alert.id),
                'alert_data': alert_data
            })

            logger.warning(f"Alert created: {alert.title} (severity: {alert.severity})")

            return str(alert.id)

        except Exception as e:
            logger.error(f"Error creating alert: {e}")
            raise

    async def _process_alert_queue(self):
        """Process alerts from the queue"""
        while self.is_running:
            try:
                alert_request = await self.alert_queue.get()

                # Send notifications
                await self._send_notifications(alert_request['alert_data'])

                self.alert_queue.task_done()

            except Exception as e:
                logger.error(f"Error processing alert queue: {e}")
                await asyncio.sleep(1)

    async def _send_notifications(self, alert_data: Dict[str, Any]):
        """Send alert notifications through configured channels"""
        try:
            # Always log alerts
            await self.notification_channels['log'](alert_data)

            # Send email if configured
            if settings.alert_email and all([
                settings.smtp_server,
                settings.smtp_username,
                settings.smtp_password
            ]):
                await self.notification_channels['email'](alert_data)

            # Additional notification channels can be added here
            # e.g., Slack, Telegram, etc.

        except Exception as e:
            logger.error(f"Error sending notifications: {e}")

    async def _send_email_alert(self, alert_data: Dict[str, Any]):
        """Send alert via email"""
        try:
            msg = MIMEMultipart()
            msg['From'] = settings.smtp_username
            msg['To'] = settings.alert_email
            msg['Subject'] = f"AI Honeypot Alert: {alert_data['title']}"

            # Create email body
            body = f"""
AI Honeypot System Alert
========================

Title: {alert_data['title']}
Severity: {alert_data['severity'].upper()}
Source: {alert_data['source']}
Time: {datetime.utcnow().isoformat()}

Description:
{alert_data['description']}

Details:
{json.dumps(alert_data.get('metadata', {}), indent=2)}

This is an automated alert from the AI Honeypot System.
Please investigate immediately if this is a high-severity alert.
"""

            msg.attach(MIMEText(body, 'plain'))

            # Send email
            server = smtplib.SMTP(settings.smtp_server, settings.smtp_port)
            server.starttls()
            server.login(settings.smtp_username, settings.smtp_password)
            text = msg.as_string()
            server.sendmail(settings.smtp_username, settings.alert_email, text)
            server.quit()

            logger.info(f"Email alert sent to {settings.alert_email}")

        except Exception as e:
            logger.error(f"Error sending email alert: {e}")

    async def _log_alert(self, alert_data: Dict[str, Any]):
        """Log alert to system logs"""
        logger.warning(
            f"ALERT - {alert_data['severity'].upper()}: {alert_data['title']} - "
            f"{alert_data['description']}"
        )

    async def _send_webhook_alert(self, alert_data: Dict[str, Any]):
        """Send alert via webhook (placeholder for future implementation)"""
        # This would send alerts to external systems via HTTP webhooks
        # Implementation depends on specific webhook requirements
        pass

    async def get_alert_stats(self) -> Dict[str, Any]:
        """Get alert statistics"""
        try:
            db = SessionLocal()

            # Get alert counts by status and severity
            stats = db.query(
                Alert.status,
                Alert.severity,
                db.func.count(Alert.id).label('count')
            ).group_by(Alert.status, Alert.severity).all()

            db.close()

            # Organize stats
            alert_stats = {
                'total_alerts': sum(stat.count for stat in stats),
                'by_status': {},
                'by_severity': {},
                'active_critical': 0,
                'active_high': 0
            }

            for status, severity, count in stats:
                if status not in alert_stats['by_status']:
                    alert_stats['by_status'][status] = 0
                alert_stats['by_status'][status] += count

                if severity not in alert_stats['by_severity']:
                    alert_stats['by_severity'][severity] = 0
                alert_stats['by_severity'][severity] += count

                if status == 'active' and severity in ['critical', 'high']:
                    alert_stats[f'active_{severity}'] += count

            return alert_stats

        except Exception as e:
            logger.error(f"Error getting alert stats: {e}")
            return {}

    async def acknowledge_alert(self, alert_id: str, user: Optional[str] = None) -> bool:
        """Acknowledge an alert"""
        try:
            db = SessionLocal()

            alert = db.query(Alert).filter(Alert.id == alert_id).first()
            if not alert:
                return False

            alert.acknowledged = True
            alert.metadata = alert.metadata or {}
            alert.metadata['acknowledged_by'] = user or 'system'
            alert.metadata['acknowledged_at'] = datetime.utcnow().isoformat()

            db.commit()
            db.close()

            logger.info(f"Alert {alert_id} acknowledged by {user or 'system'}")
            return True

        except Exception as e:
            logger.error(f"Error acknowledging alert: {e}")
            return False

    async def resolve_alert(self, alert_id: str, resolution: Optional[str] = None) -> bool:
        """Resolve an alert"""
        try:
            db = SessionLocal()

            alert = db.query(Alert).filter(Alert.id == alert_id).first()
            if not alert:
                return False

            alert.status = 'resolved'
            alert.resolved_at = datetime.utcnow()
            alert.metadata = alert.metadata or {}
            alert.metadata['resolution'] = resolution or 'Manually resolved'
            alert.metadata['resolved_at'] = datetime.utcnow().isoformat()

            db.commit()
            db.close()

            logger.info(f"Alert {alert_id} resolved: {resolution or 'Manually resolved'}")
            return True

        except Exception as e:
            logger.error(f"Error resolving alert: {e}")
            return False

    async def get_active_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get active alerts"""
        try:
            db = SessionLocal()

            alerts = db.query(Alert).filter(
                Alert.status == 'active'
            ).order_by(Alert.timestamp.desc()).limit(limit).all()

            db.close()

            return [{
                'id': str(alert.id),
                'title': alert.title,
                'description': alert.description,
                'severity': alert.severity,
                'source': alert.source,
                'timestamp': alert.timestamp,
                'acknowledged': alert.acknowledged,
                'attack_log_ids': alert.attack_log_ids,
                'metadata': alert.metadata
            } for alert in alerts]

        except Exception as e:
            logger.error(f"Error getting active alerts: {e}")
            return []

    async def cleanup_old_alerts(self, days: int = 30):
        """Clean up old resolved alerts"""
        try:
            db = SessionLocal()

            cutoff_date = datetime.utcnow() - timedelta(days=days)

            # Mark old active alerts as resolved
            old_alerts = db.query(Alert).filter(
                Alert.status == 'active',
                Alert.timestamp < cutoff_date
            ).all()

            for alert in old_alerts:
                alert.status = 'resolved'
                alert.resolved_at = datetime.utcnow()
                alert.metadata = alert.metadata or {}
                alert.metadata['auto_resolved'] = True
                alert.metadata['resolution'] = f'Auto-resolved after {days} days'

            db.commit()
            db.close()

            logger.info(f"Cleaned up {len(old_alerts)} old alerts")

        except Exception as e:
            logger.error(f"Error cleaning up old alerts: {e}")


# Global alert system instance
alert_system = AlertSystem()


async def create_alert(alert_data: Dict[str, Any]) -> str:
    """Create a new alert (convenience function)"""
    return await alert_system.create_alert(alert_data)


async def get_alert_stats() -> Dict[str, Any]:
    """Get alert statistics (convenience function)"""
    return await alert_system.get_alert_stats()
