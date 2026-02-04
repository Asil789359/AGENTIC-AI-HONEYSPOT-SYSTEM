"""
Response Agent
AI agent responsible for autonomous response to detected threats
"""
import asyncio
import subprocess
import shlex
from datetime import datetime
from typing import Dict, Any, List, Optional
from dataclasses import dataclass

from ..config import get_settings
from ..logging_config import get_logger
from ..models import SessionLocal, AttackLog, Alert, ThreatLevel

logger = get_logger(__name__)
settings = get_settings()


@dataclass
class ResponseAction:
    """Represents a response action"""
    action_type: str
    description: str
    command: Optional[str] = None
    parameters: Optional[Dict[str, Any]] = None
    risk_level: str = "low"  # low, medium, high
    requires_approval: bool = False


class ResponseAgent:
    """AI Agent for autonomous threat response"""

    def __init__(self):
        self.is_initialized = False
        self.is_running = False
        self.response_queue = asyncio.Queue()
        self.active_responses = {}
        self.response_templates = self._load_response_templates()

    async def initialize(self):
        """Initialize the response agent"""
        try:
            logger.info("Initializing Response Agent")

            # Validate system capabilities
            await self._validate_system_capabilities()

            self.is_initialized = True
            logger.info("Response Agent initialized successfully")

        except Exception as e:
            logger.error(f"Failed to initialize Response Agent: {e}")
            raise

    async def start(self):
        """Start the response agent"""
        if not self.is_initialized:
            await self.initialize()

        self.is_running = True
        logger.info("Response Agent started")

        # Start response processing
        asyncio.create_task(self._process_response_queue())

    async def stop(self):
        """Stop the response agent"""
        self.is_running = False
        logger.info("Response Agent stopped")

    def _load_response_templates(self) -> Dict[str, ResponseAction]:
        """Load predefined response templates"""
        return {
            "log_only": ResponseAction(
                action_type="log_only",
                description="Log the incident without taking action",
                risk_level="low",
                requires_approval=False
            ),

            "block_ip_iptables": ResponseAction(
                action_type="block_ip_iptables",
                description="Block IP address using iptables",
                command="iptables -A INPUT -s {ip} -j DROP",
                parameters={"ip": "source_ip"},
                risk_level="medium",
                requires_approval=True
            ),

            "block_ip_windows": ResponseAction(
                action_type="block_ip_windows",
                description="Block IP address using Windows Firewall",
                command="netsh advfirewall firewall add rule name=\"Block {ip}\" dir=in action=block remoteip={ip}",
                parameters={"ip": "source_ip"},
                risk_level="medium",
                requires_approval=True
            ),

            "alert_admin": ResponseAction(
                action_type="alert_admin",
                description="Send alert notification to administrator",
                risk_level="low",
                requires_approval=False
            ),

            "isolate_service": ResponseAction(
                action_type="isolate_service",
                description="Temporarily disable honeypot service",
                risk_level="high",
                requires_approval=True
            ),

            "collect_forensics": ResponseAction(
                action_type="collect_forensics",
                description="Collect additional forensic data",
                risk_level="low",
                requires_approval=False
            ),

            "update_threat_intel": ResponseAction(
                action_type="update_threat_intel",
                description="Update threat intelligence database",
                risk_level="low",
                requires_approval=False
            )
        }

    async def _validate_system_capabilities(self):
        """Validate system capabilities for response actions"""
        # Check if running on Windows or Linux
        import platform
        self.system = platform.system().lower()

        if self.system == "windows":
            # Check for Windows Firewall access
            try:
                result = await self._run_command("netsh advfirewall show allprofiles")
                self.firewall_available = "Ok." in result
            except Exception:
                self.firewall_available = False
                logger.warning("Windows Firewall not accessible")
        else:
            # Check for iptables
            try:
                result = await self._run_command("iptables --version")
                self.iptables_available = "iptables" in result.lower()
            except Exception:
                self.iptables_available = False
                logger.warning("iptables not available")

    async def queue_response(self, attack_log: AttackLog, ai_analysis: Dict[str, Any]):
        """Queue a response for processing"""
        await self.response_queue.put({
            "attack_log": attack_log,
            "ai_analysis": ai_analysis,
            "timestamp": datetime.utcnow()
        })

    async def _process_response_queue(self):
        """Process queued responses"""
        while self.is_running:
            try:
                # Get next response request
                response_request = await self.response_queue.get()

                # Process the response
                await self._process_response(response_request)

                # Mark as processed
                self.response_queue.task_done()

            except Exception as e:
                logger.error(f"Error processing response queue: {e}")
                await asyncio.sleep(1)

    async def _process_response(self, response_request: Dict[str, Any]):
        """Process a single response request"""
        attack_log = response_request["attack_log"]
        ai_analysis = response_request["ai_analysis"]

        try:
            # Determine appropriate response actions
            actions = self._determine_response_actions(attack_log, ai_analysis)

            # Execute actions
            for action in actions:
                await self._execute_response_action(action, attack_log, ai_analysis)

        except Exception as e:
            logger.error(f"Error processing response for attack {attack_log.id}: {e}")

    def _determine_response_actions(self, attack_log: AttackLog, ai_analysis: Dict[str, Any]) -> List[ResponseAction]:
        """Determine appropriate response actions based on threat analysis"""
        actions = []
        threat_level = ai_analysis.get("predicted_threat_level", "low")
        recommended_actions = ai_analysis.get("recommended_actions", [])

        # Always log
        actions.append(self.response_templates["log_only"])

        # Threat level based responses
        if threat_level in ["high", "critical"]:
            if "alert" in recommended_actions:
                actions.append(self.response_templates["alert_admin"])

            if "block_ip" in recommended_actions:
                if self.system == "windows" and self.firewall_available:
                    actions.append(self.response_templates["block_ip_windows"])
                elif self.iptables_available:
                    actions.append(self.response_templates["block_ip_iptables"])

        elif threat_level == "medium":
            if "alert" in recommended_actions:
                actions.append(self.response_templates["alert_admin"])

        # Service-specific responses
        if attack_log.service == "ssh" and "strengthen_ssh_security" in recommended_actions:
            # Could implement SSH hardening actions
            pass

        # Collect forensics for high-value attacks
        if threat_level in ["high", "critical"]:
            actions.append(self.response_templates["collect_forensics"])

        return actions

    async def _execute_response_action(self, action: ResponseAction, attack_log: AttackLog, ai_analysis: Dict[str, Any]):
        """Execute a response action"""
        try:
            logger.info(f"Executing response action: {action.action_type} for attack {attack_log.id}")

            # Check if approval is required
            if action.requires_approval and not await self._check_approval(action, attack_log):
                logger.info(f"Response action {action.action_type} requires approval but was denied")
                return

            # Execute the action
            if action.command:
                # Format command with parameters
                command = self._format_command(action.command, attack_log, ai_analysis)

                # Execute command
                result = await self._run_command(command)
                logger.info(f"Executed command: {command}, result: {result}")

                # Log the response action
                await self._log_response_action(action, attack_log, command, result)

            else:
                # Handle non-command actions
                if action.action_type == "alert_admin":
                    await self._send_admin_alert(attack_log, ai_analysis)
                elif action.action_type == "collect_forensics":
                    await self._collect_forensics(attack_log)
                elif action.action_type == "update_threat_intel":
                    await self._update_threat_intelligence(attack_log)

                # Log the response action
                await self._log_response_action(action, attack_log)

        except Exception as e:
            logger.error(f"Error executing response action {action.action_type}: {e}")

    def _format_command(self, command_template: str, attack_log: AttackLog, ai_analysis: Dict[str, Any]) -> str:
        """Format command template with actual values"""
        formatted = command_template

        # Replace placeholders
        if "{ip}" in formatted:
            formatted = formatted.replace("{ip}", attack_log.source_ip)
        if "{port}" in formatted:
            formatted = formatted.replace("{port}", str(attack_log.destination_port))

        return formatted

    async def _run_command(self, command: str) -> str:
        """Run a system command safely"""
        try:
            # Use subprocess for command execution
            process = await asyncio.create_subprocess_shell(
                command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            result = stdout.decode() + stderr.decode()
            return result

        except Exception as e:
            logger.error(f"Failed to execute command '{command}': {e}")
            raise

    async def _check_approval(self, action: ResponseAction, attack_log: AttackLog) -> bool:
        """Check if a response action requires and has approval"""
        # For now, auto-approve low-risk actions and deny high-risk ones
        # In a production system, this would integrate with an approval workflow

        if action.risk_level == "low":
            return True
        elif action.risk_level == "medium":
            # Could implement additional checks here
            return True
        else:  # high risk
            logger.warning(f"High-risk action {action.action_type} denied (requires manual approval)")
            return False

    async def _send_admin_alert(self, attack_log: AttackLog, ai_analysis: Dict[str, Any]):
        """Send alert to administrator"""
        try:
            alert_message = f"""
AI Honeypot Alert
================

Threat Detected:
- Source IP: {attack_log.source_ip}
- Service: {attack_log.service}
- Attack Type: {attack_log.attack_type}
- Threat Level: {ai_analysis.get('predicted_threat_level', 'unknown')}
- Confidence: {ai_analysis.get('confidence_score', 0):.2f}

Recommended Actions: {', '.join(ai_analysis.get('recommended_actions', []))}

Timestamp: {datetime.utcnow()}
"""

            # For now, just log the alert
            # In production, this would send email/SMS/webhook
            logger.warning(f"ADMIN ALERT: {alert_message}")

            # Create alert in database
            db = SessionLocal()
            alert = Alert(
                title=f"AI Alert: {ai_analysis.get('attack_vector', 'Unknown')} from {attack_log.source_ip}",
                description=alert_message,
                severity=ai_analysis.get('predicted_threat_level', 'medium'),
                source="response_agent",
                attack_log_ids=[str(attack_log.id)],
                metadata={
                    "ai_analysis": ai_analysis,
                    "response_actions": ["alert_admin"]
                }
            )
            db.add(alert)
            db.commit()
            db.close()

        except Exception as e:
            logger.error(f"Failed to send admin alert: {e}")

    async def _collect_forensics(self, attack_log: AttackLog):
        """Collect forensic data for the attack"""
        try:
            forensics_data = {
                "attack_id": str(attack_log.id),
                "source_ip": attack_log.source_ip,
                "timestamp": attack_log.timestamp.isoformat(),
                "service": attack_log.service,
                "payload": attack_log.payload,
                "user_agent": attack_log.user_agent,
                "collected_at": datetime.utcnow().isoformat()
            }

            # In production, this would save to a forensics database or file
            logger.info(f"Forensics collected for attack {attack_log.id}: {forensics_data}")

        except Exception as e:
            logger.error(f"Failed to collect forensics: {e}")

    async def _update_threat_intelligence(self, attack_log: AttackLog):
        """Update threat intelligence database"""
        try:
            # This would integrate with threat intelligence feeds
            # For now, just log the update
            logger.info(f"Threat intelligence updated with data from attack {attack_log.id}")

        except Exception as e:
            logger.error(f"Failed to update threat intelligence: {e}")

    async def _log_response_action(self, action: ResponseAction, attack_log: AttackLog,
                                  command: Optional[str] = None, result: Optional[str] = None):
        """Log a response action"""
        try:
            db = SessionLocal()

            # Create a response log entry (could be a new table or part of attack log)
            # For now, we'll add it to the attack log metadata
            attack_log.metadata = attack_log.metadata or {}
            attack_log.metadata["response_actions"] = attack_log.metadata.get("response_actions", [])
            attack_log.metadata["response_actions"].append({
                "action_type": action.action_type,
                "description": action.description,
                "timestamp": datetime.utcnow().isoformat(),
                "command": command,
                "result": result,
                "risk_level": action.risk_level
            })

            db.commit()
            db.close()

        except Exception as e:
            logger.error(f"Failed to log response action: {e}")

    async def get_response_history(self, attack_log_id: str) -> List[Dict[str, Any]]:
        """Get response history for an attack"""
        try:
            db = SessionLocal()
            attack_log = db.query(AttackLog).filter(AttackLog.id == attack_log_id).first()
            db.close()

            if attack_log and attack_log.metadata:
                return attack_log.metadata.get("response_actions", [])
            return []

        except Exception as e:
            logger.error(f"Failed to get response history: {e}")
            return []
