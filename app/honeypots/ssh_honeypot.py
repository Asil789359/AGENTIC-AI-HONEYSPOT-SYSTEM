"""
SSH Honeypot Service
Simulates an SSH server to attract and log brute force attacks
"""
import asyncio
import socket
from typing import Optional, Dict, Any
import paramiko
from paramiko import ServerInterface, SFTPServerInterface
from paramiko.common import o65535

from ..config import get_settings
from ..logging_config import get_logger
from ..models import AttackLog, SessionLocal, AttackType, ThreatLevel, HoneypotService

logger = get_logger(__name__)
settings = get_settings()


class HoneypotSSHServer(ServerInterface):
    """Custom SSH server interface for honeypot"""

    def __init__(self, client_address):
        self.client_address = client_address
        self.username = None
        self.password = None
        self.auth_attempts = 0
        self.max_auth_attempts = 3

    def check_auth_password(self, username: str, password: str) -> int:
        """Handle password authentication attempts"""
        self.username = username
        self.password = password
        self.auth_attempts += 1

        # Log the authentication attempt
        self._log_attack_attempt(username, password)

        # Always reject authentication to simulate failed login
        if self.auth_attempts >= self.max_auth_attempts:
            return paramiko.AUTH_FAILED
        return paramiko.AUTH_PARTIALLY_SUCCESSFUL

    def check_auth_publickey(self, username: str, key) -> int:
        """Handle public key authentication (always reject)"""
        self._log_attack_attempt(username, f"public_key_{key.get_name()}")
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind: str, chanid: int) -> int:
        """Handle channel requests"""
        if kind == 'session':
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel) -> bool:
        """Handle shell requests"""
        self._log_attack_attempt(self.username or "unknown", "shell_request")
        return False

    def check_channel_exec_request(self, channel, command: str) -> bool:
        """Handle exec requests"""
        self._log_attack_attempt(self.username or "unknown", f"exec:{command}")
        return False

    def check_channel_subsystem_request(self, channel, name: str) -> bool:
        """Handle subsystem requests (like SFTP)"""
        self._log_attack_attempt(self.username or "unknown", f"subsystem:{name}")
        return False

    def _log_attack_attempt(self, username: str, credential: str):
        """Log authentication attempt to database"""
        try:
            db = SessionLocal()
            attack_log = AttackLog(
                source_ip=self.client_address[0],
                source_port=self.client_address[1],
                destination_ip=socket.gethostbyname(socket.gethostname()),
                destination_port=settings.ssh_port,
                service=HoneypotService.SSH,
                attack_type=AttackType.SSH_BRUTEFORCE,
                threat_level=self._determine_threat_level(),
                payload=f"username:{username},credential:{credential}",
                metadata={
                    "auth_attempts": self.auth_attempts,
                    "username": username,
                    "credential_type": "password" if len(credential.split(":")) == 1 else credential.split(":")[0]
                }
            )
            db.add(attack_log)
            db.commit()
            db.close()

            logger.warning(
                f"SSH attack attempt from {self.client_address[0]}:{self.client_address[1]} - "
                f"username: {username}, attempts: {self.auth_attempts}"
            )

        except Exception as e:
            logger.error(f"Failed to log SSH attack: {e}")

    def _determine_threat_level(self) -> str:
        """Determine threat level based on attack pattern"""
        if self.auth_attempts >= 5:
            return ThreatLevel.HIGH
        elif self.auth_attempts >= 3:
            return ThreatLevel.MEDIUM
        else:
            return ThreatLevel.LOW


class SSHHoneypotServer:
    """SSH Honeypot Server"""

    def __init__(self):
        self.host_key = None
        self.server_socket = None
        self.running = False

    async def start(self):
        """Start the SSH honeypot server"""
        try:
            # Generate or load host key
            self.host_key = paramiko.RSAKey.generate(2048)

            # Create server socket
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((settings.host, settings.ssh_port))
            self.server_socket.listen(100)
            self.server_socket.setblocking(False)

            logger.info(f"SSH Honeypot started on port {settings.ssh_port}")

            self.running = True

            # Start accepting connections
            loop = asyncio.get_event_loop()
            while self.running:
                try:
                    client_socket, client_address = await loop.sock_accept(self.server_socket)
                    asyncio.create_task(self.handle_client(client_socket, client_address))
                except asyncio.CancelledError:
                    break
                except Exception as e:
                    logger.error(f"Error accepting SSH connection: {e}")
                    await asyncio.sleep(0.1)

        except Exception as e:
            logger.error(f"Failed to start SSH honeypot: {e}")
        finally:
            if self.server_socket:
                self.server_socket.close()

    def stop(self):
        """Stop the SSH honeypot server"""
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        logger.info("SSH Honeypot stopped")

    async def handle_client(self, client_socket: socket.socket, client_address: tuple):
        """Handle individual client connections"""
        try:
            # Set up paramiko transport
            transport = paramiko.Transport(client_socket)
            transport.add_server_key(self.host_key)
            transport.set_subsystem_handler('sftp', paramiko.SFTPServer, SFTPServerInterface)

            # Create server interface
            server = HoneypotSSHServer(client_address)

            try:
                transport.start_server(server=server)

                # Keep connection alive briefly to collect more data
                await asyncio.sleep(5)

            except paramiko.SSHException as e:
                logger.debug(f"SSH exception for {client_address}: {e}")
            finally:
                transport.close()

        except Exception as e:
            logger.error(f"Error handling SSH client {client_address}: {e}")
        finally:
            client_socket.close()


# Global SSH honeypot instance
ssh_honeypot = SSHHoneypotServer()


async def start_ssh_honeypot():
    """Start the SSH honeypot service"""
    logger.info("Starting SSH honeypot service")
    await ssh_honeypot.start()


def stop_ssh_honeypot():
    """Stop the SSH honeypot service"""
    ssh_honeypot.stop()
