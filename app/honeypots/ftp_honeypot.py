"""
FTP Honeypot Service
Simulates FTP servers to attract and log FTP-based attacks
"""
import asyncio
import socket
import os
import time
from typing import Dict, Any, Optional, Tuple
import logging as std_logging

from ..config import get_settings
from ..logging_config import get_logger
from ..models import AttackLog, SessionLocal, AttackType, ThreatLevel, HoneypotService

logger = get_logger(__name__)
settings = get_settings()

# Disable paramiko logging to reduce noise
std_logging.getLogger("paramiko").setLevel(std_logging.WARNING)


class FTPHoneypotServer:
    """FTP Honeypot Server"""

    def __init__(self):
        self.server_socket = None
        self.clients = {}
        self.running = False
        self.host = settings.host
        self.port = settings.ftp_port

    async def start(self):
        """Start the FTP honeypot server"""
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(100)
            self.server_socket.setblocking(False)

            logger.info(f"FTP Honeypot started on port {self.port}")

            self.running = True

            loop = asyncio.get_event_loop()
            while self.running:
                try:
                    client_socket, client_address = await loop.sock_accept(self.server_socket)
                    client_id = f"{client_address[0]}:{client_address[1]}"
                    self.clients[client_id] = FTPClientHandler(client_socket, client_address, self)
                    asyncio.create_task(self.clients[client_id].handle_client())
                except asyncio.CancelledError:
                    break
                except Exception as e:
                    logger.error(f"Error accepting FTP connection: {e}")
                    await asyncio.sleep(0.1)

        except Exception as e:
            logger.error(f"Failed to start FTP honeypot: {e}")
        finally:
            self.cleanup()

    def stop(self):
        """Stop the FTP honeypot server"""
        self.running = False
        self.cleanup()
        logger.info("FTP Honeypot stopped")

    def cleanup(self):
        """Clean up server resources"""
        for client_id, client_handler in self.clients.items():
            try:
                client_handler.close()
            except Exception:
                pass
        self.clients.clear()

        if self.server_socket:
            try:
                self.server_socket.close()
            except Exception:
                pass
            self.server_socket = None

    def remove_client(self, client_id: str):
        """Remove a client handler"""
        if client_id in self.clients:
            del self.clients[client_id]


class FTPClientHandler:
    """Handles individual FTP client connections"""

    def __init__(self, client_socket: socket.socket, client_address: Tuple[str, int], server: FTPHoneypotServer):
        self.client_socket = client_socket
        self.client_address = client_address
        self.server = server
        self.client_id = f"{client_address[0]}:{client_address[1]}"
        self.authenticated = False
        self.username = None
        self.password = None
        self.current_dir = "/"
        self.data_socket = None
        self.passive_port = None
        self.transfer_mode = "passive"

    async def handle_client(self):
        """Handle the FTP client connection"""
        try:
            await self.send_response(220, "FTP Honeypot Server Ready")

            while True:
                try:
                    data = await asyncio.get_event_loop().sock_recv(self.client_socket, 1024)
                    if not data:
                        break

                    command = data.decode('utf-8', errors='ignore').strip()
                    if not command:
                        continue

                    logger.debug(f"FTP command from {self.client_id}: {command}")
                    await self.process_command(command)

                except (ConnectionResetError, BrokenPipeError):
                    break
                except Exception as e:
                    logger.error(f"Error processing FTP command from {self.client_id}: {e}")
                    break

        except Exception as e:
            logger.error(f"Error handling FTP client {self.client_id}: {e}")
        finally:
            self.close()

    async def process_command(self, command: str):
        """Process FTP commands"""
        try:
            parts = command.split()
            if not parts:
                return

            cmd = parts[0].upper()
            args = parts[1:] if len(parts) > 1 else []

            # Log the command
            await self._log_command(cmd, args)

            # Handle commands
            if cmd == "USER":
                await self.handle_user(args)
            elif cmd == "PASS":
                await self.handle_pass(args)
            elif cmd == "QUIT":
                await self.handle_quit()
            elif cmd == "PWD" or cmd == "XPWD":
                await self.handle_pwd()
            elif cmd == "CWD" or cmd == "XCWD":
                await self.handle_cwd(args)
            elif cmd == "LIST" or cmd == "NLST":
                await self.handle_list(args)
            elif cmd == "RETR":
                await self.handle_retr(args)
            elif cmd == "STOR" or cmd == "STOU":
                await self.handle_stor(args)
            elif cmd == "DELE":
                await self.handle_dele(args)
            elif cmd == "PORT":
                await self.handle_port(args)
            elif cmd == "PASV":
                await self.handle_pasv()
            elif cmd == "TYPE":
                await self.handle_type(args)
            elif cmd == "SYST":
                await self.handle_syst()
            elif cmd == "FEAT":
                await self.handle_feat()
            elif cmd == "OPTS":
                await self.handle_opts(args)
            else:
                await self.send_response(502, f"Command {cmd} not implemented")

        except Exception as e:
            logger.error(f"Error processing command {command}: {e}")
            await self.send_response(500, "Internal error")

    async def handle_user(self, args):
        """Handle USER command"""
        if args:
            self.username = args[0]
            await self.send_response(331, f"Password required for {self.username}")
        else:
            await self.send_response(501, "Syntax error in parameters")

    async def handle_pass(self, args):
        """Handle PASS command"""
        if not self.username:
            await self.send_response(503, "Login with USER first")
            return

        if args:
            self.password = args[0]

        # Always reject authentication but log the attempt
        await self.send_response(530, "Authentication failed")
        self.authenticated = False

    async def handle_quit(self):
        """Handle QUIT command"""
        await self.send_response(221, "Goodbye")
        self.close()

    async def handle_pwd(self):
        """Handle PWD command"""
        await self.send_response(257, f'"{self.current_dir}" is current directory')

    async def handle_cwd(self, args):
        """Handle CWD command"""
        if args:
            new_dir = args[0]
            # Simulate directory change
            if new_dir.startswith("/"):
                self.current_dir = new_dir
            else:
                self.current_dir = os.path.join(self.current_dir, new_dir)
            await self.send_response(250, f"Directory changed to {self.current_dir}")
        else:
            await self.send_response(501, "Syntax error")

    async def handle_list(self, args):
        """Handle LIST command"""
        if not self.authenticated:
            await self.send_response(530, "Not logged in")
            return

        try:
            # Open data connection
            data_socket = await self._open_data_connection()
            if not data_socket:
                await self.send_response(425, "Can't open data connection")
                return

            await self.send_response(150, "Opening data connection")

            # Send fake directory listing
            fake_listing = self._get_fake_directory_listing()
            await asyncio.get_event_loop().sock_sendall(data_socket, fake_listing.encode())
            data_socket.close()

            await self.send_response(226, "Transfer complete")

        except Exception as e:
            logger.error(f"Error in LIST command: {e}")
            await self.send_response(451, "Local error in processing")

    async def handle_retr(self, args):
        """Handle RETR command (file download)"""
        if not self.authenticated:
            await self.send_response(530, "Not logged in")
            return

        if not args:
            await self.send_response(501, "Syntax error")
            return

        filename = args[0]
        await self.send_response(550, f"File {filename} not found")

    async def handle_stor(self, args):
        """Handle STOR command (file upload)"""
        if not self.authenticated:
            await self.send_response(530, "Not logged in")
            return

        if not args:
            await self.send_response(501, "Syntax error")
            return

        filename = args[0]
        await self.send_response(550, f"Permission denied for {filename}")

    async def handle_dele(self, args):
        """Handle DELE command"""
        if not self.authenticated:
            await self.send_response(530, "Not logged in")
            return

        if not args:
            await self.send_response(501, "Syntax error")
            return

        filename = args[0]
        await self.send_response(550, f"Permission denied for {filename}")

    async def handle_port(self, args):
        """Handle PORT command (active mode)"""
        if not args:
            await self.send_response(501, "Syntax error")
            return

        # Parse PORT command arguments
        try:
            port_args = args[0].split(',')
            if len(port_args) != 6:
                await self.send_response(501, "Invalid PORT command")
                return

            ip = '.'.join(port_args[:4])
            port = int(port_args[4]) * 256 + int(port_args[5])

            self.data_host = ip
            self.data_port = port
            self.transfer_mode = "active"

            await self.send_response(200, "PORT command successful")

        except (ValueError, IndexError):
            await self.send_response(501, "Invalid PORT command")

    async def handle_pasv(self):
        """Handle PASV command (passive mode)"""
        # Create passive data socket
        try:
            data_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            data_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            data_socket.bind((self.server.host, 0))
            data_socket.listen(1)

            port = data_socket.getsockname()[1]
            ip_parts = self.server.host.split('.')

            # Send PASV response
            pasv_response = f"Entering Passive Mode ({','.join(ip_parts)},{port//256},{port%256})"
            await self.send_response(227, pasv_response)

            self.data_socket = data_socket
            self.passive_port = port
            self.transfer_mode = "passive"

        except Exception as e:
            logger.error(f"Error in PASV command: {e}")
            await self.send_response(500, "PASV command failed")

    async def handle_type(self, args):
        """Handle TYPE command"""
        if args and args[0].upper() in ['A', 'I']:
            await self.send_response(200, f"Type set to {args[0]}")
        else:
            await self.send_response(501, "Syntax error")

    async def handle_syst(self):
        """Handle SYST command"""
        await self.send_response(215, "UNIX Type: L8")

    async def handle_feat(self):
        """Handle FEAT command"""
        features = """211-Features:
 MDTM
 REST STREAM
 SIZE
211 End"""
        await self.send_response(211, features)

    async def handle_opts(self, args):
        """Handle OPTS command"""
        await self.send_response(200, "Command okay")

    async def _open_data_connection(self) -> Optional[socket.socket]:
        """Open data connection for file transfers"""
        try:
            if self.transfer_mode == "passive" and self.data_socket:
                # Accept connection on passive socket
                data_socket, _ = await asyncio.get_event_loop().sock_accept(self.data_socket)
                return data_socket
            elif self.transfer_mode == "active" and hasattr(self, 'data_host') and hasattr(self, 'data_port'):
                # Connect to client data port
                data_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                await asyncio.get_event_loop().sock_connect(data_socket, (self.data_host, self.data_port))
                return data_socket
        except Exception as e:
            logger.error(f"Failed to open data connection: {e}")
        return None

    def _get_fake_directory_listing(self) -> str:
        """Generate fake directory listing"""
        fake_files = [
            "drwxr-xr-x 2 ftp ftp 4096 Jan 01 00:00 documents",
            "drwxr-xr-x 2 ftp ftp 4096 Jan 01 00:00 downloads",
            "-rw-r--r-- 1 ftp ftp 1024 Jan 01 00:00 readme.txt",
            "-rw-r--r-- 1 ftp ftp 2048 Jan 01 00:00 config.ini",
        ]
        return "\r\n".join(fake_files) + "\r\n"

    async def _log_command(self, command: str, args: list):
        """Log FTP command to database"""
        try:
            db = SessionLocal()

            # Determine if this is an attack
            attack_type = AttackType.FTP_ANONYMOUS
            threat_level = ThreatLevel.LOW

            if command in ['USER', 'PASS'] and args:
                if command == 'PASS':
                    threat_level = ThreatLevel.MEDIUM
                attack_type = AttackType.FTP_ANONYMOUS

            attack_log = AttackLog(
                source_ip=self.client_address[0],
                source_port=self.client_address[1],
                destination_ip=self.server.host,
                destination_port=self.server.port,
                service=HoneypotService.FTP,
                attack_type=attack_type,
                threat_level=threat_level,
                payload=f"{command} {' '.join(args) if args else ''}",
                metadata={
                    'command': command,
                    'args': args,
                    'authenticated': self.authenticated,
                    'username': self.username,
                    'current_dir': self.current_dir
                }
            )

            db.add(attack_log)
            db.commit()
            db.close()

            logger.info(
                f"FTP command from {self.client_id}: {command} {' '.join(args)}"
            )

        except Exception as e:
            logger.error(f"Failed to log FTP command: {e}")

    async def send_response(self, code: int, message: str):
        """Send FTP response to client"""
        try:
            response = f"{code} {message}\r\n"
            await asyncio.get_event_loop().sock_sendall(self.client_socket, response.encode())
        except Exception as e:
            logger.error(f"Failed to send FTP response: {e}")

    def close(self):
        """Close client connection"""
        try:
            if self.client_socket:
                self.client_socket.close()
            if self.data_socket:
                self.data_socket.close()
        except Exception:
            pass
        finally:
            self.server.remove_client(self.client_id)


# Global FTP honeypot instance
ftp_honeypot = FTPHoneypotServer()


async def start_ftp_honeypot():
    """Start the FTP honeypot service"""
    logger.info("Starting FTP honeypot service")
    await ftp_honeypot.start()


def stop_ftp_honeypot():
    """Stop the FTP honeypot service"""
    ftp_honeypot.stop()
