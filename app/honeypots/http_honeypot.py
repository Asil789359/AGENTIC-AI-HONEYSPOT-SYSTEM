"""
HTTP Honeypot Service
Simulates web servers to attract and log various web-based attacks
"""
import asyncio
import json
import re
from typing import Dict, Any, Optional
from urllib.parse import urlparse, parse_qs

from aiohttp import web
from aiohttp.web import Request, Response

from ..config import get_settings
from ..logging_config import get_logger
from ..models import AttackLog, SessionLocal, AttackType, ThreatLevel, HoneypotService

logger = get_logger(__name__)
settings = get_settings()


class HTTPHoneypotServer:
    """HTTP Honeypot Server"""

    def __init__(self):
        self.app = None
        self.runner = None
        self.site = None

    async def create_app(self) -> web.Application:
        """Create the aiohttp application"""
        app = web.Application()

        # Add middleware for logging
        app.middlewares.append(self.logging_middleware)

        # Define routes
        app.router.add_get('/', self.handle_root)
        app.router.add_get('/admin', self.handle_admin)
        app.router.add_get('/login', self.handle_login)
        app.router.add_post('/login', self.handle_login_post)
        app.router.add_get('/wp-admin', self.handle_wordpress_admin)
        app.router.add_get('/wp-login.php', self.handle_wordpress_login)
        app.router.add_post('/wp-login.php', self.handle_wordpress_login_post)
        app.router.add_get('/phpmyadmin', self.handle_phpmyadmin)
        app.router.add_get('/.env', self.handle_env_file)
        app.router.add_get('/server-status', self.handle_server_status)
        app.router.add_get('/{path:.*}', self.handle_generic)

        return app

    @web.middleware
    async def logging_middleware(self, request: Request, handler):
        """Middleware to log all HTTP requests"""
        try:
            # Get client info
            client_ip = self._get_client_ip(request)
            user_agent = request.headers.get('User-Agent', 'Unknown')
            method = request.method
            path = request.path_qs
            headers = dict(request.headers)

            # Read request body if present
            body = None
            if request.can_read_body:
                try:
                    body_bytes = await request.read()
                    body = body_bytes.decode('utf-8', errors='ignore') if body_bytes else None
                except Exception:
                    body = None

            # Analyze the request for attack patterns
            attack_analysis = self._analyze_request(request, body)

            # Log the request
            await self._log_request(
                client_ip=client_ip,
                method=method,
                path=path,
                user_agent=user_agent,
                headers=headers,
                body=body,
                attack_analysis=attack_analysis
            )

            # Create fake response based on attack type
            response = await handler(request)

            return response

        except Exception as e:
            logger.error(f"Error in logging middleware: {e}")
            return Response(status=500, text="Internal Server Error")

    def _get_client_ip(self, request: Request) -> str:
        """Get the real client IP address"""
        # Check for forwarded headers
        forwarded = request.headers.get('X-Forwarded-For')
        if forwarded:
            return forwarded.split(',')[0].strip()

        real_ip = request.headers.get('X-Real-IP')
        if real_ip:
            return real_ip

        # Fall back to remote address
        peername = request.transport.get_extra_info('peername')
        if peername:
            return peername[0]

        return request.remote

    def _analyze_request(self, request: Request, body: Optional[str]) -> Dict[str, Any]:
        """Analyze request for attack patterns"""
        path = request.path.lower()
        query = request.query_string.lower()
        user_agent = request.headers.get('User-Agent', '').lower()

        attack_patterns = {
            'sql_injection': self._check_sql_injection(path, query, body),
            'xss': self._check_xss(path, query, body),
            'path_traversal': self._check_path_traversal(path),
            'command_injection': self._check_command_injection(path, query, body),
            'scanner': self._check_scanner(user_agent, path),
            'bruteforce': self._check_bruteforce(path, body)
        }

        # Determine primary attack type
        primary_attack = None
        threat_level = ThreatLevel.LOW

        for attack_type, detected in attack_patterns.items():
            if detected:
                primary_attack = attack_type
                if attack_type in ['sql_injection', 'command_injection']:
                    threat_level = ThreatLevel.HIGH
                elif attack_type in ['xss', 'path_traversal']:
                    threat_level = ThreatLevel.MEDIUM
                break

        return {
            'attack_types': [k for k, v in attack_patterns.items() if v],
            'primary_attack': primary_attack,
            'threat_level': threat_level,
            'suspicious_patterns': attack_patterns
        }

    def _check_sql_injection(self, path: str, query: str, body: Optional[str]) -> bool:
        """Check for SQL injection patterns"""
        sql_patterns = [
            r"(\b(select|union|insert|update|delete|drop|create|alter)\b)",
            r"(\b(or|and)\b.*[=><])",
            r"([';]\\s*--)",
            r"(\\x27|\\x2D\\x2D)",
        ]

        text_to_check = f"{path} {query} {body or ''}".lower()
        return any(re.search(pattern, text_to_check, re.IGNORECASE) for pattern in sql_patterns)

    def _check_xss(self, path: str, query: str, body: Optional[str]) -> bool:
        """Check for XSS patterns"""
        xss_patterns = [
            r"<script[^>]*>.*?</script>",
            r"javascript:",
            r"on\w+\s*=",
            r"<iframe[^>]*>",
            r"<object[^>]*>",
        ]

        text_to_check = f"{path} {query} {body or ''}"
        return any(re.search(pattern, text_to_check, re.IGNORECASE) for pattern in xss_patterns)

    def _check_path_traversal(self, path: str) -> bool:
        """Check for path traversal patterns"""
        traversal_patterns = [
            r"\.\./",
            r"\.\.\\",
            r"%2e%2e%2f",
            r"%2e%2e%5c",
        ]
        return any(re.search(pattern, path) for pattern in traversal_patterns)

    def _check_command_injection(self, path: str, query: str, body: Optional[str]) -> bool:
        """Check for command injection patterns"""
        cmd_patterns = [
            r"[;&|`$()<>]",
            r"\\x3b|\\x26|\\x7c",  # encoded ; & |
        ]

        text_to_check = f"{path} {query} {body or ''}"
        return any(re.search(pattern, text_to_check) for pattern in cmd_patterns)

    def _check_scanner(self, user_agent: str, path: str) -> bool:
        """Check for security scanner patterns"""
        scanner_patterns = [
            r"(nmap|nikto|dirbuster|gobuster|sqlmap|nessus|acunetix|openvas)",
            r"(scanner|spider|crawler|bot)",
        ]

        scanner_paths = [
            "/.env", "/server-status", "/phpmyadmin", "/admin",
            "/wp-admin", "/wp-login.php"
        ]

        return (any(re.search(pattern, user_agent) for pattern in scanner_patterns) or
                any(scanner_path in path for scanner_path in scanner_paths))

    def _check_bruteforce(self, path: str, body: Optional[str]) -> bool:
        """Check for brute force patterns"""
        if path in ['/login', '/wp-login.php'] and body:
            return 'password' in body.lower()
        return False

    async def _log_request(self, client_ip: str, method: str, path: str,
                          user_agent: str, headers: Dict[str, str],
                          body: Optional[str], attack_analysis: Dict[str, Any]):
        """Log HTTP request to database"""
        try:
            db = SessionLocal()

            # Determine attack type
            primary_attack = attack_analysis.get('primary_attack')
            if primary_attack == 'sql_injection':
                attack_type = AttackType.HTTP_INJECTION
            elif primary_attack == 'scanner':
                attack_type = AttackType.PORT_SCAN
            else:
                attack_type = AttackType.HTTP_INJECTION

            attack_log = AttackLog(
                source_ip=client_ip,
                source_port=0,  # HTTP doesn't have source port in headers
                destination_ip=settings.host,
                destination_port=settings.http_port,
                service=HoneypotService.HTTP,
                attack_type=attack_type,
                threat_level=attack_analysis['threat_level'],
                payload=body,
                response="Fake response served",
                user_agent=user_agent,
                metadata={
                    'method': method,
                    'path': path,
                    'headers': headers,
                    'attack_analysis': attack_analysis
                }
            )

            db.add(attack_log)
            db.commit()
            db.close()

            logger.warning(
                f"HTTP attack from {client_ip} - {method} {path} - "
                f"attacks: {attack_analysis['attack_types']}"
            )

        except Exception as e:
            logger.error(f"Failed to log HTTP request: {e}")

    # Route handlers
    async def handle_root(self, request: Request) -> Response:
        """Handle root path requests"""
        return Response(
            text=self._get_fake_html("Welcome to our web server"),
            content_type='text/html'
        )

    async def handle_admin(self, request: Request) -> Response:
        """Handle admin panel requests"""
        return Response(
            status=403,
            text=self._get_fake_html("Access Denied - Admin Panel"),
            content_type='text/html'
        )

    async def handle_login(self, request: Request) -> Response:
        """Handle login page requests"""
        return Response(
            text=self._get_fake_login_html(),
            content_type='text/html'
        )

    async def handle_login_post(self, request: Request) -> Response:
        """Handle login POST requests"""
        return Response(
            status=302,
            headers={'Location': '/login?error=1'},
            text="Redirecting..."
        )

    async def handle_wordpress_admin(self, request: Request) -> Response:
        """Handle WordPress admin requests"""
        return Response(
            status=302,
            headers={'Location': '/wp-login.php'},
            text="Redirecting to login..."
        )

    async def handle_wordpress_login(self, request: Request) -> Response:
        """Handle WordPress login page"""
        return Response(
            text=self._get_fake_wordpress_login(),
            content_type='text/html'
        )

    async def handle_wordpress_login_post(self, request: Request) -> Response:
        """Handle WordPress login POST"""
        return Response(
            status=302,
            headers={'Location': '/wp-login.php?error=1'},
            text="Invalid credentials"
        )

    async def handle_phpmyadmin(self, request: Request) -> Response:
        """Handle phpMyAdmin requests"""
        return Response(
            text=self._get_fake_phpmyadmin(),
            content_type='text/html'
        )

    async def handle_env_file(self, request: Request) -> Response:
        """Handle .env file requests"""
        return Response(
            status=404,
            text="File not found"
        )

    async def handle_server_status(self, request: Request) -> Response:
        """Handle server status requests"""
        return Response(
            text=self._get_fake_server_status(),
            content_type='text/html'
        )

    async def handle_generic(self, request: Request) -> Response:
        """Handle all other requests"""
        return Response(
            status=404,
            text=self._get_fake_html("Page Not Found"),
            content_type='text/html'
        )

    def _get_fake_html(self, title: str) -> str:
        """Generate fake HTML response"""
        return f"""
        <!DOCTYPE html>
        <html>
        <head><title>{title}</title></head>
        <body>
        <h1>{title}</h1>
        <p>This is a honeypot server. Your activity is being logged.</p>
        </body>
        </html>
        """

    def _get_fake_login_html(self) -> str:
        """Generate fake login page"""
        return """
        <!DOCTYPE html>
        <html>
        <head><title>Login</title></head>
        <body>
        <h1>System Login</h1>
        <form method="POST" action="/login">
        <input type="text" name="username" placeholder="Username"><br>
        <input type="password" name="password" placeholder="Password"><br>
        <input type="submit" value="Login">
        </form>
        </body>
        </html>
        """

    def _get_fake_wordpress_login(self) -> str:
        """Generate fake WordPress login page"""
        return """
        <!DOCTYPE html>
        <html>
        <head><title>WordPress Login</title></head>
        <body>
        <h1>WordPress</h1>
        <form method="POST" action="/wp-login.php">
        <input type="text" name="log" placeholder="Username"><br>
        <input type="password" name="pwd" placeholder="Password"><br>
        <input type="submit" value="Log In">
        </form>
        </body>
        </html>
        """

    def _get_fake_phpmyadmin(self) -> str:
        """Generate fake phpMyAdmin page"""
        return """
        <!DOCTYPE html>
        <html>
        <head><title>phpMyAdmin</title></head>
        <body>
        <h1>phpMyAdmin</h1>
        <form method="POST" action="/phpmyadmin/index.php">
        <input type="text" name="pma_username" placeholder="Username"><br>
        <input type="password" name="pma_password" placeholder="Password"><br>
        <input type="submit" value="Go">
        </form>
        </body>
        </html>
        """

    def _get_fake_server_status(self) -> str:
        """Generate fake server status page"""
        return """
        <!DOCTYPE html>
        <html>
        <head><title>Server Status</title></head>
        <body>
        <h1>Apache Server Status</h1>
        <p>Server is running (honeypot)</p>
        </body>
        </html>
        """

    async def start(self):
        """Start the HTTP honeypot server"""
        try:
            self.app = await self.create_app()
            self.runner = web.AppRunner(self.app)
            await self.runner.setup()

            self.site = web.TCPSite(self.runner, settings.host, settings.http_port)
            await self.site.start()

            logger.info(f"HTTP Honeypot started on port {settings.http_port}")

            # Keep the server running
            while True:
                await asyncio.sleep(1)

        except Exception as e:
            logger.error(f"Failed to start HTTP honeypot: {e}")

    def stop(self):
        """Stop the HTTP honeypot server"""
        if self.site:
            asyncio.create_task(self.site.stop())
        if self.runner:
            asyncio.create_task(self.runner.cleanup())
        logger.info("HTTP Honeypot stopped")


# Global HTTP honeypot instance
http_honeypot = HTTPHoneypotServer()


async def start_http_honeypot():
    """Start the HTTP honeypot service"""
    logger.info("Starting HTTP honeypot service")
    await http_honeypot.start()


def stop_http_honeypot():
    """Stop the HTTP honeypot service"""
    http_honeypot.stop()
