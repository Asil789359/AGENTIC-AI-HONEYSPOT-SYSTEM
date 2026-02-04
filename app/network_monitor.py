"""
Network Monitor
Real-time network packet capture and analysis using Scapy
"""
import asyncio
import threading
from typing import Dict, Any, List, Optional, Callable
from datetime import datetime
import time

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
    from scapy.error import Scapy_Exception
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    logger.warning("Scapy not available, network monitoring will be limited")

from ..config import get_settings
from ..logging_config import get_logger
from ..packet_analyzer import PacketAnalyzer
from ..models import PacketAnalysis, SessionLocal

logger = get_logger(__name__)
settings = get_settings()


class NetworkMonitor:
    """Network packet capture and monitoring system"""

    def __init__(self):
        self.is_running = False
        self.capture_thread = None
        self.packet_queue = asyncio.Queue(maxsize=10000)
        self.analyzer = PacketAnalyzer()
        self.callbacks: List[Callable] = []
        self.stats = {
            'packets_captured': 0,
            'packets_processed': 0,
            'packets_dropped': 0,
            'start_time': None,
            'interfaces': []
        }

        # Check Scapy availability
        if not SCAPY_AVAILABLE:
            logger.error("Scapy is required for network monitoring but is not installed")
            raise ImportError("Scapy is required for network monitoring")

    async def start_monitoring(self):
        """Start network monitoring"""
        try:
            logger.info("Starting network monitoring")

            if not SCAPY_AVAILABLE:
                logger.error("Cannot start monitoring: Scapy not available")
                return

            self.stats['start_time'] = datetime.utcnow()
            self.is_running = True

            # Start packet processing task
            asyncio.create_task(self._process_packet_queue())

            # Start packet capture in a separate thread
            self.capture_thread = threading.Thread(
                target=self._capture_packets,
                daemon=True
            )
            self.capture_thread.start()

            logger.info(f"Network monitoring started on interface: {settings.capture_interface}")

        except Exception as e:
            logger.error(f"Failed to start network monitoring: {e}")
            raise

    def stop_monitoring(self):
        """Stop network monitoring"""
        logger.info("Stopping network monitoring")
        self.is_running = False

        if self.capture_thread and self.capture_thread.is_alive():
            self.capture_thread.join(timeout=5)

        logger.info("Network monitoring stopped")

    def _capture_packets(self):
        """Capture packets using Scapy (runs in separate thread)"""
        try:
            # Define packet filter
            packet_filter = self._build_packet_filter()

            # Start packet capture
            sniff(
                iface=settings.capture_interface,
                prn=self._packet_callback,
                filter=packet_filter,
                store=0,  # Don't store packets in memory
                stop_filter=lambda p: not self.is_running
            )

        except Exception as e:
            logger.error(f"Error in packet capture: {e}")

    def _packet_callback(self, packet):
        """Callback function for each captured packet"""
        try:
            if not self.is_running:
                return

            # Convert Scapy packet to our format
            packet_info = self._parse_packet(packet)

            if packet_info:
                # Try to add to queue (non-blocking)
                try:
                    self.packet_queue.put_nowait(packet_info)
                    self.stats['packets_captured'] += 1
                except asyncio.QueueFull:
                    self.stats['packets_dropped'] += 1

        except Exception as e:
            logger.error(f"Error in packet callback: {e}")

    def _parse_packet(self, packet) -> Optional[Dict[str, Any]]:
        """Parse Scapy packet into our internal format"""
        try:
            packet_info = {
                'timestamp': datetime.utcnow(),
                'packet_id': f"{int(time.time() * 1000000)}",
                'length': len(packet),
                'raw_data': bytes(packet)
            }

            # Extract IP layer information
            if IP in packet:
                ip_layer = packet[IP]
                packet_info.update({
                    'source_ip': ip_layer.src,
                    'destination_ip': ip_layer.dst,
                    'protocol': ip_layer.proto,
                    'ttl': ip_layer.ttl,
                    'ip_version': ip_layer.version
                })

                # Extract transport layer information
                if TCP in packet:
                    tcp_layer = packet[TCP]
                    packet_info.update({
                        'source_port': tcp_layer.sport,
                        'destination_port': tcp_layer.dport,
                        'protocol_name': 'TCP',
                        'sequence_number': tcp_layer.seq,
                        'acknowledgment': tcp_layer.ack,
                        'window_size': tcp_layer.window,
                        'flags': self._parse_tcp_flags(tcp_layer.flags)
                    })

                elif UDP in packet:
                    udp_layer = packet[UDP]
                    packet_info.update({
                        'source_port': udp_layer.sport,
                        'destination_port': udp_layer.dport,
                        'protocol_name': 'UDP'
                    })

                elif ICMP in packet:
                    icmp_layer = packet[ICMP]
                    packet_info.update({
                        'protocol_name': 'ICMP',
                        'icmp_type': icmp_layer.type,
                        'icmp_code': icmp_layer.code
                    })

                # Extract payload information
                if Raw in packet:
                    payload = bytes(packet[Raw])
                    packet_info.update({
                        'payload_length': len(payload),
                        'payload_hash': self._calculate_payload_hash(payload),
                        'payload_entropy': self._calculate_entropy(payload)
                    })

            return packet_info

        except Exception as e:
            logger.error(f"Error parsing packet: {e}")
            return None

    def _parse_tcp_flags(self, flags) -> List[str]:
        """Parse TCP flags into a list of flag names"""
        flag_names = []
        flag_mapping = {
            0x01: 'FIN',
            0x02: 'SYN',
            0x04: 'RST',
            0x08: 'PSH',
            0x10: 'ACK',
            0x20: 'URG',
            0x40: 'ECE',
            0x80: 'CWR'
        }

        for flag_value, flag_name in flag_mapping.items():
            if flags & flag_value:
                flag_names.append(flag_name)

        return flag_names

    def _calculate_payload_hash(self, payload: bytes) -> str:
        """Calculate SHA256 hash of payload"""
        import hashlib
        return hashlib.sha256(payload).hexdigest()

    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data"""
        if not data:
            return 0.0

        from collections import Counter
        from math import log2

        byte_counts = Counter(data)
        data_length = len(data)

        entropy = 0.0
        for count in byte_counts.values():
            probability = count / data_length
            entropy -= probability * log2(probability)

        return entropy

    def _build_packet_filter(self) -> str:
        """Build BPF filter for packet capture"""
        filters = []

        # Capture traffic to honeypot ports
        honeypot_ports = []
        if settings.ssh_port:
            honeypot_ports.append(f"port {settings.ssh_port}")
        if settings.http_port:
            honeypot_ports.append(f"port {settings.http_port}")
        if settings.ftp_port:
            honeypot_ports.append(f"port {settings.ftp_port}")

        if honeypot_ports:
            filters.append(f"({' or '.join(honeypot_ports)})")

        # Add protocol filters
        filters.append("(tcp or udp or icmp)")

        # Combine filters
        return " and ".join(filters)

    async def _process_packet_queue(self):
        """Process packets from the queue"""
        while self.is_running:
            try:
                # Get packet from queue
                packet_info = await self.packet_queue.get()

                # Analyze packet
                analysis_result = self.analyzer.analyze_packet(packet_info)

                if analysis_result:
                    # Store analysis result
                    await self._store_packet_analysis(analysis_result)

                    # Check for alerts
                    await self._check_packet_alerts(analysis_result)

                    # Notify callbacks
                    for callback in self.callbacks:
                        try:
                            await callback(analysis_result)
                        except Exception as e:
                            logger.error(f"Error in packet callback: {e}")

                self.stats['packets_processed'] += 1
                self.packet_queue.task_done()

            except Exception as e:
                logger.error(f"Error processing packet queue: {e}")
                await asyncio.sleep(0.1)

    async def _store_packet_analysis(self, analysis_result: Dict[str, Any]):
        """Store packet analysis in database"""
        try:
            db = SessionLocal()

            packet_analysis = PacketAnalysis(
                packet_id=analysis_result['packet_id'],
                timestamp=analysis_result['timestamp'],
                source_ip=analysis_result['features'].get('source_ip', ''),
                destination_ip=analysis_result['features'].get('destination_ip', ''),
                protocol=analysis_result['features'].get('protocol', 0),
                length=analysis_result['features'].get('packet_length', 0),
                flags=analysis_result['features'].get('flags', []),
                payload_hash=analysis_result['features'].get('payload_hash'),
                anomaly_score=analysis_result['anomaly_scores'].get('combined_anomaly', 0.0),
                features=analysis_result['features'],
                is_malicious=analysis_result['anomaly_scores'].get('combined_anomaly', 0.0) > 0.7
            )

            db.add(packet_analysis)
            db.commit()
            db.close()

        except Exception as e:
            logger.error(f"Error storing packet analysis: {e}")

    async def _check_packet_alerts(self, analysis_result: Dict[str, Any]):
        """Check if packet analysis triggers alerts"""
        anomaly_score = analysis_result['anomaly_scores'].get('combined_anomaly', 0.0)

        # High anomaly score alert
        if anomaly_score > 0.8:
            await self._create_packet_alert(analysis_result, "High anomaly packet detected")

        # Port scan detection
        port_scan_likelihood = analysis_result['features'].get('port_scan_likelihood', 0)
        if port_scan_likelihood > 0.5:
            await self._create_packet_alert(analysis_result, "Potential port scan detected")

        # Suspicious payload
        if analysis_result['features'].get('high_entropy_payload', 0) == 1:
            await self._create_packet_alert(analysis_result, "High entropy payload detected")

    async def _create_packet_alert(self, analysis_result: Dict[str, Any], description: str):
        """Create an alert for suspicious packet activity"""
        try:
            from ..alert_system import create_alert

            alert_data = {
                "title": f"Network Anomaly: {description}",
                "description": f"Anomalous network packet detected from {analysis_result['features'].get('source_ip', 'unknown')}",
                "severity": "medium",
                "source": "network_monitor",
                "metadata": {
                    "packet_analysis": analysis_result,
                    "anomaly_score": analysis_result['anomaly_scores'].get('combined_anomaly', 0.0)
                }
            }

            await create_alert(alert_data)

        except Exception as e:
            logger.error(f"Error creating packet alert: {e}")

    def add_callback(self, callback: Callable):
        """Add a callback function for packet processing"""
        self.callbacks.append(callback)

    def remove_callback(self, callback: Callable):
        """Remove a callback function"""
        if callback in self.callbacks:
            self.callbacks.remove(callback)

    def get_stats(self) -> Dict[str, Any]:
        """Get monitoring statistics"""
        stats = dict(self.stats)

        if stats['start_time']:
            uptime = (datetime.utcnow() - stats['start_time']).total_seconds()
            stats['uptime_seconds'] = uptime
            stats['packets_per_second'] = stats['packets_processed'] / max(1, uptime)

        return stats

    def get_ip_stats(self, ip: str) -> Dict[str, Any]:
        """Get statistics for a specific IP address"""
        return self.analyzer.get_ip_statistics(ip)

    async def export_capture_data(self, hours: int = 1) -> List[Dict[str, Any]]:
        """Export captured packet data for analysis"""
        try:
            db = SessionLocal()

            from ..models import PacketAnalysis
            from datetime import timedelta

            cutoff_time = datetime.utcnow() - timedelta(hours=hours)

            packets = db.query(PacketAnalysis).filter(
                PacketAnalysis.timestamp >= cutoff_time
            ).all()

            db.close()

            return [{
                'packet_id': p.packet_id,
                'timestamp': p.timestamp,
                'source_ip': p.source_ip,
                'destination_ip': p.destination_ip,
                'protocol': p.protocol,
                'length': p.length,
                'anomaly_score': p.anomaly_score,
                'is_malicious': p.is_malicious,
                'features': p.features
            } for p in packets]

        except Exception as e:
            logger.error(f"Error exporting capture data: {e}")
            return []


# Global network monitor instance
network_monitor = NetworkMonitor()


async def start_monitoring():
    """Start the network monitoring service"""
    await network_monitor.start_monitoring()


def stop_monitoring():
    """Stop the network monitoring service"""
    network_monitor.stop_monitoring()
