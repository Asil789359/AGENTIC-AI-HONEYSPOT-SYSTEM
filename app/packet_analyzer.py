"""
Packet Analyzer
Advanced packet analysis and feature extraction for AI models
"""
import asyncio
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timedelta
import hashlib
import re
from collections import defaultdict, Counter

from ..config import get_settings
from ..logging_config import get_logger

logger = get_logger(__name__)
settings = get_settings()


class PacketAnalyzer:
    """Advanced packet analysis and feature extraction"""

    def __init__(self):
        self.feature_extractors = {
            'basic': self._extract_basic_features,
            'temporal': self._extract_temporal_features,
            'behavioral': self._extract_behavioral_features,
            'payload': self._extract_payload_features,
            'statistical': self._extract_statistical_features
        }

        # Cache for temporal analysis
        self.packet_history = defaultdict(list)
        self.ip_stats = defaultdict(lambda: {
            'packet_count': 0,
            'byte_count': 0,
            'first_seen': None,
            'last_seen': None,
            'ports_accessed': set(),
            'protocols_used': set()
        })

    def analyze_packet(self, packet_info: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze packet and extract comprehensive features"""
        try:
            features = {}

            # Extract features from all analyzers
            for analyzer_name, analyzer_func in self.feature_extractors.items():
                try:
                    analyzer_features = analyzer_func(packet_info)
                    features.update(analyzer_features)
                except Exception as e:
                    logger.error(f"Error in {analyzer_name} analysis: {e}")

            # Update internal state
            self._update_packet_history(packet_info)

            # Calculate anomaly scores
            anomaly_scores = self._calculate_anomaly_scores(packet_info, features)

            return {
                'packet_id': packet_info.get('packet_id', str(hash(str(packet_info)))),
                'timestamp': packet_info.get('timestamp', datetime.utcnow()),
                'features': features,
                'anomaly_scores': anomaly_scores,
                'analysis_metadata': {
                    'analyzer_version': '1.0.0',
                    'feature_count': len(features),
                    'analysis_time': datetime.utcnow()
                }
            }

        except Exception as e:
            logger.error(f"Error analyzing packet: {e}")
            return {}

    def _extract_basic_features(self, packet_info: Dict[str, Any]) -> Dict[str, Any]:
        """Extract basic packet features"""
        features = {}

        # Network layer features
        features['source_ip'] = packet_info.get('source_ip', '')
        features['destination_ip'] = packet_info.get('destination_ip', '')
        features['protocol'] = packet_info.get('protocol', 0)
        features['packet_length'] = packet_info.get('length', 0)

        # Transport layer features
        features['source_port'] = packet_info.get('source_port', 0)
        features['destination_port'] = packet_info.get('destination_port', 0)

        # TCP-specific features
        flags = packet_info.get('flags', [])
        features['tcp_syn'] = 1 if 'SYN' in flags else 0
        features['tcp_ack'] = 1 if 'ACK' in flags else 0
        features['tcp_rst'] = 1 if 'RST' in flags else 0
        features['tcp_fin'] = 1 if 'FIN' in flags else 0
        features['tcp_psh'] = 1 if 'PSH' in flags else 0
        features['tcp_urg'] = 1 if 'URG' in flags else 0

        # Port classification
        features['dest_port_is_honeypot'] = 1 if features['destination_port'] in [
            settings.ssh_port, settings.http_port, settings.ftp_port
        ] else 0

        # IP address features
        features['source_ip_class'] = self._classify_ip_address(features['source_ip'])
        features['dest_ip_class'] = self._classify_ip_address(features['destination_ip'])

        return features

    def _extract_temporal_features(self, packet_info: Dict[str, Any]) -> Dict[str, Any]:
        """Extract temporal features"""
        features = {}
        source_ip = packet_info.get('source_ip', '')

        if source_ip in self.ip_stats:
            stats = self.ip_stats[source_ip]

            # Time-based features
            current_time = packet_info.get('timestamp', datetime.utcnow())
            if stats['first_seen']:
                time_since_first = (current_time - stats['first_seen']).total_seconds()
                features['time_since_first_packet'] = time_since_first

            if stats['last_seen']:
                time_since_last = (current_time - stats['last_seen']).total_seconds()
                features['time_since_last_packet'] = time_since_last

            # Rate features (packets per second)
            if time_since_first and time_since_first > 0:
                features['packet_rate'] = stats['packet_count'] / time_since_first

            # Burst detection
            recent_packets = [p for p in self.packet_history[source_ip]
                            if (current_time - p['timestamp']).total_seconds() < 60]
            features['packets_last_minute'] = len(recent_packets)

        return features

    def _extract_behavioral_features(self, packet_info: Dict[str, Any]) -> Dict[str, Any]:
        """Extract behavioral features"""
        features = {}
        source_ip = packet_info.get('source_ip', '')

        if source_ip in self.ip_stats:
            stats = self.ip_stats[source_ip]

            # Port scanning detection
            features['unique_ports_accessed'] = len(stats['ports_accessed'])
            features['unique_protocols_used'] = len(stats['protocols_used'])

            # Protocol diversity
            features['protocol_diversity'] = len(stats['protocols_used']) / max(1, stats['packet_count'])

            # Connection patterns
            features['port_scan_likelihood'] = min(1.0, len(stats['ports_accessed']) / 10)

        # Packet size patterns
        packet_length = packet_info.get('length', 0)
        features['packet_size_category'] = self._categorize_packet_size(packet_length)

        # Flag combinations
        flags = packet_info.get('flags', [])
        features['suspicious_flag_combo'] = 1 if self._is_suspicious_flag_combo(flags) else 0

        return features

    def _extract_payload_features(self, packet_info: Dict[str, Any]) -> Dict[str, Any]:
        """Extract payload-based features"""
        features = {}

        # Payload analysis
        payload_length = packet_info.get('payload_length', 0)
        features['has_payload'] = 1 if payload_length > 0 else 0
        features['payload_length'] = payload_length

        # Payload hash for duplicate detection
        payload_hash = packet_info.get('payload_hash')
        if payload_hash:
            features['payload_hash'] = payload_hash
            features['payload_hash_frequency'] = self._get_payload_hash_frequency(payload_hash)

        # Entropy analysis
        payload_entropy = packet_info.get('features', {}).get('payload_entropy', 0)
        features['payload_entropy'] = payload_entropy
        features['high_entropy_payload'] = 1 if payload_entropy > 7.0 else 0

        # Content analysis (if payload is available)
        # Note: In a real implementation, you'd need access to the actual payload
        features['contains_suspicious_strings'] = 0  # Placeholder

        return features

    def _extract_statistical_features(self, packet_info: Dict[str, Any]) -> Dict[str, Any]:
        """Extract statistical features"""
        features = {}
        source_ip = packet_info.get('source_ip', '')

        # Global statistics
        all_packets = []
        for ip_packets in self.packet_history.values():
            all_packets.extend(ip_packets)

        if all_packets:
            # Packet length statistics
            lengths = [p.get('length', 0) for p in all_packets]
            features['packet_length_mean'] = sum(lengths) / len(lengths)
            features['packet_length_std'] = self._calculate_std(lengths)

            # Protocol distribution
            protocols = [p.get('protocol', 0) for p in all_packets]
            features['protocol_diversity_global'] = len(set(protocols)) / len(protocols) if protocols else 0

        # IP-specific statistics
        if source_ip in self.packet_history:
            ip_packets = self.packet_history[source_ip]
            if ip_packets:
                lengths = [p.get('length', 0) for p in ip_packets]
                features['ip_packet_length_mean'] = sum(lengths) / len(lengths)
                features['ip_packet_length_std'] = self._calculate_std(lengths)

        return features

    def _calculate_anomaly_scores(self, packet_info: Dict[str, Any], features: Dict[str, Any]) -> Dict[str, float]:
        """Calculate anomaly scores for different aspects"""
        scores = {}

        # Length-based anomaly
        packet_length = features.get('packet_length', 0)
        length_mean = features.get('packet_length_mean', 500)
        length_std = features.get('packet_length_std', 100)

        if length_std > 0:
            scores['length_anomaly'] = abs(packet_length - length_mean) / length_std
        else:
            scores['length_anomaly'] = 0.0

        # Rate-based anomaly
        packet_rate = features.get('packet_rate', 0)
        scores['rate_anomaly'] = min(1.0, packet_rate / 100)  # Normalize

        # Behavioral anomaly
        port_scan_likelihood = features.get('port_scan_likelihood', 0)
        scores['behavioral_anomaly'] = port_scan_likelihood

        # Payload anomaly
        entropy = features.get('payload_entropy', 0)
        scores['payload_anomaly'] = min(1.0, entropy / 8.0)

        # Combined anomaly score
        weights = {
            'length_anomaly': 0.2,
            'rate_anomaly': 0.3,
            'behavioral_anomaly': 0.3,
            'payload_anomaly': 0.2
        }

        scores['combined_anomaly'] = sum(
            scores.get(key, 0) * weight for key, weight in weights.items()
        )

        return scores

    def _update_packet_history(self, packet_info: Dict[str, Any]):
        """Update internal packet history and statistics"""
        source_ip = packet_info.get('source_ip', '')
        timestamp = packet_info.get('timestamp', datetime.utcnow())

        # Update packet history (keep last 1000 packets per IP)
        if source_ip not in self.packet_history:
            self.packet_history[source_ip] = []

        self.packet_history[source_ip].append(packet_info)
        if len(self.packet_history[source_ip]) > 1000:
            self.packet_history[source_ip] = self.packet_history[source_ip][-1000:]

        # Update IP statistics
        stats = self.ip_stats[source_ip]
        stats['packet_count'] += 1
        stats['byte_count'] += packet_info.get('length', 0)

        if stats['first_seen'] is None:
            stats['first_seen'] = timestamp
        stats['last_seen'] = timestamp

        # Update port and protocol tracking
        dest_port = packet_info.get('destination_port')
        if dest_port:
            stats['ports_accessed'].add(dest_port)

        protocol = packet_info.get('protocol')
        if protocol:
            stats['protocols_used'].add(protocol)

    def _classify_ip_address(self, ip: str) -> str:
        """Classify IP address type"""
        if not ip:
            return 'unknown'

        try:
            octets = ip.split('.')
            if len(octets) != 4:
                return 'ipv6'  # Assuming IPv6 if not 4 octets

            first_octet = int(octets[0])

            if first_octet == 10:
                return 'private_class_a'
            elif first_octet == 172 and 16 <= int(octets[1]) <= 31:
                return 'private_class_b'
            elif first_octet == 192 and int(octets[1]) == 168:
                return 'private_class_c'
            elif first_octet == 127:
                return 'loopback'
            elif 224 <= first_octet <= 239:
                return 'multicast'
            else:
                return 'public'

        except (ValueError, IndexError):
            return 'invalid'

    def _categorize_packet_size(self, length: int) -> int:
        """Categorize packet size"""
        if length < 64:
            return 0  # runt
        elif length <= 576:
            return 1  # small
        elif length <= 1500:
            return 2  # normal
        elif length <= 9000:
            return 3  # jumbo
        else:
            return 4  # oversized

    def _is_suspicious_flag_combo(self, flags: List[str]) -> bool:
        """Check if TCP flag combination is suspicious"""
        suspicious_combos = [
            ['SYN', 'FIN'],  # Christmas tree
            ['SYN', 'FIN', 'PSH', 'URG'],  # All flags set
            ['RST', 'FIN'],  # Invalid combo
        ]

        return any(set(combo).issubset(set(flags)) for combo in suspicious_combos)

    def _get_payload_hash_frequency(self, payload_hash: str) -> int:
        """Get frequency of payload hash across all packets"""
        if not payload_hash:
            return 0

        count = 0
        for ip_packets in self.packet_history.values():
            for packet in ip_packets:
                if packet.get('payload_hash') == payload_hash:
                    count += 1

        return count

    def _calculate_std(self, values: List[float]) -> float:
        """Calculate standard deviation"""
        if len(values) <= 1:
            return 0.0

        mean = sum(values) / len(values)
        variance = sum((x - mean) ** 2 for x in values) / len(values)
        return variance ** 0.5

    def get_ip_statistics(self, ip: str) -> Dict[str, Any]:
        """Get statistics for a specific IP address"""
        if ip in self.ip_stats:
            stats = dict(self.ip_stats[ip])
            stats['ports_accessed'] = list(stats['ports_accessed'])
            stats['protocols_used'] = list(stats['protocols_used'])
            return stats
        return {}

    def clear_old_data(self, max_age_hours: int = 24):
        """Clear old packet data"""
        cutoff_time = datetime.utcnow() - timedelta(hours=max_age_hours)

        # Clear old packet history
        for ip in list(self.packet_history.keys()):
            self.packet_history[ip] = [
                p for p in self.packet_history[ip]
                if p.get('timestamp', datetime.min) > cutoff_time
            ]

            # Remove IP entirely if no recent packets
            if not self.packet_history[ip]:
                del self.packet_history[ip]
                if ip in self.ip_stats:
                    del self.ip_stats[ip]

        logger.info(f"Cleared old packet data older than {max_age_hours} hours")

    def export_features_for_training(self, hours: int = 24) -> List[Dict[str, Any]]:
        """Export features for model training"""
        cutoff_time = datetime.utcnow() - timedelta(hours=hours)
        training_data = []

        for ip_packets in self.packet_history.values():
            for packet in ip_packets:
                if packet.get('timestamp', datetime.min) > cutoff_time:
                    # This would be used to create labeled training data
                    training_data.append({
                        'features': self.analyze_packet(packet),
                        'label': 'unknown'  # Would need manual labeling
                    })

        return training_data
