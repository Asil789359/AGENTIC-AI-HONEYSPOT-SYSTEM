"""
Learning Agent
AI agent responsible for continuous learning and model improvement
"""
import asyncio
import os
import pickle
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
import numpy as np
import pandas as pd
from sklearn.model_selection import cross_val_score
from sklearn.metrics import accuracy_score, precision_score, recall_score

from ..config import get_settings
from ..logging_config import get_logger
from ..models import SessionLocal, AttackLog, ThreatPattern

logger = get_logger(__name__)
settings = get_settings()


class LearningAgent:
    """AI Agent for continuous learning and model improvement"""

    def __init__(self):
        self.is_initialized = False
        self.is_running = False
        self.learning_interval = 3600  # 1 hour
        self.min_samples_for_retraining = 100
        self.performance_threshold = 0.8  # Retrain if accuracy drops below this

    async def initialize(self):
        """Initialize the learning agent"""
        try:
            logger.info("Initializing Learning Agent")

            # Validate learning environment
            await self._validate_learning_environment()

            self.is_initialized = True
            logger.info("Learning Agent initialized successfully")

        except Exception as e:
            logger.error(f"Failed to initialize Learning Agent: {e}")
            raise

    async def start(self):
        """Start the learning agent"""
        if not self.is_initialized:
            await self.initialize()

        self.is_running = True
        logger.info("Learning Agent started")

        # Start continuous learning loop
        asyncio.create_task(self._continuous_learning())

    async def stop(self):
        """Stop the learning agent"""
        self.is_running = False
        logger.info("Learning Agent stopped")

    async def _validate_learning_environment(self):
        """Validate the learning environment"""
        # Check if models directory exists
        models_dir = os.path.dirname(settings.threat_detection_model_path)
        if not os.path.exists(models_dir):
            os.makedirs(models_dir)
            logger.info(f"Created models directory: {models_dir}")

        # Check available disk space for model storage
        # This is a basic check - in production you'd want more sophisticated monitoring
        try:
            stat = os.statvfs(models_dir) if hasattr(os, 'statvfs') else None
            if stat:
                free_space = stat.f_bavail * stat.f_frsize / (1024 * 1024 * 1024)  # GB
                if free_space < 1.0:  # Less than 1GB free
                    logger.warning(f"Low disk space for model storage: {free_space:.2f} GB free")
        except Exception:
            pass  # Skip disk space check if not available

    async def _continuous_learning(self):
        """Continuous learning loop"""
        while self.is_running:
            try:
                # Check if retraining is needed
                if await self._should_retrain():
                    await self._perform_retraining()

                # Update threat patterns
                await self._update_threat_patterns()

                # Evaluate model performance
                await self._evaluate_model_performance()

                # Wait for next learning cycle
                await asyncio.sleep(self.learning_interval)

            except Exception as e:
                logger.error(f"Error in continuous learning loop: {e}")
                await asyncio.sleep(self.learning_interval)

    async def _should_retrain(self) -> bool:
        """Determine if model retraining is needed"""
        try:
            db = SessionLocal()

            # Check number of new samples since last training
            last_training_time = await self._get_last_training_time()
            new_samples_count = db.query(AttackLog).filter(
                AttackLog.timestamp > last_training_time
            ).count()

            db.close()

            # Retrain if we have enough new samples
            if new_samples_count >= self.min_samples_for_retraining:
                logger.info(f"Retraining triggered: {new_samples_count} new samples available")
                return True

            # Check model performance degradation
            performance = await self._check_model_performance()
            if performance < self.performance_threshold:
                logger.info(f"Retraining triggered: model performance {performance:.2f} below threshold {self.performance_threshold}")
                return True

            return False

        except Exception as e:
            logger.error(f"Error checking retraining need: {e}")
            return False

    async def _get_last_training_time(self) -> datetime:
        """Get the timestamp of last model training"""
        model_path = settings.threat_detection_model_path

        if os.path.exists(model_path):
            try:
                # Get file modification time
                mod_time = os.path.getmtime(model_path)
                return datetime.fromtimestamp(mod_time)
            except Exception:
                pass

        # Default to 24 hours ago if no model exists
        return datetime.utcnow() - timedelta(hours=24)

    async def _check_model_performance(self) -> float:
        """Check current model performance"""
        try:
            # This is a simplified performance check
            # In production, you'd maintain a validation set
            db = SessionLocal()

            # Get recent attack logs with known threat levels
            recent_logs = db.query(AttackLog).filter(
                AttackLog.timestamp >= datetime.utcnow() - timedelta(hours=24)
            ).limit(100).all()

            db.close()

            if len(recent_logs) < 10:
                return 1.0  # Assume good performance with insufficient data

            # Simple heuristic: check if high-threat attacks are being flagged
            high_threat_logs = [log for log in recent_logs if log.threat_level in ['high', 'critical']]
            correctly_flagged = sum(1 for log in high_threat_logs if log.ai_analysis and
                                  log.ai_analysis.get('predicted_threat_level') in ['high', 'critical'])

            if high_threat_logs:
                accuracy = correctly_flagged / len(high_threat_logs)
                return accuracy
            else:
                return 1.0

        except Exception as e:
            logger.error(f"Error checking model performance: {e}")
            return 1.0

    async def _perform_retraining(self):
        """Perform model retraining with new data"""
        try:
            logger.info("Starting model retraining")

            # Import threat agent for retraining
            from .threat_agent import ThreatDetectionAgent
            threat_agent = ThreatDetectionAgent()

            # Retrain the model
            await threat_agent.retrain_model()

            # Update last training time
            self._update_last_training_time()

            logger.info("Model retraining completed successfully")

        except Exception as e:
            logger.error(f"Error during model retraining: {e}")

    def _update_last_training_time(self):
        """Update the last training timestamp"""
        try:
            training_info_path = os.path.join(
                os.path.dirname(settings.threat_detection_model_path),
                'training_info.pkl'
            )

            training_info = {
                'last_training': datetime.utcnow(),
                'version': '1.0.0'
            }

            with open(training_info_path, 'wb') as f:
                pickle.dump(training_info, f)

        except Exception as e:
            logger.error(f"Error updating training timestamp: {e}")

    async def _update_threat_patterns(self):
        """Update learned threat patterns"""
        try:
            db = SessionLocal()

            # Get recent attack logs
            recent_logs = db.query(AttackLog).filter(
                AttackLog.timestamp >= datetime.utcnow() - timedelta(hours=24)
            ).all()

            # Analyze patterns
            patterns = self._analyze_attack_patterns(recent_logs)

            # Store new patterns
            for pattern in patterns:
                existing_pattern = db.query(ThreatPattern).filter(
                    ThreatPattern.pattern_type == pattern['type'],
                    ThreatPattern.pattern_data == pattern['data']
                ).first()

                if existing_pattern:
                    # Update existing pattern
                    existing_pattern.occurrence_count += 1
                    existing_pattern.last_seen = datetime.utcnow()
                else:
                    # Create new pattern
                    new_pattern = ThreatPattern(
                        pattern_type=pattern['type'],
                        pattern_data=pattern['data'],
                        confidence_score=pattern['confidence'],
                        occurrence_count=1
                    )
                    db.add(new_pattern)

            db.commit()
            db.close()

            logger.info(f"Updated {len(patterns)} threat patterns")

        except Exception as e:
            logger.error(f"Error updating threat patterns: {e}")

    def _analyze_attack_patterns(self, logs: List[AttackLog]) -> List[Dict[str, Any]]:
        """Analyze attack logs to identify patterns"""
        patterns = []

        if not logs:
            return patterns

        # Convert logs to DataFrame for analysis
        df = pd.DataFrame([{
            'source_ip': log.source_ip,
            'service': log.service,
            'attack_type': log.attack_type,
            'threat_level': log.threat_level,
            'timestamp': log.timestamp
        } for log in logs])

        # Pattern 1: Frequent attacker IPs
        ip_counts = df['source_ip'].value_counts()
        frequent_attackers = ip_counts[ip_counts >= 5]  # IPs with 5+ attacks

        for ip, count in frequent_attackers.items():
            patterns.append({
                'type': 'frequent_attacker',
                'data': {'ip': ip, 'attack_count': int(count)},
                'confidence': min(count / 10, 1.0)  # Confidence based on frequency
            })

        # Pattern 2: Service-specific attack patterns
        service_patterns = df.groupby(['service', 'attack_type']).size()

        for (service, attack_type), count in service_patterns.items():
            if count >= 3:  # At least 3 occurrences
                patterns.append({
                    'type': 'service_attack_pattern',
                    'data': {
                        'service': service,
                        'attack_type': attack_type,
                        'occurrences': int(count)
                    },
                    'confidence': min(count / 10, 1.0)
                })

        # Pattern 3: Time-based patterns
        df['hour'] = df['timestamp'].dt.hour
        hourly_patterns = df.groupby(['hour', 'attack_type']).size()

        for (hour, attack_type), count in hourly_patterns.items():
            if count >= 2:  # At least 2 occurrences in this hour
                patterns.append({
                    'type': 'time_based_attack',
                    'data': {
                        'hour': hour,
                        'attack_type': attack_type,
                        'occurrences': int(count)
                    },
                    'confidence': min(count / 5, 1.0)
                })

        return patterns

    async def _evaluate_model_performance(self):
        """Evaluate and log model performance metrics"""
        try:
            db = SessionLocal()

            # Get recent AI analysis results
            recent_logs = db.query(AttackLog).filter(
                AttackLog.ai_analysis.is_not(None),
                AttackLog.timestamp >= datetime.utcnow() - timedelta(hours=24)
            ).limit(500).all()

            db.close()

            if len(recent_logs) < 10:
                return

            # Extract predictions and actuals
            y_true = []
            y_pred = []

            for log in recent_logs:
                if log.ai_analysis:
                    # Convert threat levels to numeric
                    threat_mapping = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}

                    actual = threat_mapping.get(log.threat_level.lower(), 0)
                    predicted = threat_mapping.get(
                        log.ai_analysis.get('predicted_threat_level', 'low').lower(), 0
                    )

                    y_true.append(actual)
                    y_pred.append(predicted)

            if y_true and y_pred:
                # Calculate metrics
                accuracy = accuracy_score(y_true, y_pred)
                precision = precision_score(y_true, y_pred, average='weighted', zero_division=0)
                recall = recall_score(y_true, y_pred, average='weighted', zero_division=0)

                # Log performance
                logger.info(
                    f"Model Performance - Accuracy: {accuracy:.3f}, "
                    f"Precision: {precision:.3f}, Recall: {recall:.3f}"
                )

                # Store performance metrics
                await self._store_performance_metrics(accuracy, precision, recall)

        except Exception as e:
            logger.error(f"Error evaluating model performance: {e}")

    async def _store_performance_metrics(self, accuracy: float, precision: float, recall: float):
        """Store performance metrics for monitoring"""
        try:
            metrics_path = os.path.join(
                os.path.dirname(settings.threat_detection_model_path),
                'performance_metrics.pkl'
            )

            metrics = {
                'timestamp': datetime.utcnow(),
                'accuracy': accuracy,
                'precision': precision,
                'recall': recall
            }

            # Load existing metrics if available
            if os.path.exists(metrics_path):
                with open(metrics_path, 'rb') as f:
                    existing_metrics = pickle.load(f)
                    if not isinstance(existing_metrics, list):
                        existing_metrics = [existing_metrics]
            else:
                existing_metrics = []

            # Add new metrics
            existing_metrics.append(metrics)

            # Keep only last 100 entries
            existing_metrics = existing_metrics[-100:]

            # Save metrics
            with open(metrics_path, 'wb') as f:
                pickle.dump(existing_metrics, f)

        except Exception as e:
            logger.error(f"Error storing performance metrics: {e}")

    async def get_learning_stats(self) -> Dict[str, Any]:
        """Get learning statistics"""
        try:
            stats = {
                'last_training': await self._get_last_training_time(),
                'model_exists': os.path.exists(settings.threat_detection_model_path),
                'current_performance': await self._check_model_performance(),
                'threat_patterns_count': await self._get_threat_patterns_count()
            }

            return stats

        except Exception as e:
            logger.error(f"Error getting learning stats: {e}")
            return {}

    async def _get_threat_patterns_count(self) -> int:
        """Get count of learned threat patterns"""
        try:
            db = SessionLocal()
            count = db.query(ThreatPattern).count()
            db.close()
            return count
        except Exception:
            return 0

    async def force_retraining(self):
        """Force immediate model retraining"""
        logger.info("Forced model retraining initiated")
        await self._perform_retraining()
