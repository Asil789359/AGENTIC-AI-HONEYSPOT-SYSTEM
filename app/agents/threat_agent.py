"""
Threat Detection Agent
AI agent responsible for analyzing attack logs and detecting threats using machine learning
"""
import asyncio
import pickle
import os
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

from ..config import get_settings
from ..logging_config import get_logger
from ..models import (
    AttackLog,
    ThreatPattern,
    AIThreatAnalysis,
    SessionLocal,
    ThreatLevel,
    AttackType
)

logger = get_logger(__name__)
settings = get_settings()


class ThreatDetectionAgent:
    """AI Agent for threat detection and analysis"""

    def __init__(self):
        self.model = None
        self.anomaly_detector = None
        self.label_encoders = {}
        self.scaler = StandardScaler()
        self.is_initialized = False
        self.is_running = False
        self.analysis_interval = 30  # seconds

    async def initialize(self):
        """Initialize the threat detection agent"""
        try:
            logger.info("Initializing Threat Detection Agent")

            # Load or train the model
            await self._load_or_train_model()

            # Initialize anomaly detector
            self.anomaly_detector = IsolationForest(
                contamination=0.1,
                random_state=42
            )

            self.is_initialized = True
            logger.info("Threat Detection Agent initialized successfully")

        except Exception as e:
            logger.error(f"Failed to initialize Threat Detection Agent: {e}")
            raise

    async def start(self):
        """Start the threat detection agent"""
        if not self.is_initialized:
            await self.initialize()

        self.is_running = True
        logger.info("Threat Detection Agent started")

        # Start periodic analysis
        asyncio.create_task(self._periodic_analysis())

    async def stop(self):
        """Stop the threat detection agent"""
        self.is_running = False
        logger.info("Threat Detection Agent stopped")

    async def _load_or_train_model(self):
        """Load existing model or train a new one"""
        model_path = settings.threat_detection_model_path

        if os.path.exists(model_path):
            try:
                with open(model_path, 'rb') as f:
                    model_data = pickle.load(f)
                    self.model = model_data['model']
                    self.label_encoders = model_data['encoders']
                    self.scaler = model_data['scaler']
                logger.info(f"Loaded existing threat detection model from {model_path}")
                return
            except Exception as e:
                logger.warning(f"Failed to load existing model: {e}")

        # Train new model
        logger.info("Training new threat detection model")
        await self._train_model()

    async def _train_model(self):
        """Train the threat detection model"""
        try:
            # Get training data from database
            db = SessionLocal()
            logs = db.query(AttackLog).limit(10000).all()  # Use recent logs for training
            db.close()

            if len(logs) < 100:
                logger.warning("Insufficient data for training, using synthetic data")
                features, labels = self._generate_synthetic_training_data()
            else:
                features, labels = self._prepare_training_data(logs)

            if len(features) == 0:
                logger.error("No training data available")
                return

            # Split data
            X_train, X_test, y_train, y_test = train_test_split(
                features, labels, test_size=0.2, random_state=42
            )

            # Train model
            self.model = RandomForestClassifier(
                n_estimators=100,
                max_depth=10,
                random_state=42
            )

            self.model.fit(X_train, y_train)

            # Evaluate model
            y_pred = self.model.predict(X_test)
            logger.info("Model training completed")
            logger.info(f"Classification Report:\n{classification_report(y_test, y_pred)}")

            # Save model
            model_data = {
                'model': self.model,
                'encoders': self.label_encoders,
                'scaler': self.scaler
            }

            os.makedirs(os.path.dirname(settings.threat_detection_model_path), exist_ok=True)
            with open(settings.threat_detection_model_path, 'wb') as f:
                pickle.dump(model_data, f)

            logger.info(f"Model saved to {settings.threat_detection_model_path}")

        except Exception as e:
            logger.error(f"Failed to train model: {e}")

    def _generate_synthetic_training_data(self) -> tuple:
        """Generate synthetic training data for initial model"""
        np.random.seed(42)

        # Generate synthetic attack patterns
        n_samples = 1000

        features = []
        labels = []

        for _ in range(n_samples):
            # Random features
            source_port = np.random.randint(1024, 65535)
            dest_port = np.random.choice([22, 80, 443, 21, 3306, 3389])
            packet_count = np.random.randint(1, 100)
            data_size = np.random.randint(0, 10000)
            time_of_day = np.random.randint(0, 24)

            features.append([
                source_port, dest_port, packet_count, data_size, time_of_day
            ])

            # Random threat level (weighted towards low/medium)
            threat_weights = [0.7, 0.2, 0.08, 0.02]  # LOW, MEDIUM, HIGH, CRITICAL
            threat_level = np.random.choice([0, 1, 2, 3], p=threat_weights)
            labels.append(threat_level)

        return np.array(features), np.array(labels)

    def _prepare_training_data(self, logs: List[AttackLog]) -> tuple:
        """Prepare training data from attack logs"""
        features = []
        labels = []

        for log in logs:
            try:
                # Extract features
                source_port = log.source_port or 0
                dest_port = log.destination_port or 0
                packet_count = 1  # Simplified
                data_size = len(log.payload or "") + len(log.response or "")
                time_of_day = log.timestamp.hour if log.timestamp else 12

                features.append([
                    source_port, dest_port, packet_count, data_size, time_of_day
                ])

                # Convert threat level to numeric
                threat_mapping = {
                    'low': 0,
                    'medium': 1,
                    'high': 2,
                    'critical': 3
                }
                threat_level = threat_mapping.get(log.threat_level.lower(), 0)
                labels.append(threat_level)

            except Exception as e:
                logger.warning(f"Error processing log for training: {e}")
                continue

        return np.array(features), np.array(labels)

    async def analyze_attack_log(self, attack_log: AttackLog) -> AIThreatAnalysis:
        """Analyze a single attack log using AI"""
        try:
            # Extract features
            features = self._extract_features(attack_log)
            features_scaled = self.scaler.transform([features])

            # Get model prediction
            threat_prediction = self.model.predict(features_scaled)[0]
            threat_probabilities = self.model.predict_proba(features_scaled)[0]

            # Convert back to threat level
            threat_levels = ['low', 'medium', 'high', 'critical']
            predicted_threat = threat_levels[threat_prediction]

            # Get feature importance
            feature_importance = dict(zip(
                ['source_port', 'dest_port', 'packet_count', 'data_size', 'time_of_day'],
                self.model.feature_importances_
            ))

            # Determine recommended actions
            recommended_actions = self._get_recommended_actions(predicted_threat, attack_log)

            # Create analysis result
            analysis = AIThreatAnalysis(
                analysis_id=str(uuid4()),
                timestamp=datetime.utcnow(),
                attack_log_id=str(attack_log.id),
                model_version="1.0.0",
                confidence_score=float(max(threat_probabilities)),
                predicted_threat_level=ThreatLevel(predicted_threat),
                attack_vector=self._determine_attack_vector(attack_log),
                recommended_actions=recommended_actions,
                explanation=self._generate_explanation(predicted_threat, feature_importance),
                feature_importance=feature_importance
            )

            return analysis

        except Exception as e:
            logger.error(f"Error analyzing attack log: {e}")
            # Return default analysis
            return AIThreatAnalysis(
                analysis_id=str(uuid4()),
                timestamp=datetime.utcnow(),
                attack_log_id=str(attack_log.id),
                model_version="1.0.0",
                confidence_score=0.5,
                predicted_threat_level=ThreatLevel.LOW,
                attack_vector="unknown",
                recommended_actions=["log", "monitor"],
                explanation="Analysis failed, using default classification",
                feature_importance={}
            )

    def _extract_features(self, attack_log: AttackLog) -> List[float]:
        """Extract features from attack log for model input"""
        source_port = attack_log.source_port or 0
        dest_port = attack_log.destination_port or 0
        packet_count = 1  # Simplified
        data_size = len(attack_log.payload or "") + len(attack_log.response or "")
        time_of_day = attack_log.timestamp.hour if attack_log.timestamp else 12

        return [source_port, dest_port, packet_count, data_size, time_of_day]

    def _get_recommended_actions(self, threat_level: str, attack_log: AttackLog) -> List[str]:
        """Get recommended actions based on threat level"""
        actions = ["log"]

        if threat_level in ['high', 'critical']:
            actions.extend(["alert", "block_ip", "notify_admin"])
        elif threat_level == 'medium':
            actions.extend(["alert", "monitor_closely"])

        # Service-specific actions
        if attack_log.service == 'ssh':
            actions.append("strengthen_ssh_security")
        elif attack_log.service == 'http':
            actions.append("review_web_security")
        elif attack_log.service == 'ftp':
            actions.append("disable_ftp_access")

        return actions

    def _determine_attack_vector(self, attack_log: AttackLog) -> str:
        """Determine the attack vector"""
        if attack_log.attack_type == 'ssh_bruteforce':
            return "brute_force"
        elif attack_log.attack_type == 'http_injection':
            return "web_attack"
        elif attack_log.attack_type == 'ftp_anonymous':
            return "protocol_exploit"
        else:
            return "unknown"

    def _generate_explanation(self, threat_level: str, feature_importance: Dict[str, float]) -> str:
        """Generate human-readable explanation"""
        top_features = sorted(feature_importance.items(), key=lambda x: x[1], reverse=True)[:3]

        explanation = f"Predicted threat level: {threat_level.upper()}. "
        explanation += f"Key indicators: {', '.join([f'{k} ({v:.2f})' for k, v in top_features])}"

        return explanation

    async def _periodic_analysis(self):
        """Perform periodic analysis of recent attack logs"""
        while self.is_running:
            try:
                await self._analyze_recent_logs()
                await asyncio.sleep(self.analysis_interval)
            except Exception as e:
                logger.error(f"Error in periodic analysis: {e}")
                await asyncio.sleep(self.analysis_interval)

    async def _analyze_recent_logs(self):
        """Analyze recent attack logs that haven't been analyzed yet"""
        try:
            db = SessionLocal()

            # Get recent logs without AI analysis
            recent_logs = db.query(AttackLog).filter(
                AttackLog.ai_analysis.is_(None),
                AttackLog.timestamp >= datetime.utcnow() - timedelta(hours=1)
            ).limit(50).all()

            for log in recent_logs:
                # Perform AI analysis
                analysis = await self.analyze_attack_log(log)

                # Store analysis result
                log.ai_analysis = analysis.dict()
                db.commit()

                # Check if we need to create an alert
                if analysis.predicted_threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
                    await self._create_alert(log, analysis)

            db.close()

        except Exception as e:
            logger.error(f"Error analyzing recent logs: {e}")

    async def _create_alert(self, attack_log: AttackLog, analysis: AIThreatAnalysis):
        """Create an alert for high-threat attacks"""
        try:
            from ..alert_system import create_alert

            alert_data = {
                "title": f"High Threat Detected: {analysis.attack_vector}",
                "description": f"AI detected {analysis.predicted_threat_level.value} threat from {attack_log.source_ip}",
                "severity": analysis.predicted_threat_level.value,
                "source": "ai_agent",
                "attack_log_ids": [str(attack_log.id)],
                "metadata": {
                    "ai_analysis": analysis.dict(),
                    "confidence": analysis.confidence_score
                }
            }

            await create_alert(alert_data)

        except Exception as e:
            logger.error(f"Error creating alert: {e}")

    async def retrain_model(self):
        """Retrain the model with new data"""
        logger.info("Retraining threat detection model")
        await self._train_model()
        logger.info("Model retraining completed")
