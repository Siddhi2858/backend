import joblib
import pandas as pd
import numpy as np
from typing import Dict, List
from app.config import settings
import logging
import os

logger = logging.getLogger(__name__)

class RiskClassifier:
    def __init__(self):
        self.model = None
        self.label_encoders = {}
        self.load_model()
    
    def load_model(self):
        """Load pre-trained model or initialize with default"""
        try:
            if os.path.exists(settings.MODEL_PATH):
                data = joblib.load(settings.MODEL_PATH)
                self.model = data.get('model')
                self.label_encoders = data.get('encoders', {})
                logger.info("ML model loaded successfully")
            else:
                logger.warning("Model file not found, using heuristic fallback")
                self.model = None
        except Exception as e:
            logger.error(f"Error loading model: {e}")
            self.model = None
    
    def extract_features(self, vulnerability: Dict) -> np.ndarray:
        """Extract features from vulnerability for ML prediction"""
        # Encode vulnerability type
        vuln_type = vulnerability.get('vulnerability_type', 'unknown').lower()
        
        # Severity encoding
        severity_map = {'low': 1, 'medium': 2, 'high': 3}
        severity = severity_map.get(vulnerability.get('severity', 'low'), 1)
        
        # Code length feature
        code_length = len(vulnerability.get('code_snippet', ''))
        
        # Keyword-based features
        explanation = vulnerability.get('explanation', '').lower()
        high_risk_keywords = ['sql injection', 'rce', 'remote code', 'command injection', 'xss', 'cross-site']
        medium_risk_keywords = ['hardcoded', 'weak cryptography', 'information disclosure']
        
        high_risk_score = sum(1 for kw in high_risk_keywords if kw in explanation)
        medium_risk_score = sum(1 for kw in medium_risk_keywords if kw in explanation)
        
        features = np.array([
            severity,
            code_length,
            high_risk_score,
            medium_risk_score,
            1 if 'input' in explanation else 0,  # User input involved
            1 if 'auth' in explanation else 0,    # Authentication related
        ]).reshape(1, -1)
        
        return features
    
    def predict_risk(self, vulnerability: Dict) -> Dict:
        """Predict risk level and score for a vulnerability"""
        features = self.extract_features(vulnerability)
        
        if self.model is not None:
            try:
                risk_class = self.model.predict(features)[0]
                risk_proba = self.model.predict_proba(features)[0]
                confidence = float(np.max(risk_proba))
                
                # Map 0,1,2 to Low,Medium,High
                risk_map = {0: 'Low', 1: 'Medium', 2: 'High'}
                risk_level = risk_map.get(risk_class, 'Low')
                
                # Calculate risk score (0-100)
                risk_score = float(risk_class * 33.33 + confidence * 33.33)
                
                return {
                    'risk_classification': risk_level,
                    'risk_score': round(min(risk_score, 100), 2),
                    'confidence': round(confidence, 2)
                }
            except Exception as e:
                logger.error(f"Prediction error: {e}")
        
        # Fallback heuristic
        severity = vulnerability.get('severity', 'low')
        heuristic_map = {
            'high': {'risk_classification': 'High', 'risk_score': 85.0, 'confidence': 0.8},
            'medium': {'risk_classification': 'Medium', 'risk_score': 55.0, 'confidence': 0.7},
            'low': {'risk_classification': 'Low', 'risk_score': 25.0, 'confidence': 0.6}
        }
        return heuristic_map.get(severity, heuristic_map['low'])
    
    def classify_vulnerabilities(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """Add ML-based risk classification to all vulnerabilities"""
        classified = []
        for vuln in vulnerabilities:
            risk_data = self.predict_risk(vuln)
            vuln.update(risk_data)
            classified.append(vuln)
        return classified