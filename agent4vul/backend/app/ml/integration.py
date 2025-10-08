from .model import vulnerability_detector, code_embedding_model
import numpy as np
from sklearn.cluster import DBSCAN
from sklearn.ensemble import IsolationForest
import joblib
import os
import logging

logger = logging.getLogger(__name__)

class MLIntegration:
    def __init__(self):
        self.vulnerability_detector = vulnerability_detector
        self.embedding_model = code_embedding_model
        self.anomaly_detector = IsolationForest(contamination=0.1, random_state=42)
        self.clustering_model = DBSCAN(eps=0.5, min_samples=3)
        
        # Create models directory if it doesn't exist
        os.makedirs("models", exist_ok=True)
        
        # Try to load pre-trained models if they exist
        try:
            self.anomaly_detector = joblib.load("models/anomaly_detector.pkl")
            logger.info("Loaded pre-trained anomaly detection model")
        except:
            logger.info("No pre-trained anomaly detection model found, using default")
    
    def analyze_contract(self, code):
        """
        Perform comprehensive ML analysis on the smart contract
        """
        # Get basic vulnerability detection
        vulnerabilities = self.vulnerability_detector.predict(code)
        
        # Get code embeddings for advanced analysis
        embeddings = self.embedding_model.get_embeddings(code)
        
        # Perform anomaly detection
        anomaly_score = self.detect_anomalies(embeddings)
        
        # Enhance results with anomaly information
        if anomaly_score > 0.8:
            vulnerabilities.append({
                "type": "Unknown Vulnerability Pattern",
                "confidence": float(anomaly_score),
                "severity": "High" if anomaly_score > 0.9 else "Medium",
                "description": "Unusual code pattern detected that may indicate a novel vulnerability"
            })
            
        return vulnerabilities
    
    def detect_anomalies(self, embeddings):
        """
        Detect anomalies in code using the isolation forest model
        """
        # Reshape for sklearn
        embeddings_reshaped = embeddings.reshape(1, -1)
        
        # Get anomaly score (higher means more anomalous)
        anomaly_score = -self.anomaly_detector.score_samples(embeddings_reshaped)[0]
        
        # Normalize to 0-1 range
        normalized_score = min(max(anomaly_score / 2, 0), 1)
        
        return normalized_score
    
    def train_models(self, code_samples):
        """
        Train the ML models on a corpus of code samples
        """
        embeddings_list = []
        
        # Get embeddings for all code samples
        for code in code_samples:
            embeddings = self.embedding_model.get_embeddings(code)
            embeddings_list.append(embeddings)
        
        # Convert to numpy array
        embeddings_array = np.array(embeddings_list)
        
        # Train anomaly detection model
        self.anomaly_detector.fit(embeddings_array)
        
        # Train clustering model
        self.clustering_model.fit(embeddings_array)
        
        # Save trained models
        joblib.dump(self.anomaly_detector, "models/anomaly_detector.pkl")
        
        return {
            "status": "success",
            "message": "Models trained successfully",
            "num_samples": len(code_samples)
        }

# Singleton instance
ml_integration = MLIntegration()