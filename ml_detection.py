import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split

class SecurityAnomalyDetector:
    """
    ML Detection Layer that wraps scikit-learn models for security anomaly detection.
    Uses Isolation Forest as the main unsupervised model and supports a Random Forest baseline.
    """
    def __init__(self, contamination: float = 0.05):
        """
        Inputs:
            contamination: Expected proportion of anomalies/attacks in the dataset.
        """
        self.contamination = contamination
        self.iso_forest = IsolationForest(
            contamination=self.contamination,
            random_state=42,
            n_estimators=100
        )
        self.rf_baseline = RandomForestClassifier(
            n_estimators=100,
            random_state=42
        )
        self.is_iso_fitted = False
        self.is_rf_fitted = False

    def fit_unsupervised(self, X: pd.DataFrame):
        """
        Fits the Isolation Forest model on normal or mixed corporate operational logs.
        
        Inputs:
            X: Numerical feature DataFrame (from preprocessing).
        """
        self.iso_forest.fit(X)
        self.is_iso_fitted = True

    def predict_unsupervised(self, X: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        """
        Identifies logs that are statistical anomalies.
        
        Inputs:
            X: Numerical feature DataFrame.
            
        Outputs:
            Tuple:
                - anomaly_flags: 1 for anomalous behavior, 0 for normal.
                - anomaly_scores: Float value (0.0 to 1.0) indicating anomaly severity.
        """
        if not self.is_iso_fitted:
            # Fallback fit
            self.fit_unsupervised(X)
            
        # Isolation Forest: -1 for anomaly, 1 for normal
        preds = self.iso_forest.predict(X)
        anomaly_flags = np.where(preds == -1, 1, 0)
        
        # Raw decision score (lower values are more anomalous)
        # We transform it so that a higher score (approaching 1.0) means highly anomalous.
        raw_scores = self.iso_forest.decision_function(X)
        # Normalize/scale to a range [0, 1] for convenient downstream ingestion
        # Normal decision_function ranges from negative (anomalous) to positive (normal)
        min_val, max_val = -0.5, 0.5
        scaled_scores = 1.0 - ((raw_scores - min_val) / (max_val - min_val))
        anomaly_scores = np.clip(scaled_scores, 0.0, 1.0)
        
        return anomaly_flags, anomaly_scores

    def fit_supervised_baseline(self, X: pd.DataFrame, y: pd.Series):
        """
        Trains a Random Forest classifier as a supervised baseline for comparison.
        
        Inputs:
            X: Numerical feature DataFrame.
            y: Binary target labels (1 = confirmed threat, 0 = normal).
        """
        self.rf_baseline.fit(X, y)
        self.is_rf_fitted = True

    def predict_supervised_baseline(self, X: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        """
        Predicts threats using the supervised baseline.
        
        Inputs:
            X: Numerical feature DataFrame.
            
        Outputs:
            Tuple:
                - threat_flags: 1 for threat, 0 for normal.
                - threat_probs: Probability of being a threat (0.0 to 1.0).
        """
        if not self.is_rf_fitted:
            raise ValueError("Supervised Random Forest baseline model has not been fitted yet!")
            
        threat_flags = self.rf_baseline.predict(X)
        threat_probs = self.rf_baseline.predict_proba(X)[:, 1]
        
        return threat_flags, threat_probs

if __name__ == "__main__":
    from log_generator import generate_logs
    from data_processing import preprocess_logs
    
    # 1. Gen & parse data
    raw_df = generate_logs(num_normal=200, num_anomalies=4)
    df_cleaned, df_features = preprocess_logs(raw_df)
    
    # 2. Test Anomaly Detection
    detector = SecurityAnomalyDetector(contamination=0.04)
    detector.fit_unsupervised(df_features)
    flags, scores = detector.predict_unsupervised(df_features)
    
    print("Isolation Forest Flags distribution:", pd.Series(flags).value_counts())
    print("Avg anomaly score for flagged items:", scores[flags == 1].mean())
    print("Avg anomaly score for normal items:", scores[flags == 0].mean())
