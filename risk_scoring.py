import pandas as pd
import numpy as np

def score_alert_risk(row: pd.Series) -> dict:
    """
    Calculates a business-context security risk score and severity classification.
    
    Inputs:
        row: A row containing both original log metadata and ML anomaly outputs:
             - bytes_transferred, status, user_name, port, action, protocol
             - anomaly_flag, anomaly_score
             
    Outputs:
        dict:
            - risk_score: Float value from 0.0 (benign) to 10.0 (severe).
            - risk_level: 'Low', 'Medium', or 'High'.
            - risk_reasons: Semicolon-separated list of triggering heuristic rules.
    """
    base_score = float(row["anomaly_score"]) * 4.0  # Isolation Forest anomaly score provides up to 4.0 base score
    reasons = []
    
    if row["anomaly_flag"] == 1:
        reasons.append("ML Anomaly Detected")
        base_score += 1.5
        
    # Heuristic 1: High volume data exfiltration indicator
    # e.g., > 10MB in a single action
    if row["bytes_transferred"] > 10_000_000:
        if row["action"] in ["network_connection", "file_access"]:
            base_score += 3.0
            reasons.append("Extreme Data Transfer Size (>10MB)")
            
    # Heuristic 2: Privileged user failures
    if row["is_failure"] == 1:
        if row["is_privileged_user"] == 1:
            base_score += 2.5
            reasons.append("Failed Action by Privileged User")
        else:
            base_score += 1.0
            reasons.append("Failed Action")
            
    # Heuristic 3: Sensitive admin port probe
    # SSH (22), RDP (3389), Database ports (3306, 1433)
    if row["port"] in [22, 3389, 3306, 1433]:
        base_score += 1.5
        reasons.append(f"Interaction with Sensitive Port ({row['port']})")
        
    # Heuristic 4: Critical admin actions at off-hours
    if row["is_off_hours"] == 1:
        if row["is_privileged_user"] == 1:
            base_score += 2.0
            reasons.append("Off-Hours Action by Admin/Developer")
        else:
            base_score += 0.5
            reasons.append("Off-Hours Activity")

    # Caps the score to a 0.0 - 10.0 scale
    final_score = round(min(max(base_score, 0.0), 10.0), 2)
    
    # Classify severity levels
    if final_score >= 7.0:
        level = "High"
    elif final_score >= 4.0:
        level = "Medium"
    else:
        level = "Low"
        
    if not reasons:
        reasons.append("Routine Activity")
        
    return {
        "risk_score": final_score,
        "risk_level": level,
        "risk_reasons": "; ".join(reasons)
    }

def process_risk_scoring(df_cleaned: pd.DataFrame, df_features: pd.DataFrame, 
                         anomaly_flags: np.ndarray, anomaly_scores: np.ndarray) -> pd.DataFrame:
    """
    Enriches processed events with structured risk classifications.
    
    Inputs:
        df_cleaned: Parsed raw log dataframe.
        df_features: Engineered numerical feature dataframe.
        anomaly_flags: Binary prediction array from the ML layer.
        anomaly_scores: Continuous anomaly probability/severity score array.
        
    Outputs:
        pd.DataFrame: Completed alerts list containing all metadata and risk ratings.
    """
    # Create a unified temporary dataframe for easy row-by-row scoring
    temp_df = df_cleaned.copy()
    temp_df["anomaly_flag"] = anomaly_flags
    temp_df["anomaly_score"] = anomaly_scores
    temp_df["is_off_hours"] = df_features["is_off_hours"]
    temp_df["is_privileged_user"] = df_features["is_privileged_user"]
    temp_df["is_failure"] = df_features["is_failure"]
    
    # Apply risk scoring engine
    risk_results = temp_df.apply(score_alert_risk, axis=1)
    
    # Unpack outputs back into the cleaned dataframe
    df_scored = df_cleaned.copy()
    df_scored["anomaly_flag"] = anomaly_flag_bool = anomaly_flags.astype(bool)
    df_scored["anomaly_score"] = np.round(anomaly_scores, 4)
    df_scored["risk_score"] = [r["risk_score"] for r in risk_results]
    df_scored["risk_level"] = [r["risk_level"] for r in risk_results]
    df_scored["risk_reasons"] = [r["risk_reasons"] for r in risk_results]
    
    return df_scored

if __name__ == "__main__":
    from log_generator import generate_logs
    from data_processing import preprocess_logs
    from ml_detection import SecurityAnomalyDetector
    
    raw_df = generate_logs(num_normal=100, num_anomalies=2)
    df_cleaned, df_features = preprocess_logs(raw_df)
    
    detector = SecurityAnomalyDetector(contamination=0.05)
    flags, scores = detector.predict_unsupervised(df_features)
    
    scored_df = process_risk_scoring(df_cleaned, df_features, flags, scores)
    print(scored_df[["timestamp", "action", "risk_score", "risk_level", "risk_reasons"]].head(20))
    print("\nRisk Level Counts:")
    print(scored_df["risk_level"].value_counts())
