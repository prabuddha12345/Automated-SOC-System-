import pandas as pd
from log_generator import generate_logs
from data_processing import preprocess_logs
from ml_detection import SecurityAnomalyDetector
from risk_scoring import process_risk_scoring

def run_soc_pipeline(num_normal: int = 400, num_anomalies: int = 5) -> tuple[pd.DataFrame, SecurityAnomalyDetector]:
    """
    Executes the entire cyber threat detection and scoring pipeline.
    
    Inputs:
        num_normal: Number of benign events to generate.
        num_anomalies: Number of anomalous events to inject.
        
    Outputs:
        Tuple:
            - df_scored: Main pandas DataFrame containing all metadata, flags, and risk assessments.
            - detector: The trained SecurityAnomalyDetector instance.
    """
    print("[+] SOC Pipeline: Generating synthetic enterprise network logs...")
    raw_df = generate_logs(num_normal=num_normal, num_anomalies=num_anomalies)
    
    print("[+] SOC Pipeline: Running data cleaning and feature engineering...")
    df_cleaned, df_features = preprocess_logs(raw_df)
    
    print("[+] SOC Pipeline: Initializing and fitting ML Anomaly Detector (Isolation Forest)...")
    detector = SecurityAnomalyDetector(contamination=float(num_anomalies) / float(num_normal + num_anomalies * 5))
    detector.fit_unsupervised(df_features)
    
    print("[+] SOC Pipeline: Predicting anomalies and scoring statistical outliers...")
    anomaly_flags, anomaly_scores = detector.predict_unsupervised(df_features)
    
    print("[+] SOC Pipeline: Applying security rule engine and assigning risk priority...")
    df_scored = process_risk_scoring(df_cleaned, df_features, anomaly_flags, anomaly_scores)
    
    print("[+] SOC Pipeline: Process completed successfully.")
    return df_scored, detector

if __name__ == "__main__":
    # Test execute pipeline
    scored_df, _ = run_soc_pipeline(num_normal=150, num_anomalies=3)
    
    print("\n--- Pipeline Summary ---")
    print(f"Total Logs Processed: {len(scored_df)}")
    print(f"Anomalies Flagged: {scored_df['anomaly_flag'].sum()}")
    print("\nLogs categorized by Risk Severity Level:")
    print(scored_df["risk_level"].value_counts())
    
    # Show high risk threats
    high_threats = scored_df[scored_df["risk_level"] == "High"]
    if not high_threats.empty:
        print("\n=== HIGH RISK INCIDENTS DETECTED ===")
        print(high_threats[["timestamp", "source_ip", "user_name", "action", "risk_score", "risk_reasons"]].to_string())
