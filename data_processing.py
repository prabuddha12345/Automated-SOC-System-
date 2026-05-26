import pandas as pd
import numpy as np

# Mappings for categorical features to ensure deterministic numeric values
ACTION_MAP = {
    "login_attempt": 0,
    "file_access": 1,
    "network_connection": 2,
    "database_query": 3,
    "unknown": 4
}

PROTOCOL_MAP = {
    "TCP": 0,
    "UDP": 1,
    "ICMP": 2,
    "unknown": 3
}

def preprocess_logs(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Cleans raw security logs and performs feature engineering.
    
    Inputs:
        df: pd.DataFrame of raw log entries. Must contain timestamp, bytes_transferred,
            status, user_name, port, action, protocol.
            
    Outputs:
        Tuple:
            - df_cleaned: Original DataFrame with parsing/cleaning applied.
            - df_features: Engineered DataFrame with ONLY numerical features for ML models.
    """
    # 1. Cleaning and timestamp parsing
    df_cleaned = df.copy()
    df_cleaned["timestamp"] = pd.to_datetime(df_cleaned["timestamp"])
    
    # Fill any missing values
    df_cleaned["bytes_transferred"] = df_cleaned["bytes_transferred"].fillna(0).astype(float)
    df_cleaned["status"] = df_cleaned["status"].fillna("success").astype(str)
    df_cleaned["user_name"] = df_cleaned["user_name"].fillna("unknown").astype(str)
    df_cleaned["port"] = df_cleaned["port"].fillna(80).astype(int)
    df_cleaned["action"] = df_cleaned["action"].fillna("unknown").astype(str)
    df_cleaned["protocol"] = df_cleaned["protocol"].fillna("unknown").astype(str)
    
    # 2. Feature Engineering
    df_features = pd.DataFrame()
    
    # Time-based features
    df_features["hour_of_day"] = df_cleaned["timestamp"].dt.hour
    df_features["is_weekend"] = df_cleaned["timestamp"].dt.dayofweek.apply(lambda x: 1 if x >= 5 else 0)
    df_features["is_off_hours"] = df_features["hour_of_day"].apply(lambda h: 1 if h < 7 or h > 19 else 0)
    
    # Numeric features (log-scale bytes to avoid extreme scaling issues)
    df_features["log_bytes"] = np.log1p(df_cleaned["bytes_transferred"])
    
    # Security/Contextual features
    df_features["is_failure"] = df_cleaned["status"].apply(lambda s: 1 if s == "fail" else 0)
    df_features["is_privileged_user"] = df_cleaned["user_name"].apply(
        lambda u: 1 if u in ["admin", "developer_dev"] else 0
    )
    df_features["is_privileged_port"] = df_cleaned["port"].apply(
        lambda p: 1 if p in [22, 3306, 1433, 3389, 21, 23] else 0
    )
    
    # Categorical encoding (using deterministic static maps to maintain feature stability)
    df_features["action_code"] = df_cleaned["action"].map(ACTION_MAP).fillna(ACTION_MAP["unknown"]).astype(int)
    df_features["protocol_code"] = df_cleaned["protocol"].map(PROTOCOL_MAP).fillna(PROTOCOL_MAP["unknown"]).astype(int)
    
    # Include raw port (normalized)
    df_features["normalized_port"] = df_cleaned["port"] / 65535.0
    
    return df_cleaned, df_features

if __name__ == "__main__":
    from log_generator import generate_logs
    
    # Test Preprocessor
    raw_df = generate_logs(num_normal=50, num_anomalies=1)
    df_cleaned, df_features = preprocess_logs(raw_df)
    
    print("Cleaned logs shape:", df_cleaned.shape)
    print("Features shape:", df_features.shape)
    print("\nSample features:\n", df_features.head())
