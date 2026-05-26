import random
import time
from datetime import datetime, timedelta
import pandas as pd

# Constants for synthetic log generation
USERS = ["admin", "alice", "bob", "charlie", "developer_dev", "guest_user", "system_daemon"]
IPS = ["192.168.1.50", "192.168.1.101", "192.168.1.102", "192.168.1.103", "10.0.0.15", "10.0.0.22", "172.16.5.4"]
EXTERNAL_IPS = ["8.8.8.8", "1.1.1.1", "45.76.12.89", "198.51.100.42", "203.0.113.15"]
ACTIONS = ["login_attempt", "file_access", "network_connection", "database_query"]
STATUSES = ["success", "fail"]
PROTOCOLS = ["TCP", "UDP", "ICMP"]

def generate_benign_log(timestamp: datetime) -> dict:
    """Generates a standard, benign security log event."""
    action = random.choices(ACTIONS, weights=[0.4, 0.3, 0.2, 0.1])[0]
    
    # Restrict user actions to be realistic
    user = random.choice(USERS)
    if action == "login_attempt":
        status = random.choices(STATUSES, weights=[0.95, 0.05])[0]  # mostly success
        port = 22 if random.random() < 0.1 else 443
        bytes_transferred = random.randint(100, 1500)
    elif action == "file_access":
        status = random.choices(STATUSES, weights=[0.98, 0.02])[0]
        port = 443
        bytes_transferred = random.randint(1000, 50000)
    elif action == "database_query":
        status = "success"
        user = random.choice(["admin", "developer_dev", "system_daemon"])
        port = 3306
        bytes_transferred = random.randint(2000, 15000)
    else:  # network_connection
        status = "success"
        port = random.choice([80, 443, 8080])
        bytes_transferred = random.randint(500, 8000)
        
    return {
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": random.choice(IPS),
        "destination_ip": random.choice(EXTERNAL_IPS) if action == "network_connection" else "192.168.1.10",
        "port": port,
        "protocol": random.choices(PROTOCOLS, weights=[0.8, 0.15, 0.05])[0],
        "user_name": user,
        "action": action,
        "status": status,
        "bytes_transferred": bytes_transferred
    }

def generate_brute_force_incident(timestamp: datetime, attacker_ip: str) -> list:
    """Simulates a series of quick failed logins followed by a potential success/fail."""
    logs = []
    user = random.choice(USERS)
    # Generate 5-10 failed login attempts in quick succession
    num_attempts = random.randint(5, 10)
    curr_time = timestamp
    
    for _ in range(num_attempts):
        logs.append({
            "timestamp": curr_time.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": attacker_ip,
            "destination_ip": "192.168.1.10",
            "port": 22,
            "protocol": "TCP",
            "user_name": user,
            "action": "login_attempt",
            "status": "fail",
            "bytes_transferred": random.randint(100, 300)
        })
        curr_time += timedelta(seconds=random.randint(1, 3))
        
    # Last attempt might succeed
    logs.append({
        "timestamp": curr_time.strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": attacker_ip,
        "destination_ip": "192.168.1.10",
        "port": 22,
        "protocol": "TCP",
        "user_name": user,
        "action": "login_attempt",
        "status": "success" if random.random() > 0.5 else "fail",
        "bytes_transferred": random.randint(300, 600)
    })
    return logs

def generate_data_exfiltration_incident(timestamp: datetime, attacker_ip: str) -> list:
    """Simulates an extremely large file access and network connection (exfiltration)."""
    user = random.choice(["developer_dev", "admin"])
    dest_ip = random.choice(EXTERNAL_IPS)
    
    log1 = {
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": attacker_ip,
        "destination_ip": "192.168.1.10",
        "port": 443,
        "protocol": "TCP",
        "user_name": user,
        "action": "file_access",
        "status": "success",
        "bytes_transferred": random.randint(50000000, 150000000)  # 50MB - 150MB
    }
    
    log2 = {
        "timestamp": (timestamp + timedelta(seconds=2)).strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": attacker_ip,
        "destination_ip": dest_ip,
        "port": 443,
        "protocol": "TCP",
        "user_name": user,
        "action": "network_connection",
        "status": "success",
        "bytes_transferred": random.randint(50000000, 150000000)  # Exfiltrated out
    }
    return [log1, log2]

def generate_port_scan_incident(timestamp: datetime, attacker_ip: str) -> list:
    """Simulates a port scan by rapid connections to various ports."""
    logs = []
    scanned_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 8080]
    random.shuffle(scanned_ports)
    
    curr_time = timestamp
    for port in scanned_ports[:random.randint(8, 12)]:
        logs.append({
            "timestamp": curr_time.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": attacker_ip,
            "destination_ip": "192.168.1.10",
            "port": port,
            "protocol": "TCP",
            "user_name": "guest_user" if random.random() > 0.5 else "unknown",
            "action": "network_connection",
            "status": "fail" if port not in [80, 443] else "success",
            "bytes_transferred": random.randint(0, 100)
        })
        curr_time += timedelta(seconds=random.randint(1, 2))
    return logs

def generate_logs(num_normal: int = 400, num_anomalies: int = 5) -> pd.DataFrame:
    """
    Main interface to generate a mixed DataFrame of benign and malicious logs.
    
    Inputs:
        num_normal: Number of benign log entries to generate.
        num_anomalies: Number of distinct malicious/anomaly scenarios to inject.
        
    Outputs:
        pd.DataFrame containing the complete dataset sorted by timestamp.
    """
    start_time = datetime.now() - timedelta(days=1)
    logs = []
    
    # 1. Generate normal activity spread across the day
    for i in range(num_normal):
        # Evenly spread timestamps
        log_time = start_time + timedelta(seconds=i * int(86400 / num_normal))
        # Occasional off-hours noise, but mostly business hours (8 AM - 6 PM)
        if random.random() < 0.15:
            # Random hour of the night
            log_time = log_time.replace(hour=random.choice([0, 1, 2, 3, 4, 5, 22, 23]))
        else:
            # Business hours
            log_time = log_time.replace(hour=random.randint(8, 18))
            
        logs.append(generate_benign_log(log_time))
        
    # 2. Inject anomalies/attacks at random points in the log stream
    anomaly_ips = ["198.51.100.99", "203.0.113.88", "192.168.1.205"]
    
    for _ in range(num_anomalies):
        anomaly_type = random.choice(["brute_force", "data_exfil", "port_scan"])
        # Pick a random point in time
        anomaly_time = start_time + timedelta(seconds=random.randint(1000, 80000))
        # Ensure it happens at off-hours to make temporal feature engineering interesting
        anomaly_time = anomaly_time.replace(hour=random.choice([1, 2, 3, 4]))
        attacker_ip = random.choice(anomaly_ips)
        
        if anomaly_type == "brute_force":
            logs.extend(generate_brute_force_incident(anomaly_time, attacker_ip))
        elif anomaly_type == "data_exfil":
            logs.extend(generate_data_exfiltration_incident(anomaly_time, attacker_ip))
        elif anomaly_type == "port_scan":
            logs.extend(generate_port_scan_incident(anomaly_time, attacker_ip))
            
    df = pd.DataFrame(logs)
    
    # Parse timestamp and sort chronologically
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp").reset_index(drop=True)
    return df

if __name__ == "__main__":
    # Test generation
    test_df = generate_logs(num_normal=100, num_anomalies=2)
    print(f"Generated {len(test_df)} logs.")
    print(test_df.head(10))
    print(test_df["action"].value_counts())
