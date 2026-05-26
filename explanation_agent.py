import os
try:
    from langchain_core.prompts import PromptTemplate
except ImportError:
    from langchain.prompts import PromptTemplate

# Prompt template for security incident reporting
ALERT_PROMPT_TEMPLATE = """
You are a Senior Security Analyst and Generative Cyber Copilot.
Generate a structured, professional incident response report and remediation playbook for the following flagged security alert:

- Event Timestamp: {timestamp}
- Attacker Source IP: {source_ip}
- Target Destination IP: {destination_ip}
- Connection Port: {port} (Protocol: {protocol})
- Associated User Account: {user_name}
- Action Logged: {action}
- Operation Status: {status}
- Volume Transferred: {bytes_transferred} bytes
- ML Anomaly Score: {anomaly_score}/1.0
- Unified Risk Score: {risk_score}/10.0 ({risk_level} Risk)
- Security Rule Violations: {risk_reasons}

Your generated report must be formatted in clean Markdown and contain the following sections:
1. ### Executive Summary
   A concise, plain-English overview explaining what happened, who was involved, and the threat severity.
2. ### Threat Analysis
   Identify the specific type of threat (e.g., Brute Force Attempt, Potential Data Exfiltration, Network/Port Reconnaissance, or Anomaly Action) and justify this classification based on the ML flags and rules.
3. ### Recommended Action Playbook
   Provide clear, bulleted, step-by-step instructions for a Level-1 security analyst to triage, isolate, and mitigate this specific incident immediately.
"""

class SOCExplanationAgent:
    """
    LangChain Explanation Module that synthesizes technical alert logs into 
    human-readable security analysis reports.
    """
    def __init__(self):
        self.prompt_template = PromptTemplate(
            input_variables=[
                "timestamp", "source_ip", "destination_ip", "port", "protocol",
                "user_name", "action", "status", "bytes_transferred",
                "anomaly_score", "risk_score", "risk_level", "risk_reasons"
            ],
            template=ALERT_PROMPT_TEMPLATE
        )
        self.llm = None
        self.provider = None
        self._initialize_llm()

    def _initialize_llm(self):
        """Initializes the LLM provider based on available environment variables."""
        # Check for Gemini API key
        if os.environ.get("GEMINI_API_KEY"):
            try:
                from langchain_google_genai import ChatGoogleGenerativeAI
                self.llm = ChatGoogleGenerativeAI(
                    model="gemini-1.5-flash",
                    temperature=0.2,
                    google_api_key=os.environ.get("GEMINI_API_KEY")
                )
                self.provider = "Gemini"
            except ImportError:
                print("langchain-google-genai package not found. Falling back to OpenAI or Mock...")
        
        # Check for OpenAI API key if Gemini is not set
        if not self.llm and os.environ.get("OPENAI_API_KEY"):
            try:
                from langchain_openai import ChatOpenAI
                self.llm = ChatOpenAI(
                    model="gpt-4o-mini",
                    temperature=0.2,
                    openai_api_key=os.environ.get("OPENAI_API_KEY")
                )
                self.provider = "OpenAI"
            except ImportError:
                print("langchain-openai package not found. Falling back to Mock...")

    def generate_incident_report(self, alert_data: dict) -> str:
        """
        Generates an incident explanation report.
        
        Inputs:
            alert_data: Dictionary containing alert row attributes.
            
        Outputs:
            str: Markdown-formatted security incident report.
        """
        # Format the prompt using the LangChain prompt template
        formatted_prompt = self.prompt_template.format(
            timestamp=alert_data.get("timestamp", "N/A"),
            source_ip=alert_data.get("source_ip", "N/A"),
            destination_ip=alert_data.get("destination_ip", "N/A"),
            port=alert_data.get("port", "N/A"),
            protocol=alert_data.get("protocol", "N/A"),
            user_name=alert_data.get("user_name", "N/A"),
            action=alert_data.get("action", "N/A"),
            status=alert_data.get("status", "N/A"),
            bytes_transferred=alert_data.get("bytes_transferred", 0),
            anomaly_score=alert_data.get("anomaly_score", 0.0),
            risk_score=alert_data.get("risk_score", 0.0),
            risk_level=alert_data.get("risk_level", "Low"),
            risk_reasons=alert_data.get("risk_reasons", "None")
        )

        # If LLM is successfully loaded, use it to generate explanations
        if self.llm:
            try:
                response = self.llm.invoke(formatted_prompt)
                return response.content
            except Exception as e:
                # Log error and fall through to mock generator
                print(f"LLM invocation failed: {e}. Falling back to rule-based engine...")

        # Safe fallback (Rule-based Generative Engine) for guaranteed error-free offline execution
        return self._generate_mock_report(alert_data)

    def _generate_mock_report(self, alert: dict) -> str:
        """Fallback rule-based text engine simulating premium LLM outputs."""
        reasons = alert.get("risk_reasons", "").lower()
        action = alert.get("action", "")
        user = alert.get("user_name", "")
        src = alert.get("source_ip", "")
        port = alert.get("port", 0)
        bytes_tx = alert.get("bytes_transferred", 0)

        # Classify the threat vector
        if "sensitive port (22)" in reasons or ("login_attempt" in action and "fail" in reasons):
            threat = "Brute Force Authentication Attempt"
            summary = f"An unusual cluster of authentication failures was detected targeting the SSH port (22) from source IP **{src}** utilizing the user credentials **'{user}'**. This pattern is highly indicative of automated credential harvesting or brute-force scanning."
            playbook = (
                f"- **Step 1 (Containment)**: Apply a temporary firewall block rule on the host/perimeter firewall to drop traffic from the suspicious source IP: `{src}`.\n"
                f"- **Step 2 (Identity Verification)**: Review Active Directory/IAM logs to verify if the account **'{user}'** was successfully compromised at any point.\n"
                f"- **Step 3 (Hardening)**: If external, enforce Multi-Factor Authentication (MFA) immediately and trigger a password reset for user **'{user}'**."
            )
        elif "extreme data transfer" in reasons or (bytes_tx > 10_000_000):
            threat = "Potential Data Exfiltration / Data Spill"
            summary = f"The client station with source IP **{src}** transferred an abnormally large volume of outbound payload ({bytes_tx:,} bytes) over standard port **{port}** during a **'{action}'** action. This deviates heavily from typical user behavior profile baseline."
            playbook = (
                f"- **Step 1 (Isolation)**: Immediately isolate the host computer `{src}` from the enterprise network using your endpoint client agent to prevent further data egress.\n"
                f"- **Step 2 (Impact Analysis)**: Identify what data repository was accessed (database server/file sharing path) and audit active table queries/file reads.\n"
                f"- **Step 3 (Reporting)**: Escalate the incident to the Data Security Office to determine potential data disclosure liabilities under GDPR/CCPA regulations."
            )
        elif "port" in reasons or "sensitive port" in reasons:
            threat = "Internal Network Reconnaissance (Port Scan)"
            summary = f"Source IP **{src}** initiated rapid, unsuccessful connections across several distinct enterprise host port gateways. This behavior mimics aggressive security port mapping or network enumeration tools like Nmap."
            playbook = (
                f"- **Step 1 (Drop Traffic)**: Log into the network core switch or next-gen firewall and black-hole incoming traffic from source `{src}`.\n"
                f"- **Step 2 (Vulnerability Scan)**: Verify if any target hosts responded with active vulnerability points on those targeted ports.\n"
                f"- **Step 3 (Monitoring)**: Watch for secondary attacks originating from adjacent IPs or other subnets."
            )
        else:
            threat = f"Suspicious Activity ({action.capitalize()})"
            summary = f"The user account **'{user}'** performed a rare **'{action}'** operation resulting in a flagged anomaly from our Isolation Forest engine. The activity occurred at off-hours with anomalous payload signatures."
            playbook = (
                f"- **Step 1 (Verify User)**: Reach out to the employee **'{user}'** directly via secure channels to confirm if this off-hours action was authorized business activity.\n"
                f"- **Step 2 (Trace Session)**: Map the source IP `{src}` to existing VPN lease records to guarantee ownership of the session.\n"
                f"- **Step 3 (Audit)**: Review the user's historical operational baseline to verify if this action is related to recent project updates."
            )

        report = f"""### Security Incident Report (Rule-Engine Fallback)

*Generated locally by SOC Generative Copilot*

---

### Executive Summary
{summary}

---

### Threat Analysis
- **Threat Category**: `{threat}`
- **Indicators of Compromise (IoCs)**:
  - Malicious Source: `{src}`
  - Target Vector: `{action}`
  - Port Accessed: `{port}`
  - Risk Level Assigned: **{alert.get('risk_level', 'Unknown')}** (Unified Score: `{alert.get('risk_score', 0.0)}/10.0`)
- **Justification**:
  - The security engine triggered alerts for: *{alert.get('risk_reasons', 'None')}.*
  - The Isolation Forest algorithm confirmed statistical behavioral deviation (Anomaly Score: `{alert.get('anomaly_score', 0.0)}`).

---

### Recommended Action Playbook
{playbook}
"""
        return report

if __name__ == "__main__":
    # Test Agent offline
    agent = SOCExplanationAgent()
    sample_alert = {
        "timestamp": "2026-05-26 03:15:22",
        "source_ip": "198.51.100.99",
        "destination_ip": "192.168.1.10",
        "port": 22,
        "protocol": "TCP",
        "user_name": "developer_dev",
        "action": "login_attempt",
        "status": "fail",
        "bytes_transferred": 250,
        "anomaly_flag": 1,
        "anomaly_score": 0.85,
        "risk_score": 8.75,
        "risk_level": "High",
        "risk_reasons": "ML Anomaly Detected; Failed Action by Privileged User; Interaction with Sensitive Port (22); Off-Hours Action by Admin/Developer"
    }
    
    print(agent.generate_incident_report(sample_alert))
