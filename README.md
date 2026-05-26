# AI-Powered Cyber Defense SOC System for Business Security Monitoring

An internship-level, high-fidelity security operations center (SOC) system dashboard that generates synthetic security events, processes logs, runs behavioral anomaly detection using Machine Learning (Isolation Forest), triages alerts based on a compound risk scoring engine, and generates human-readable incident mitigation playbooks using a GenAI Layer (LangChain).

---

## 📁 Folder Structure

```
soc_system/
│
├── log_generator.py      # Generates synthetic security event streams (benign + attacks)
├── data_processing.py    # Standardizes schemas & extracts numerical machine-learning features
├── ml_detection.py       # Trains Isolation Forest and handles outlier detection
├── risk_scoring.py       # Security correlation rules engine (Low/Medium/High triage)
├── explanation_agent.py  # LangChain integration + robust offline backup explanation engine
├── main.py               # Aggregates and runs the pipeline end-to-end
├── app.py                # Visual, interactive dark-themed Streamlit dashboard
├── README.md             # Project documentation and execution instructions
└── requirements.txt      # Python dependencies list
```

---

## 🛠️ Module Architecture & Data Flow

```
[log_generator.py] (RAW JSON LOGS)
       │
       ▼
[data_processing.py] (ENGINEERED FEATURES & SCALING)
       │
       ▼
[ml_detection.py] (ISOLATION FOREST STATISTICAL FLAGGING)
       │
       ▼
[risk_scoring.py] (COMPOUND SECURITY HEURISTICS + SEVERITY PRIORITY)
       │
       ▼
[explanation_agent.py] (LANGCHAIN GENERATED COPILOT INCIDENT RESPONSE SUMMARY)
       │
       ▼
[app.py] (INTERACTIVE DASHBOARD & QUEUE VIEW)
```

---

## 🚀 Getting Started (Step-by-Step)

### 1. Prerequisites
Ensure you have Python 3.9+ installed on your system.

### 2. Set Up a Virtual Environment (Recommended)
Open your command terminal (Command Prompt, PowerShell, or Git Bash) inside the project directory and run:

```bash
# Create virtual environment
python -m venv venv

# Activate on Windows:
.\venv\Scripts\activate

# Activate on macOS/Linux:
source venv/bin/activate
```

### 3. Install Dependencies
Install all required libraries using the package manager:

```bash
pip install -r requirements.txt
```

*(Alternatively, run: `pip install pandas numpy scikit-learn streamlit langchain plotly`)*

### 4. Set Up LLM API Keys (Optional)
This system utilizes a highly robust hybrid architecture. By default, it features an elegant rule-based **Generative Fallback Engine** so that it runs out-of-the-box offline without any API keys. 

To upgrade to active LLM intelligence, simply export your preferred API key to your environment before launching the app:

**For Google Gemini API (Recommended):**
```bash
# Windows (PowerShell)
$env:GEMINI_API_KEY="your-gemini-api-key-here"

# Windows (Command Prompt)
set GEMINI_API_KEY="your-gemini-api-key-here"

# macOS/Linux
export GEMINI_API_KEY="your-gemini-api-key-here"
```

**For OpenAI API:**
```bash
# Windows (PowerShell)
$env:OPENAI_API_KEY="your-openai-api-key-here"

# macOS/Linux
export OPENAI_API_KEY="your-openai-api-key-here"
```

### 5. Run the Pipeline Verification
To verify the data processing pipeline runs successfully, execute the pipeline runner:

```bash
python main.py
```
This will print a terminal summary of processed logs, outlier contamination ratios, and active alerts.

### 6. Launch the Streamlit SOC Dashboard
Start the visual front-end dashboard using:

```bash
streamlit run app.py
```

The app will open automatically in your default browser at `http://localhost:8501`.

---

## 🛡️ Real-world SOC Alignment
1. **Log Ingestion (SIEM)**: Simulates diverse event logs from host firewalls, databases, and domain controllers.
2. **Behavioral Analysis (UEBA)**: Uses unsupervised Isolation Forest to identify zero-day behavior deviations instead of relying purely on static rule-signatures.
3. **Alert Prioritization**: Scores and triages indicators using combined heuristic priorities (e.g., failed logins on privileged accounts) to mitigate alert fatigue.
4. **Explainable AI (Copilot)**: Employs generative models to draft instant level-1 triage reports and playbooks, speeding up mean time to respond (MTTR).
