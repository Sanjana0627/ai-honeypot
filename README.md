# 🍯 AI Honeypot with Attacker Profiling

An intelligent honeypot system that uses AI agents, machine learning, and deep learning to automatically profile attackers in real time. Built on Azure cloud infrastructure.

> "The attacker thinks they're hacking a server. In reality, they're being analyzed by an AI."

---

## 📌 Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Tech Stack](#tech-stack)
- [Project Structure](#project-structure)
- [Setup & Installation](#setup--installation)
- [Azure Infrastructure](#azure-infrastructure)
- [ML Models](#ml-models)
- [How It Works](#how-it-works)
- [Limitations & Honest Notes](#limitations--honest-notes)
- [Day-by-Day Progress](#day-by-day-progress)

---

## 🎯 Overview

This project deploys a fake SSH server (honeypot) on Azure that attracts real attackers from the internet. Every attacker interaction is:

1. **Logged** in real time via Cowrie honeypot
2. **Streamed** to Azure Event Hubs
3. **Analyzed** by an AI agent with multiple tools
4. **Profiled** into an attacker card with skill level, motivation, MITRE ATT&CK techniques, and risk score
5. **Visualized** on a live React dashboard

---

## 🏗️ Architecture

```
ATTACKER
   │
   │ SSH (port 2222)
   ▼
COWRIE HONEYPOT (Azure VM)
   │
   │ JSON logs streamed in real time
   ▼
AZURE EVENT HUBS
   │
   ▼
AI AGENT (LangChain + Azure OpenAI)
   ├── Tool 1: IP Lookup (AbuseIPDB + ipinfo.io)
   ├── Tool 2: Command Classifier (Hybrid Rule + ML)
   ├── Tool 3: Skill Assessor
   ├── Tool 4: MITRE ATT&CK Mapper
   └── Tool 5: Profile Generator (GPT-4o)
   │
   ▼
AZURE COSMOS DB (stores profiles)
   │
   ▼
REACT DASHBOARD (live feed + attacker cards)
   │
   ▼
AZURE LOGIC APPS (alerts on high risk score)
```

---

## 🛠️ Tech Stack

### Cloud (Azure)
| Service | Purpose |
|---|---|
| Azure Virtual Machine (Ubuntu 24.04) | Runs Cowrie honeypot |
| Azure Event Hubs | Real-time log streaming |
| Azure Machine Learning | Model training & hosting |
| Azure OpenAI (GPT-4o) | LLM agent for profiling |
| Azure Cosmos DB | Stores attacker profiles |
| Azure App Service | Hosts FastAPI + React frontend |
| Azure Logic Apps | Sends alerts on high risk scores |

### ML & AI
| Technology | Purpose |
|---|---|
| Scikit-learn (Logistic Regression) | Command classifier |
| PyTorch (LSTM) | Attack sequence detection |
| LangChain | AI agent orchestration |
| MITRE ATT&CK STIX API | Technique mapping |

### Backend & Frontend
| Technology | Purpose |
|---|---|
| Cowrie | Open source SSH honeypot |
| FastAPI | Backend REST API |
| React + Recharts | Frontend dashboard |
| Python | ML models, agent, log forwarder |

---

## 📁 Project Structure

```
ai-honeypot/
│
├── honeypot/
│   └── log_forwarder.py          # Streams Cowrie logs to Event Hubs
│
├── agent/
│   ├── agent.py                  # LangChain agent (Day 5)
│   └── tools/
│       ├── ip_lookup.py          # Tool 1: IP reputation
│       ├── command_classifier.py # Tool 2: Command labeling
│       ├── skill_assessor.py     # Tool 3: Attacker skill level
│       ├── mitre_mapper.py       # Tool 4: MITRE ATT&CK mapping
│       └── profile_generator.py  # Tool 5: LLM profile card
│
├── ml_models/
│   ├── data/                     # Training datasets
│   ├── train_classifier.py       # Hybrid command classifier
│   ├── train_lstm.py             # LSTM sequence model (Day 4)
│   ├── command_classifier.pkl    # Saved classifier
│   └── vectorizer.pkl            # Saved TF-IDF vectorizer
│
├── backend/
│   ├── main.py                   # FastAPI app (Day 6)
│   ├── routes/
│   │   ├── sessions.py
│   │   └── profiles.py
│   └── db/
│       └── cosmos_client.py
│
├── frontend/                     # React dashboard (Day 8-9)
│
├── alerts/
│   └── logic_app_config.json     # Azure Logic Apps workflow
│
├── Day1_Summary.txt
├── Day2_Summary.txt
├── Day3_Summary.txt
├── requirements.txt
├── .env                          # Never commit this!
└── README.md
```

---

## ⚙️ Setup & Installation

### Prerequisites
- WSL (Ubuntu) or Linux
- Python 3.10+
- Azure account (free tier works)
- Git

### Local Setup

```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/ai-honeypot.git
cd ai-honeypot

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Environment Variables

Create a `.env` file in the root directory:

```env
# Azure VM
VM_IP=your_vm_public_ip

# Azure Event Hubs
EVENT_HUB_CONNECTION_STRING=your_connection_string
EVENT_HUB_NAME=attack-logs

# Azure Cosmos DB
COSMOS_ENDPOINT=your_cosmos_endpoint
COSMOS_KEY=your_cosmos_key
COSMOS_DATABASE=honeypotdb
COSMOS_CONTAINER=attacker-profiles

# Azure OpenAI
AZURE_OPENAI_KEY=your_key
AZURE_OPENAI_ENDPOINT=your_endpoint
AZURE_OPENAI_DEPLOYMENT=gpt-4o

# External APIs
ABUSEIPDB_KEY=your_key
IPINFO_TOKEN=your_token
```

> ⚠️ Never commit your `.env` file. It is already in `.gitignore`.

---

## ☁️ Azure Infrastructure

### Resources Created
- Resource Group: `ai-honeypot-rg`
- VM: `honeypot-vm` (Ubuntu 24.04, Standard_D2s_v3)
- Event Hubs Namespace: `honeypot-events`
- Event Hub: `attack-logs`
- Cosmos DB: `honeypotdb` → container: `attacker-profiles`

### Cowrie Honeypot Setup (on VM)

```bash
# SSH into VM
ssh azureuser@YOUR_VM_IP

# Clone and install Cowrie
git clone https://github.com/cowrie/cowrie.git
cd cowrie
python3 -m venv cowrie-env
source cowrie-env/bin/activate
pip install -r requirements.txt
pip install -e .

# Start honeypot
cowrie-env/bin/cowrie start
```

### Log Forwarder

```bash
# On the VM — streams logs to Event Hubs
python3 log_forwarder.py
```

---

## 🧠 ML Models

### 1. Command Classifier (Day 3)
- **Type:** Hybrid Rule-based + Logistic Regression
- **Input:** Raw shell command string
- **Output:** Category + confidence score
- **Categories:** recon, brute_force, lateral_movement, exfiltration, persistence
- **Dataset:** Real Cowrie honeypot logs (istec-iuc/cowrie-logs)

**Honest note on this model:**
> Pure ML overfits on this task due to limited labeled data — a known challenge in security ML. The hybrid approach (rules for known patterns, ML for confidence scoring) is the industry standard used by tools like Splunk and CrowdStrike. Identifying and documenting this data leakage issue is itself a valuable finding.

### 2. LSTM Sequence Model (Day 4) — In Progress
- **Type:** Deep Learning (PyTorch LSTM)
- **Input:** Sequence of command labels per session
- **Output:** Multi-step attack pattern detected
- **Example:** recon → lateral_movement → exfiltration = confirmed intrusion

### 3. LLM Profile Generator (Day 5) — Planned
- **Type:** GPT-4o via Azure OpenAI
- **Input:** Structured attacker data from all tools
- **Output:** Natural language attacker profile card

---

## 🔄 How It Works

### Full Flow

1. Attacker discovers honeypot and connects via SSH on port 2222
2. Cowrie accepts the connection into a fake Ubuntu shell
3. Every command the attacker types is logged as JSON
4. `log_forwarder.py` streams logs to Azure Event Hubs in real time
5. AI agent picks up each event and runs 5 tools in sequence
6. Profile card is generated and saved to Cosmos DB
7. Dashboard updates in real time
8. If risk score > 7.0 → Logic Apps sends an alert

### Sample Attacker Profile Card

```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  ATTACKER PROFILE #047
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  IP Address   : 185.220.101.47
  Origin       : Romania (Tor Exit Node)
  Skill Level  : Intermediate
  Motivation   : Credential Harvesting
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Commands     : 47 total
                 12 Reconnaissance
                 18 Brute Force
                 9  Lateral Movement
                 8  Exfiltration
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  MITRE ATT&CK :
  → T1110  Brute Force
  → T1087  Account Discovery
  → T1059  Command Line Interface
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Risk Score   : 7.4 / 10  🔴 HIGH
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

---

## ⚠️ Limitations & Honest Notes

### Command Classifier Overfitting
The command classifier achieves high accuracy on test data but this is partly due to data leakage — labels are generated from the same keyword rules the model learns. This is a known limitation with small security datasets. The hybrid approach mitigates this by using rules as the primary signal and ML only for confidence scoring.

### Dataset Size
Only ~260 unique labeled commands were extracted from the Cowrie logs dataset. Real enterprise security tools train on millions of labeled events. Our model is a proof of concept.

### Honeypot Isolation
The honeypot VM is isolated in its own Azure resource group and should never be connected to any real systems. It is intended purely for research and learning.

---

## 📅 Day-by-Day Progress

| Day | Task | Status |
|---|---|---|
| Day 1 | Azure setup + Cowrie installation | ✅ Done |
| Day 2 | Log forwarder + Event Hubs pipeline | ✅ Done |
| Day 3 | Command classifier ML model | ✅ Done |
| Day 4 | LSTM sequence model | 🔄 In Progress |
| Day 5 | LangChain agent + all tools | ⏳ Planned |
| Day 6 | FastAPI backend | ⏳ Planned |
| Day 7 | React dashboard | ⏳ Planned |
| Day 8 | Azure deployment | ⏳ Planned |
| Day 9 | Testing + demo simulation | ⏳ Planned |
| Day 10 | Final polish + GitHub cleanup | ⏳ Planned |

---

## 👩‍💻 Author

Built as a portfolio project combining AI, Cybersecurity, and Azure Cloud.
