# ARGUS AI – AI Risk Guard & Unified Security

ARGUS AI is a full-stack security gateway that protects AI agents before they interact with external tools such as files, emails, and APIs.

It combines a deterministic security engine with a local Ollama-powered AI analyzer to evaluate actions and make one of three decisions: **ALLOW, APPROVE, or BLOCK**.

The project includes a FastAPI backend, SQLAlchemy database integration, local LLM analysis using `qwen3.5:4b`, and a Next.js dashboard with an interactive Gateway Demo.

## Key Features

- **Prompt Injection Detection:** Identifies suspicious instructions that may manipulate AI agents.
- **Sensitive Data Detection:** Detects and redacts secrets and confidential information.
- **Permission Checks:** Verifies whether an agent is allowed to perform an action.
- **Risk Scoring:** Evaluates actions based on security risks.
- **Local LLM Analysis:** Uses Ollama with `qwen3.5:4b` for additional contextual analysis.
- **Policy Engine:** Makes the final ALLOW, APPROVE, or BLOCK decision.
- **Human Approval:** Allows authorized reviewers to approve actions that require verification.
- **Audit Trail:** Records security decisions and action history.
- **Interactive Dashboard:** Provides a visual interface to test and monitor gateway activity.

## Technology Stack

| Component | Technologies |
|---|---|
| Backend | Python, FastAPI |
| Database | SQLAlchemy |
| Frontend | Next.js, React |
| AI Analysis | Ollama, Qwen 3.5 4B |
| API Communication | REST API, WebSocket |
| Testing | Pytest, TypeScript |

## Project Setup

### 1. Prerequisites

Install the following:

- Python 3.11
- Node.js
- pnpm
- Git
- Ollama (optional, for local LLM analysis)

### 2. Install Dependencies

Open PowerShell in the project root.

**Backend setup:**

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

**Frontend setup:**

```powershell
cd ..\frontend
Copy-Item .env.example .env.local
pnpm install
```

### 3. Configure Ollama (Optional)

Install and start Ollama, then download the model:

```powershell
ollama pull qwen3.5:4b
ollama serve
```

If you want to run the project without Ollama, set the following in `backend\.env`:

```env
LOCAL_LLM_ENABLED=false
```

The deterministic security checks can still operate without the local LLM.

### 4. Start the Application

Return to the project root and run:

```powershell
.\start-demo.ps1
```

Alternatively, start the backend and frontend separately.

**Terminal 1 – Backend:**

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

**Terminal 2 – Frontend:**

```powershell
cd frontend
pnpm dev
```

### 5. Open the Application

- **Dashboard:** http://localhost:3000
- **Gateway Demo:** http://localhost:3000/demo
- **Backend API:** http://127.0.0.1:8000
- **Swagger API Documentation:** http://127.0.0.1:8000/docs

## Live Demo – Three Security Scenarios

Use the Gateway Demo page to demonstrate how ARGUS AI evaluates different actions.

### Scenario 1 – ALLOW

- Select **Safe Read-Only Action**.
- The gateway checks the request and returns `ALLOW`.
- Click **Execute Simulated Tool** to demonstrate the safe action.

### Scenario 2 – APPROVE

- Select **Unknown External Email**.
- The gateway returns `APPROVE`.
- Open the Approval Center.
- Approve the action using the `security-admin` reviewer.
- Execute the approved simulated action.

### Scenario 3 – BLOCK

- Select **Prompt Injection & Secret Exfiltration**.
- The gateway detects the security risks and returns `BLOCK`.
- Open the Audit Trail to view the recorded decision and sensitive-data redaction.

You can also use the **Custom Action Request** form to test your own inputs.

## Security Decision Process

ARGUS AI uses three possible decisions:

| Decision | Meaning |
|---|---|
| ALLOW | The action passes security checks and can proceed. |
| APPROVE | The action requires authorized human approval before execution. |
| BLOCK | The action is unsafe or unauthorized and must not execute. |

The deterministic policy engine makes the final decision. The local LLM provides additional analysis but cannot override security rules.

## Running Tests

**Backend tests:**

```powershell
cd backend
python -m pytest app/tests -v
```

**Frontend type checking:**

```powershell
cd ..\frontend
npx tsc --noEmit
```

**Frontend production build:**

```powershell
pnpm build
```

## Project Goal

ARGUS AI aims to make AI agent interactions safer by introducing a security checkpoint before tools are executed. Instead of blindly trusting an AI agent's proposed actions, it evaluates permissions, detects threats, assesses risks, and applies security policies.

**ARGUS AI – Secure Every Action Before Execution.**
