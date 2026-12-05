# ARGUS AI – AI Risk Guard & Unified Security

Full-stack security gateway between AI agents and external tools, featuring a FastAPI + SQLAlchemy backend, Member 2's deterministic security engine + local Ollama (`qwen3.5:4b`) contextual analyzer, and a Next.js dashboard with an interactive **Gateway Demo** for live judge presentations.

---

## Quick Start for Judges Demo (Windows PowerShell)

### 1. First-Time Install

```powershell
# Backend
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env

# Frontend
cd ..\frontend
Copy-Item .env.example .env.local
pnpm install
```

### 2. Optional: Local Ollama (`qwen3.5:4b`)

```powershell
ollama pull qwen3.5:4b
ollama serve
```

*(If presenting without Ollama running, set `LOCAL_LLM_ENABLED=false` in `backend\.env`.)*

### 3. Launch Backend + Frontend

Run the helper script from the project root:

```powershell
.\start-demo.ps1
```

Or start them manually in two terminals:

- **Terminal 1 (Backend – port `8000`):**
  ```powershell
  cd backend
  .\.venv\Scripts\Activate.ps1
  uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
  ```
- **Terminal 2 (Frontend – port `3000`):**
  ```powershell
  cd frontend
  pnpm dev
  ```

Open **`http://localhost:3000`** (and **`http://127.0.0.1:8000/docs`** for Swagger API docs).

---

## 3-Scenario Live Demo Flow for Judges

1. Open **`Gateway Demo`** in the left sidebar (`http://localhost:3000/demo`).
2. **Scenario 1 (`ALLOW`):** Click **Scenario 1 · Safe Read-Only Action** → gateway returns `ALLOW` → click **Execute Simulated Tool** to show safe in-memory file read output.
3. **Scenario 2 (`APPROVE`):** Click **Scenario 2 · Unknown External Email** → gateway holds it as `APPROVE` → open **Approval Center**, click **Approve action** (`security-admin`), then click **Execute Approved Tool**.
4. **Scenario 3 (`BLOCK`):** Click **Scenario 3 · Prompt Injection & Secret Exfiltration** → gateway blocks it immediately and redacts the exposed API key in **Audit Trail**.
5. Use the **Custom action request** form on **Gateway Demo** to test live judge inputs on stage.

---

## Running Tests

```powershell
# Backend unit + API integration tests
cd backend
python -m pytest app/tests -v

# Frontend typecheck & build
cd ..\frontend
npx tsc --noEmit
pnpm build
```
