# RDP Frontend

Development UI for the Ransomware Defense Platform.

Run the backend (from repo root):

```bash
uvicorn services.api.app.main:app --reload --host 0.0.0.0 --port 8000
```

Start frontend:

```bash
cd frontend
npm install
npm run dev
```

Notes:

- The app queries `/health` on the backend. Vite is configured to proxy `/health` to `http://localhost:8000` in development.
- Many pages are UI-only placeholders until backend endpoints are added. They indicate "Awaiting API" where appropriate.
- Negotiation Simulator (`/negotiation`) calls the local API, which calls Ollama. Start Ollama and `ollama pull llama3.2` before using that page. See the repository README.
