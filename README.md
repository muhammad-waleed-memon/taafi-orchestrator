# TAAFI Orchestrator

> **TAAFI AI (Totally Autonomous AI for Infrastructure)**  
> *Track 4 — Autopilot Agent | Qwen Cloud Global AI Hackathon 2026*  
> **Author**: Muhammad Waleed | **License**: Apache 2.0

Central brain orchestrator that runs the self-learning memory, calls Qwen for novel incidents, manages the approval queue, and syncs fixes.

```mermaid
graph TD
    Agent[TAAFI Agent] -->|mTLS + PQC| Orchestrator[TAAFI Orchestrator]
    Orchestrator -->|REST| Dashboard[TAAFI Dashboard]
    Orchestrator -->|HTTPS| Qwen[Qwen Cloud LLM]
```

## Setup Instructions

1. Install prerequisites:
   ```bash
   sudo apt install -y protobuf-compiler
   ```
2. Build:
   ```bash
   cargo build --release
   ```
3. Run with environment configurations:
   ```bash
   export DATABASE_URL="postgres://postgres:postgres@localhost:5432/taafi_orchestrator"
   cargo run
   ```

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `DATABASE_URL` | PostgreSQL connection string | *(Required)* |
| `VALKEY_URL` | Redis/Valkey cache endpoint | `redis://localhost:6379` |
| `OLLAMA_URL` | Local Ollama endpoint | `http://localhost:11434` |
| `DASHSCOPE_API_KEY` | DashScope api key | *(Optional)* |
| `JWT_SECRET` | Secret key for JWT dashboard validation | `taafi_super_secret_jwt_key_2026` |
| `GRPC_PORT` | Port for agents gRPC server | `50051` |
| `HTTP_PORT` | Port for dashboard REST API | `8080` |
| `DAILY_BUDGET_USD` | Daily LLM spend ceiling | `10.0` |
