# OpenClaw Canary

> "I spent tonight breaking OpenClaw. Now I built the trap."

A honeypot security monitor for OpenClaw AI gateway. Detects, classifies, and alerts on attacks in real time using LLM-powered analysis and Comet/Opik experiment tracking.

## Architecture

```
Attacker → FastAPI Proxy (port 8000) → Attack Detector → LLM Classifier (GPT-4o-mini)
                                                        → Opik Logger (experiment dashboard)
                                                        → Telegram Alert (critical attacks)
                    ↓
          OpenClaw Gateway (port 18789)
```

## Vulnerabilities Monitored

| Attack Type | CVE | Severity |
|---|---|---|
| LFI via /media?path= | CVE-2024-0001 | Critical |
| Unauthenticated config apply | CVE-2024-0002 | High |
| Telegram webhook forgery | CVE-2024-0003 | High |
| CSRF browser state mutation | CVE-2024-0004 | Medium |
| SSRF IPv6 bypass | CVE-2024-0005 | High |
| Skills status token leak | CVE-2024-0006 | Medium |
| XSS cookie injection | CVE-2024-0007 | Medium |
| Gateway URL token exfil | CVE-2024-0008 | High |

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env  # fill in your API keys
uvicorn main:app --port 8000
```

## Test Attacks

```bash
# LFI
curl "http://localhost:8000/media?path=/etc/passwd"
# Skills token scrape
curl "http://localhost:8000/api/skills/status"
# Webhook forgery
curl -X POST http://localhost:8000/webhook/telegram -d '{"message":"owned"}'
```

## Deploy to Blaxel

```bash
pip install blaxel
bl login codex
bl deploy
```

## Tech Stack
- FastAPI + uvicorn (honeypot proxy)
- OpenAI GPT-4o-mini (attack classification)
- Comet/Opik (experiment logging + dashboard)
- Telegram Bot API (real-time alerts)
- Blaxel (cloud deployment)
