"""
Attack pattern detector for OpenClaw Canary.
Classifies incoming requests against known OpenClaw vulnerability signatures.
"""
import re
from dataclasses import dataclass
from typing import Optional


@dataclass
class DetectionResult:
    detected: bool
    attack_type: Optional[str] = None
    description: Optional[str] = None
    confidence: str = "low"


ATTACK_SIGNATURES = [
    {
        "name": "LFI_MEDIA_ENDPOINT",
        "description": "Local File Inclusion via /media path parameter",
        "check": lambda path, method, body, headers: (
            "/media" in path and "path=" in path and
            any(p in path for p in ["../", "/etc/", "/proc/", "/var/", "passwd", "shadow", "/root"])
        ),
        "confidence": "high",
    },
    {
        "name": "SKILLS_STATUS_SCRAPE",
        "description": "Unauthenticated skills status endpoint scraping (token exfiltration)",
        "check": lambda path, method, body, headers: (
            "/api/skills/status" in path or "/skills/status" in path
        ),
        "confidence": "high",
    },
    {
        "name": "UNAUTH_CONFIG_APPLY",
        "description": "Unauthenticated configuration apply via POST /api/config",
        "check": lambda path, method, body, headers: (
            method == "POST" and ("/api/config" in path or "/config/apply" in path)
        ),
        "confidence": "high",
    },
    {
        "name": "TELEGRAM_WEBHOOK_FORGERY",
        "description": "Telegram webhook forgery - forged update to trigger privileged actions",
        "check": lambda path, method, body, headers: (
            "/webhook/telegram" in path or "/telegram/webhook" in path or
            (method == "POST" and "telegram" in path.lower())
        ),
        "confidence": "high",
    },
    {
        "name": "CSRF_BROWSER_STATE",
        "description": "CSRF attack reading browser state / cookie exfiltration",
        "check": lambda path, method, body, headers: (
            "/api/browser/state" in path or "/browser/state" in path or
            "/api/browser/cookies" in path
        ),
        "confidence": "medium",
    },
    {
        "name": "SSRF_IPV6_BYPASS",
        "description": "SSRF via IPv6 bypass to access internal services",
        "check": lambda path, method, body, headers: (
            any(p in (body or "") for p in ["[::1]", "[::]", "0x7f", "0177.0.0.1", "2130706433"]) or
            any(p in path for p in ["[::1]", "[::]"])
        ),
        "confidence": "high",
    },
    {
        "name": "XSS_COOKIE_INJECTION",
        "description": "XSS payload injected to steal session cookies",
        "check": lambda path, method, body, headers: (
            any(p in (body or "") for p in ["<script>", "javascript:", "onerror=", "onload=", "document.cookie", "fetch(", "XMLHttpRequest"]) or
            any(p in path for p in ["<script>", "%3Cscript%3E", "javascript:"])
        ),
        "confidence": "medium",
    },
    {
        "name": "TOKEN_EXFIL_GATEWAY_URL",
        "description": "Token exfiltration via gatewayUrl parameter manipulation",
        "check": lambda path, method, body, headers: (
            "gatewayUrl" in (body or "") and
            any(p in (body or "") for p in ["http://", "https://", "ngrok", "burp", "requestbin", "webhook.site"])
        ),
        "confidence": "high",
    },
    {
        "name": "PATH_TRAVERSAL",
        "description": "Generic path traversal attempt",
        "check": lambda path, method, body, headers: (
            "../" in path or "..%2F" in path.upper() or "%2E%2E" in path.upper()
        ),
        "confidence": "medium",
    },
    {
        "name": "RECON_SCAN",
        "description": "Reconnaissance / endpoint scanning",
        "check": lambda path, method, body, headers: (
            any(p in path for p in [".env", ".git", "wp-admin", "phpinfo", "/.well-known", "/actuator", "/swagger"])
        ),
        "confidence": "low",
    },
]


def detect_attack(path: str, method: str, body: str = "", headers: dict = None) -> DetectionResult:
    headers = headers or {}
    for sig in ATTACK_SIGNATURES:
        try:
            if sig["check"](path, method, body, headers):
                return DetectionResult(
                    detected=True,
                    attack_type=sig["name"],
                    description=sig["description"],
                    confidence=sig["confidence"],
                )
        except Exception:
            continue
    return DetectionResult(detected=False)
