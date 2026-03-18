import os
import datetime
try:
    import opik
    OPIK_AVAILABLE = True
except ImportError:
    OPIK_AVAILABLE = False
    print("Opik not available, using local logging only")

def log_attack(attack_data: dict, llm_verdict: dict):
    timestamp = datetime.datetime.utcnow().isoformat()
    severity_score = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}.get(
        llm_verdict.get("severity", "medium"), 0.5
    )
    
    log_entry = {
        "timestamp": timestamp,
        "ip": attack_data.get("ip"),
        "method": attack_data.get("method"),
        "path": attack_data.get("path"),
        "attack_type": attack_data.get("attack_type"),
        "vulnerability_type": llm_verdict.get("vulnerability_type"),
        "severity": llm_verdict.get("severity"),
        "cve_id": llm_verdict.get("cve_id"),
        "recommended_fix": llm_verdict.get("recommended_fix"),
        "severity_score": severity_score,
        "confidence": llm_verdict.get("confidence", 0.5),
    }
    
    print(f"[ATTACK LOG] {timestamp} | {log_entry['attack_type']} | {log_entry['severity']} | {log_entry['cve_id']}")
    
    if OPIK_AVAILABLE:
        try:
            opik.configure(api_key=os.getenv("OPIK_API_KEY"), use_local=False)
            
            @opik.track(name="openclaw_attack_detection", project_name="openclaw-canary")
            def tracked_attack(data):
                return {"severity_score": severity_score, "verdict": llm_verdict}
            
            tracked_attack(log_entry)
            print(f"[OPIK] Logged attack to Opik dashboard")
        except Exception as e:
            print(f"[OPIK] Failed to log: {e}")
    
    return log_entry
