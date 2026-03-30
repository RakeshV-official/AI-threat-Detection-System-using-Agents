"""
AI Threat Detection + Self-Assessment Demo
==========================================
Topic 1: LLM-based anomaly detection on operational logs
Topic 2: Agent evaluates its own output confidence, flags for human review

Usage:
    python threat_eval_demo.py
    (Ollama must be running with llama3.2 pulled)
"""

import json
import urllib.request
import time

OLLAMA_URL = "your-ollama-instance.local/api/generate"  # Update with your Ollama URL
MODEL = "your-ollama-instance.local/llama3.2"  # Update with your model name

# ── Ollama call──────────────────────────────────────────────────
def ask_ollama(prompt: str, retries: int = 3) -> str:
    for attempt in range(retries):
        try:
            payload = json.dumps({
                "model": MODEL,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {"temperature": 0.1, "num_predict": 200}
            }).encode("utf-8")

            req = urllib.request.Request(
                OLLAMA_URL,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=120) as resp:
                result = json.loads(resp.read().decode("utf-8"))
                text = result.get("response", "").strip()
                if text:
                    return text
                print(f"  [!] Empty response, retrying ({attempt+1}/{retries})...")
                time.sleep(2)
        except Exception as e:
            print(f"  [!] Request error: {e}, retrying ({attempt+1}/{retries})...")
            time.sleep(2)
    return ""

# ── JSON parser ────────────────────────────────────────────────────────
def parse_json(raw: str):
    if not raw:
        return None
    try:
        return json.loads(raw)
    except Exception:
        pass
    try:
        start = raw.find("{")
        end = raw.rfind("}") + 1
        if start >= 0 and end > start:
            return json.loads(raw[start:end])
    except Exception:
        pass
    print(f"  [!] Could not parse JSON from: {repr(raw[:100])}")
    return None

# ── Sample logs ─────────────────────────────────────────────────────────────
#you can modify these logs to test different scenarios (e.g., more failed logins, different actions, etc.)
SAMPLE_LOGS = [
    {"id": 1, "user": "alice",   "action": "login",          "ip": "192.168.1.10", "status": "success"},
    {"id": 2, "user": "alice",   "action": "view_dashboard",  "ip": "192.168.1.10", "status": "success"},
    {"id": 3, "user": "bob",     "action": "login",           "ip": "10.0.0.55",    "status": "failed"},
    {"id": 4, "user": "bob",     "action": "login",           "ip": "10.0.0.55",    "status": "failed"},
    {"id": 5, "user": "bob",     "action": "login",           "ip": "10.0.0.55",    "status": "failed"},
    {"id": 6, "user": "bob",     "action": "login",           "ip": "10.0.0.55",    "status": "success"},
    {"id": 7, "user": "bob",     "action": "export_all_data", "ip": "10.0.0.55",    "status": "success"},
]

CONFIDENCE_THRESHOLD = 0.75

# ── Topic 1: Threat Detection ───────────────────────────────────────────────
def detect_threat(log: dict, history: list) -> dict:
    prompt = (
        "You are a cybersecurity AI. Analyze this log entry for threats.\n\n"
        "Previous logs (context):\n"
        f"{json.dumps(history)}\n\n"
        "Current log:\n"
        f"{json.dumps(log)}\n\n"
        
        "Rules: 3+ failed logins = brute force. "
        "Failed logins then success = account compromise. "
        "export_all_data after suspicious login = data exfiltration.\n\n"
        "Return ONLY this JSON with no extra text:\n"
        '{"is_threat": false, "threat_type": null, "reasoning": "explain here", "confidence": 0.9}'
    )

    raw = ask_ollama(prompt)
    result = parse_json(raw)

    if result is None:
        return {"is_threat": False, "threat_type": None, "reasoning": "Parse failed", "confidence": 0.5}

    # Ensure required fields exist
    result.setdefault("is_threat", False)
    result.setdefault("threat_type", None)
    result.setdefault("reasoning", "No reasoning provided")
    result.setdefault("confidence", 0.5)

    return result

# ── Topic 2: Self-Assessment ─────────────────────────────────────────────────
def self_assess(detection: dict) -> dict:
    prompt = (
        "You are a quality-checking AI. Evaluate this security detection.\n\n"
        f"Detection result:\n{json.dumps(detection)}\n\n"
        
        "Rules: if is_threat is true, needs_human_review must be true. "
        "If confidence < 0.75, needs_human_review must be true.\n\n"
        "Return ONLY this JSON with no extra text:\n"
        '{"assessment_quality": "high", "needs_human_review": true, "reason": "explain here"}'
    )

    raw = ask_ollama(prompt)
    result = parse_json(raw)

    if result is None:
        return {"assessment_quality": "low", "needs_human_review": True, "reason": "Parse failed"}

    result.setdefault("assessment_quality", "low")
    result.setdefault("needs_human_review", True)
    result.setdefault("reason", "No reason provided")

    # Force review for all threats
    if detection.get("is_threat"):
        result["needs_human_review"] = True

    return result

# ── Pipeline ─────────────────────────────────────────────────────────────────
def run_pipeline(logs: list):
    print("=" * 60)
    print("  AI THREAT DETECTION + SELF-ASSESSMENT PIPELINE")
    print("  Model: llama3.2 via Ollama (local, free)")
    print("=" * 60)

    flagged = []
    threats = []

    for i, log in enumerate(logs):
        print(f"\n[LOG #{log['id']}] {log['user']} -> {log['action']} ({log['status']})")

        history = logs[:i]
        detection = detect_threat(log, history)

        icon = "!! THREAT" if detection["is_threat"] else "OK"
        print(f"  [{icon}] Type: {detection.get('threat_type') or 'None'}")
        print(f"     Reason: {detection['reasoning']}")
        print(f"     Confidence: {float(detection['confidence']):.0%}")

        assessment = self_assess(detection)
        review_flag = " <-- NEEDS HUMAN REVIEW" if assessment["needs_human_review"] else ""
        print(f"  [SELF-ASSESS] {assessment['assessment_quality'].upper()}{review_flag}")
        print(f"     {assessment['reason']}")

        if detection["is_threat"]:
            threats.append(log["id"])

        if detection["is_threat"] or float(detection["confidence"]) < CONFIDENCE_THRESHOLD or assessment["needs_human_review"]:
            flagged.append(log["id"])

    print("\n" + "=" * 60)
    print("  SUMMARY")
    print("=" * 60)
    print(f"  Logs processed       : {len(logs)}")
    print(f"  Threats detected     : {len(threats)} -> Logs {threats}")
    print(f"  Flagged for review   : {len(flagged)} -> Logs {flagged}")
    print("\nPipeline complete.\n")

if __name__ == "__main__":
    run_pipeline(SAMPLE_LOGS)