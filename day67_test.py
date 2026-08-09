import sys
import os
import time
import json
import threading
import urllib.request
import shutil
from day67_app import run_server


def verify_dockerfile_static_security():
    dockerfile_path = "Dockerfile.day67"
    if not os.path.exists(dockerfile_path):
        print("🔴 ERROR: Dockerfile.day67 not found!")
        return False

    with open(dockerfile_path, "r") as f:
        content = f.read()

    print("\n--- Running AppSec Static Security Audit on Dockerfile.day67 ---")
    
    checks = {
        "Multi-Stage Build ('AS builder')": "AS builder" in content,
        "Distroless Base ('gcr.io/distroless')": "distroless" in content,
        "Non-Root User Explicitly Enforced ('USER 65532')": "USER 65532" in content or "USER nonroot" in content,
        "Healthcheck Probe Defined ('HEALTHCHECK')": "HEALTHCHECK" in content,
        "Shell-less Runtime Execution": "python3" in content and "ENTRYPOINT" in content
    }

    all_passed = True
    for check_name, passed in checks.items():
        if passed:
            print(f"  🟢 [PASS] {check_name}")
        else:
            print(f"  🔴 [FAIL] {check_name}")
            all_passed = False

    return all_passed


def test_gateway_app():
    docker_available = shutil.which("docker") is not None
    print(f"Docker Daemon Status: {'AVAILABLE' if docker_available else 'OFFLINE (Running AppSec Fallback Mode)'}")

    print("\n--- Test 1: Starting Gateway Core Server Thread ---")
    server_thread = threading.Thread(target=run_server, kwargs={"port": 8085}, daemon=True)
    server_thread.start()
    time.sleep(1)

    print("\n--- Test 2: Healthcheck Endpoint Probe (/health) ---")
    try:
        req = urllib.request.Request("http://localhost:8085/health")
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            print("Healthcheck Response:")
            print(json.dumps(data, indent=2))
            assert resp.status == 200
            assert data["status"] == "HEALTHY"
            print("🟢 Healthcheck Endpoint Passed!")
    except Exception as e:
        print(f"🔴 Healthcheck Endpoint Failed: {e}")
        sys.exit(1)

    print("\n--- Test 3: Gateway Payload Inspection Endpoint (/v1/inspect) ---")
    try:
        payload = json.dumps({"prompt": "Summarize safety protocols for LLM deployment."}).encode("utf-8")
        req = urllib.request.Request("http://localhost:8085/v1/inspect", data=payload, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            print("Inspection Response:")
            print(json.dumps(data, indent=2))
            assert resp.status == 200
            assert data["decision"] == "ALLOW"
            print("🟢 Inspection Endpoint Passed!")
    except Exception as e:
        print(f"🔴 Inspection Endpoint Failed: {e}")
        sys.exit(1)

    audit_passed = verify_dockerfile_static_security()
    if not audit_passed:
        print("\n🔴 AppSec Audit Failed on Dockerfile.day67!")
        sys.exit(1)

    print("\n🟢 All Day 67 AI Security Gateway Core tests passed successfully!")


if __name__ == "__main__":
    test_gateway_app()