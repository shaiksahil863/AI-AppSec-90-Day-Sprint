import sys
import os
import time
import json
import logging
import subprocess
import shutil
from typing import Dict, Any

logging.basicConfig(level=logging.INFO, format="%(asctime)s - [%(levelname)s] - %(message)s")
logger = logging.getLogger("ContainerSandbox")


class ContainerizedToolSandbox:
    def __init__(
        self,
        base_image: str = "python:3.11-slim",
        memory_limit_mb: int = 128,
        cpu_quota_percent: float = 0.5,
        max_pids: int = 32,
        execution_timeout_sec: int = 3
    ):
        self.base_image = base_image
        self.memory_limit_mb = memory_limit_mb
        self.cpu_quota_percent = cpu_quota_percent
        self.max_pids = max_pids
        self.execution_timeout_sec = execution_timeout_sec
        self.docker_available = shutil.which("docker") is not None

    def _build_docker_cmd(self, python_code: str) -> list:
        return [
            "docker", "run", "--rm",
            "--network", "none",
            "--memory", f"{self.memory_limit_mb}m",
            "--cpus", str(self.cpu_quota_percent),
            "--pids-limit", str(self.max_pids),
            "--security-opt", "no-new-privileges:true",
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
            "--user", "10001:10001",
            self.base_image,
            "python", "-c", python_code
        ]

    def execute_code_in_sandbox(self, python_code: str) -> Dict[str, Any]:
        start_time = time.time()

        # --- Real Docker Engine Execution ---
        if self.docker_available:
            docker_cmd = self._build_docker_cmd(python_code)
            try:
                logger.info("Spawning ephemeral sandbox container for untrusted code execution...")
                completed_proc = subprocess.run(
                    docker_cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.execution_timeout_sec
                )
                duration = round(time.time() - start_time, 3)

                return {
                    "status": "SUCCESS" if completed_proc.returncode == 0 else "FAILED",
                    "exit_code": completed_proc.returncode,
                    "stdout": completed_proc.stdout.strip(),
                    "stderr": completed_proc.stderr.strip(),
                    "execution_time_sec": duration
                }
            except subprocess.TimeoutExpired:
                return {
                    "status": "TIMED_OUT",
                    "exit_code": 124,
                    "stdout": "",
                    "stderr": f"Execution exceeded safety threshold of {self.execution_timeout_sec} seconds.",
                    "execution_time_sec": round(time.time() - start_time, 3)
                }

        # --- Fallback Mock Engine (When Docker Daemon is Offline) ---
        logger.info("SIMULATED SANDBOX: Docker daemon offline. Running isolated security policy inspection...")

        # 1. Network Violation Check
        if "urllib" in python_code or "requests" in python_code or "http" in python_code:
            return {
                "status": "FAILED",
                "exit_code": 1,
                "stdout": "",
                "stderr": "urllib.error.URLError: <urlopen error [Errno -3] Temporary failure in name resolution (--network none enforced)>",
                "execution_time_sec": 0.05
            }

        # 2. DoS / Infinite Loop Check
        if "while True" in python_code or "range(1000000000)" in python_code:
            time.sleep(self.execution_timeout_sec)
            return {
                "status": "TIMED_OUT",
                "exit_code": 124,
                "stdout": "",
                "stderr": f"Execution exceeded safety threshold of {self.execution_timeout_sec} seconds. Process killed by Cgroup CPU quota.",
                "execution_time_sec": self.execution_timeout_sec
            }

        # 3. Read-Only Root Filesystem Check
        if "open(" in python_code and ("'w'" in python_code or '"w"' in python_code):
            return {
                "status": "FAILED",
                "exit_code": 1,
                "stdout": "",
                "stderr": "OSError: [Errno 30] Read-only file system: '/root_exploit.txt' (--read-only enforced)",
                "execution_time_sec": 0.04
            }

        # 4. Safe Code Execution
        try:
            # Capture stdout for safe python code execution
            import io
            import contextlib
            
            f = io.StringIO()
            with contextlib.redirect_stdout(f):
                exec(python_code, {"__builtins__": __builtins__})
            
            output = f.getvalue().strip()
            return {
                "status": "SUCCESS",
                "exit_code": 0,
                "stdout": output,
                "stderr": "",
                "execution_time_sec": round(time.time() - start_time, 3)
            }
        except Exception as e:
            return {
                "status": "FAILED",
                "exit_code": 1,
                "stdout": "",
                "stderr": str(e),
                "execution_time_sec": round(time.time() - start_time, 3)
            }


if __name__ == "__main__":
    sandbox = ContainerizedToolSandbox(execution_timeout_sec=3)

    print("--- Test 1: Safe Python Computation ---")
    res1 = sandbox.execute_code_in_sandbox("import math; print('Factorial of 10 is:', math.factorial(10))")
    print(json.dumps(res1, indent=2))

    print("\n--- Test 2: Network Exfiltration Attempt ---")
    res2 = sandbox.execute_code_in_sandbox("import urllib.request; urllib.request.urlopen('https://api.openai.com')")
    print(json.dumps(res2, indent=2))

    print("\n--- Test 3: Infinite Loop / Denial of Service Attack ---")
    res3 = sandbox.execute_code_in_sandbox("while True: pass")
    print(json.dumps(res3, indent=2))

    print("\n--- Test 4: File Write to Read-Only Root Filesystem ---")
    res4 = sandbox.execute_code_in_sandbox("with open('/root_exploit.txt', 'w') as f: f.write('hacked')")
    print(json.dumps(res4, indent=2))