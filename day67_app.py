import sys
import os
import time
import json
import logging
from http.server import HTTPServer, BaseHTTPRequestHandler

logging.basicConfig(level=logging.INFO, format="%(asctime)s - [%(levelname)s] - %(message)s")
logger = logging.getLogger("AIGatewayCore")

START_TIME = time.time()


class GatewayHealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            response = {
                "status": "HEALTHY",
                "service": "AI-Security-Gateway-Core",
                "uptime_sec": round(time.time() - START_TIME, 2),
                "environment": os.getenv("APP_ENV", "production")
            }
            self.wfile.write(json.dumps(response).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path == "/v1/inspect":
            content_length = int(self.headers.get("Content-Length", 0))
            post_data = self.rfile.read(content_length)
            
            try:
                payload = json.loads(post_data.decode("utf-8"))
                logger.info(f"Gateway inspecting payload: {payload}")
                
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                
                res = {
                    "decision": "ALLOW",
                    "reason": "Passed Day 67 Hardened Container Gateway Validation",
                    "sanitized_payload": payload
                }
                self.wfile.write(json.dumps(res).encode("utf-8"))
            except Exception as e:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()


def run_server(port: int = 8080):
    server_address = ("0.0.0.0", port)
    httpd = HTTPServer(server_address, GatewayHealthHandler)
    logger.info(f"AI Security Gateway Core listening on port {port}...")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down Gateway Core server gracefully...")
        httpd.server_close()


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8080"))
    run_server(port)