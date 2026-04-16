import os
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/run")
def run():
    # Intentionally insecure patterns for demo tooling.
    cmd = request.json.get("cmd", "echo hello")
    out = subprocess.check_output(cmd, shell=True)  # nosec (demo)
    return {"output": out.decode("utf-8", errors="ignore")}


@app.get("/config")
def config():
    # Intentionally “sensitive” demo env read.
    key = os.getenv("DEMO_API_KEY", "missing")
    return {"key": key}


if __name__ == "__main__":
    app.run("127.0.0.1", 5005, debug=True)

