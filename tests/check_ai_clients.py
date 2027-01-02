"""Runs the real OpenAI and Anthropic libraries against a small local server, to prove VEIL calls them correctly."""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.ai_analyzer import AIAnalyzer  # noqa: E402

seen = []


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        seen.append((self.path, body))
        if "messages" in self.path:
            reply = {"id": "m", "type": "message", "role": "assistant", "model": body["model"], "stop_reason": "end_turn",
                     "stop_sequence": None, "content": [{"type": "text", "text": "hello"}],
                     "usage": {"input_tokens": 1, "output_tokens": 1}}
        else:
            reply = {"id": "c", "object": "chat.completion", "created": 1, "model": body["model"],
                     "choices": [{"index": 0, "finish_reason": "stop",
                                  "message": {"role": "assistant", "content": "hello"}}]}
        data = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


server = HTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{server.server_port}"
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1"
os.environ["OPENAI_BASE_URL"], os.environ["ANTHROPIC_BASE_URL"] = base + "/v1", base
for key, provider in (("sk-test", "openai"), ("sk-ant-test", "anthropic")):
    ai = AIAnalyzer(key)
    assert ai.provider == provider and ai.is_available, ai.setup_error
    answer = ai._call_ai("system", "visit my-bank.example")
    assert answer == "hello", answer
    assert "my-bank" not in json.dumps(seen[-1]), seen[-1]
    print(provider, "ok", seen[-1][0], seen[-1][1]["model"])
