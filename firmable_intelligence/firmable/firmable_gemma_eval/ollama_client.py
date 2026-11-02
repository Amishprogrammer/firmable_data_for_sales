import json
import time
import urllib.request
import urllib.error

class OllamaError(RuntimeError):
    pass

class OllamaClient:
    def __init__(self, base_url, model, timeout=180, temperature=0, num_ctx=8192, retries=2):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.temperature = temperature
        self.num_ctx = num_ctx
        self.retries = retries

    def chat(self, system_prompt, user_prompt, json_mode=True):
        payload = {
            "model": self.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "options": {
                "temperature": self.temperature,
                "num_ctx": self.num_ctx,
            },
        }
        if json_mode:
            payload["format"] = "json"

        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + "/api/chat",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        last_error = None
        for attempt in range(self.retries + 1):
            started = time.time()
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as response:
                    result = json.loads(response.read().decode("utf-8"))
                message = result.get("message", {}).get("content", "")
                return {
                    "content": message,
                    "duration_seconds": round(time.time() - started, 3),
                    "prompt_eval_count": result.get("prompt_eval_count"),
                    "eval_count": result.get("eval_count"),
                    "total_duration_ns": result.get("total_duration"),
                    "load_duration_ns": result.get("load_duration"),
                }
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                last_error = exc
                if attempt < self.retries:
                    time.sleep(1.5 * (attempt + 1))
        raise OllamaError(f"Ollama request failed after retries: {last_error}")
