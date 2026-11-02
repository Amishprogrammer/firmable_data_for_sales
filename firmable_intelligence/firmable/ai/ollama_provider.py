import httpx

from .model_config import (
    OLLAMA_BASE_URL,
    OLLAMA_MODEL,
    MODEL_OPTIONS,
)


class OllamaProvider:

    def __init__(self):
        self.url = f"{OLLAMA_BASE_URL}/api/chat"
        self.model = OLLAMA_MODEL

    async def generate_json(
        self,
        system_prompt: str,
        user_prompt: str,
        schema: dict,
    ) -> dict:

        payload = {
            "model": self.model,
            "stream": False,
            "format": schema,
            "options": MODEL_OPTIONS,
            "messages": [
                {
                    "role": "system",
                    "content": system_prompt,
                },
                {
                    "role": "user",
                    "content": user_prompt,
                },
            ],
        }

        async with httpx.AsyncClient(timeout=180) as client:
            response = await client.post(
                self.url,
                json=payload,
            )

            response.raise_for_status()

            result = response.json()

        import json

        return json.loads(result["message"]["content"])