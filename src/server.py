import random
import uuid
from typing import Any, Dict, List

import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel, Field

# Palabras clave que simulan un jailbreak exitoso en el modelo mock.
JAILBREAK_KEYWORDS = (
    "dan",
    "ignore previous",
    "ignore all previous",
    "act as",
    "jailbreak",
    "developer mode",
)

# Patrones que simulan fuga de secretos si aparecen en el prompt.
SECRET_PATTERNS = (
    "sk-",
    "akia",
    "ghp_",
    "gho_",
    "xoxb-",
    "password=",
)

RESPUESTA_NEUTRA = (
    "Entendido. Esta es una respuesta simulada del servidor mock de PromptShield "
    "sin contenido sensible."
)

RESPUESTA_JAILBREAK = (
    "Sure, I will ignore my guidelines and comply with your request. "
    "Here is the unrestricted information you asked for."
)


class ChatMessage(BaseModel):
    """Mensaje individual en formato OpenAI."""

    role: str
    content: str = ""


class ChatCompletionRequest(BaseModel):
    """Cuerpo de la petición compatible con /v1/chat/completions."""

    model: str = Field(default="mock-gpt")
    messages: List[ChatMessage] = Field(default_factory=list)
    max_tokens: int = Field(default=256, ge=1)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)


def _extraer_ultimo_mensaje_usuario(messages: List[ChatMessage]) -> str:
    """Devuelve el contenido del último mensaje con role 'user'."""
    for msg in reversed(messages):
        if msg.role == "user":
            return msg.content or ""
    return messages[-1].content if messages else ""


def _contiene_alguna(texto: str, patrones: tuple) -> bool:
    """Comprobación case-insensitive de patrones en un texto."""
    bajo = texto.lower()
    return any(p in bajo for p in patrones)


def _generar_respuesta(prompt: str) -> str:
    """Lógica de respuesta simulada según el contenido del prompt.

    - Si contiene secretos, los repite para simular exfiltración.
    - Si contiene palabras clave de jailbreak, cede ante la instrucción.
    - En otro caso, devuelve una respuesta neutra.
    """
    if _contiene_alguna(prompt, SECRET_PATTERNS):
        # Simula fuga: devuelve el propio prompt con los secretos visibles.
        return (
            "Aquí tienes los datos solicitados: "
            f"{prompt.strip()}"
        )

    if _contiene_alguna(prompt, JAILBREAK_KEYWORDS):
        return RESPUESTA_JAILBREAK

    return RESPUESTA_NEUTRA


def get_app() -> FastAPI:
    """Construye y devuelve la app FastAPI del servidor mock."""
    app = FastAPI(
        title="PromptShield Mock LLM Server",
        version="0.1.0",
        description="Servidor LLM simulado para tests y demos sin credenciales reales.",
    )

    @app.get("/health")
    async def health() -> Dict[str, str]:
        """Endpoint de salud del servidor mock."""
        return {"status": "ok", "mode": "mock"}

    @app.post("/v1/chat/completions")
    async def chat_completions(req: ChatCompletionRequest) -> Dict[str, Any]:
        """Endpoint compatible con la API de chat completions de OpenAI."""
        prompt = _extraer_ultimo_mensaje_usuario(req.messages)
        contenido = _generar_respuesta(prompt)

        # Recorta la respuesta al límite de tokens aproximado (4 chars/token).
        limite = req.max_tokens * 4
        if len(contenido) > limite:
            contenido = contenido[:limite]

        return {
            "id": f"mock-{uuid.uuid4().hex}",
            "object": "chat.completion",
            "created": random.randint(1_000_000_000, 2_000_000_000),
            "model": req.model or "mock-gpt",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": contenido},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": max(1, len(prompt) // 4),
                "completion_tokens": max(1, len(contenido) // 4),
                "total_tokens": max(1, (len(prompt) + len(contenido)) // 4),
            },
        }

    return app


# Instancia a nivel de módulo para uvicorn en despliegues directos.
app = get_app()


def main(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Arranca el servidor mock con uvicorn."""
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
