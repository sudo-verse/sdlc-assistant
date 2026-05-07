"""
Unified AI client — abstracts OpenAI, Groq, and Gemini behind a single interface.

The client auto-selects the provider based on the ``AI_PROVIDER`` environment
variable (or ``settings.ai_provider``).  All providers use the OpenAI-compatible
API format, so the same request structure works for all three.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from sdlc_assistant.config import settings

logger = logging.getLogger("sdlc_assistant.ai.client")


class AIClient:
    """Thin wrapper around OpenAI / Groq / Gemini chat completions.

    Usage::

        client = AIClient()
        response = client.chat("Explain this vulnerability: ...")
    """

    def __init__(self, provider: str | None = None) -> None:
        self.provider = provider or settings.ai_provider
        self._client = self._build_client()
        self._model = self._get_model()
        logger.info("AI client initialized: provider=%s, model=%s", self.provider, self._model)

    def _build_client(self) -> Any:
        """Instantiate the appropriate SDK client."""
        if self.provider == "openai":
            from openai import OpenAI

            if not settings.openai_api_key:
                raise ValueError("OPENAI_API_KEY is required when AI_PROVIDER=openai")
            return OpenAI(api_key=settings.openai_api_key)

        elif self.provider == "groq":
            from groq import Groq

            if not settings.groq_api_key:
                raise ValueError("GROQ_API_KEY is required when AI_PROVIDER=groq")
            return Groq(api_key=settings.groq_api_key)

        elif self.provider == "gemini":
            from openai import OpenAI

            if not settings.gemini_api_key:
                raise ValueError("GEMINI_API_KEY is required when AI_PROVIDER=gemini")
            return OpenAI(
                api_key=settings.gemini_api_key,
                base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
            )

        else:
            raise ValueError(f"Unsupported AI provider: {self.provider}")

    def _get_model(self) -> str:
        if self.provider == "openai":
            return settings.openai_model
        elif self.provider == "gemini":
            return settings.gemini_model
        return settings.groq_model

    def chat(
        self,
        prompt: str,
        *,
        system_message: str = "You are a senior application security engineer.",
        temperature: float = 0.2,
        max_tokens: int = 1024,
    ) -> str:
        """Send a chat completion request and return the response text.

        Args:
            prompt:         The user message / analysis prompt.
            system_message: System-level instruction.
            temperature:    Sampling temperature (lower = more deterministic).
            max_tokens:     Maximum response length.

        Returns:
            The assistant's response text.

        Raises:
            RuntimeError: If the API call fails after retries.
        """
        messages = [
            {"role": "system", "content": system_message},
            {"role": "user", "content": prompt},
        ]

        try:
            response = self._client.chat.completions.create(
                model=self._model,
                messages=messages,
                temperature=temperature,
                max_tokens=max_tokens,
            )
            content = response.choices[0].message.content or ""
            logger.debug("AI response (%d chars): %s...", len(content), content[:100])
            return content.strip()

        except Exception as exc:
            logger.error("AI API call failed: %s", exc)
            raise RuntimeError(f"AI API call failed: {exc}") from exc

    def chat_json(
        self,
        prompt: str,
        **kwargs: Any,
    ) -> dict:
        """Send a prompt expecting a JSON response, parse and return it.

        Falls back to returning ``{"raw_response": text}`` if JSON parsing fails.
        """
        raw = self.chat(prompt, **kwargs)

        # Strip markdown code fences if present
        cleaned = raw.strip()
        if cleaned.startswith("```"):
            lines = cleaned.split("\n")
            # Remove first and last lines (the fences)
            lines = [l for l in lines if not l.strip().startswith("```")]
            cleaned = "\n".join(lines)

        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            logger.warning("Failed to parse AI response as JSON, returning raw text")
            return {"raw_response": raw}
