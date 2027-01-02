"""Unified LLM factory (Gemini API / local Ollama) with token, latency, and LangSmith support."""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass
from typing import Any

from app.core.config import settings

logger = logging.getLogger(__name__)


@dataclass
class LLMCallResult:
    """Structured result from an LLM invocation (honestly flags fallback when offline)."""

    text: str | None
    provider: str
    latency_ms: float
    prompt_tokens: int = 0
    completion_tokens: int = 0
    error: str | None = None


def configure_langsmith_env() -> bool:
    """Enable LangSmith tracing env vars when explicitly configured in .env."""
    if settings.LANGSMITH_TRACING and settings.LANGSMITH_API_KEY:
        os.environ["LANGCHAIN_TRACING_V2"] = "true"
        os.environ["LANGCHAIN_API_KEY"] = settings.LANGSMITH_API_KEY
        os.environ["LANGCHAIN_PROJECT"] = settings.LANGSMITH_PROJECT
        return True
    return False


def build_chat_model() -> tuple[Any | None, str]:
    """Instantiate configured LangChain chat model, or return (None, 'deterministic_fallback')."""
    provider = settings.LLM_PROVIDER.lower()
    if provider == "gemini":
        if not settings.GEMINI_API_KEY:
            return None, "deterministic_fallback"
        try:
            from langchain_google_genai import ChatGoogleGenerativeAI

            model = ChatGoogleGenerativeAI(
                model=settings.GEMINI_MODEL,
                google_api_key=settings.GEMINI_API_KEY,
                temperature=0.1,
                max_retries=2,
            )
            return model, f"gemini:{settings.GEMINI_MODEL}"
        except Exception as exc:
            logger.warning("Gemini model initialization failed: %s", exc)
            return None, "deterministic_fallback"

    if provider == "ollama":
        try:
            from langchain_ollama import ChatOllama

            model = ChatOllama(
                model=settings.OLLAMA_MODEL,
                base_url=settings.OLLAMA_BASE_URL,
                temperature=0.1,
            )
            return model, f"ollama:{settings.OLLAMA_MODEL}"
        except Exception as exc:
            logger.warning("Ollama model initialization failed: %s", exc)
            return None, "deterministic_fallback"

    return None, "deterministic_fallback"


def invoke_soc_llm(system_prompt: str, user_prompt: str) -> LLMCallResult:
    """Call the configured LLM safely and capture latency + token usage metrics."""
    configure_langsmith_env()
    model, provider_label = build_chat_model()
    start = time.perf_counter()

    if model is None:
        return LLMCallResult(
            text=None,
            provider="deterministic_fallback",
            latency_ms=round((time.perf_counter() - start) * 1000.0, 2),
        )

    try:
        from langchain_core.messages import HumanMessage, SystemMessage

        response = model.invoke(
            [
                SystemMessage(content=system_prompt),
                HumanMessage(content=user_prompt),
            ]
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        content = getattr(response, "content", "")
        if isinstance(content, list):
            content = " ".join(str(part.get("text", part)) if isinstance(part, dict) else str(part) for part in content)

        usage = getattr(response, "usage_metadata", None) or {}
        prompt_tokens = int(usage.get("input_tokens", 0) or 0)
        completion_tokens = int(usage.get("output_tokens", 0) or 0)

        return LLMCallResult(
            text=str(content).strip(),
            provider=provider_label,
            latency_ms=elapsed_ms,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
        )
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        logger.warning("LLM invocation failed (%s); falling back cleanly: %s", provider_label, exc)
        return LLMCallResult(
            text=None,
            provider=provider_label,
            latency_ms=elapsed_ms,
            error=str(exc),
        )
