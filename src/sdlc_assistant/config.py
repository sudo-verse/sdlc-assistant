"""
Configuration module — loads settings from environment variables and .env files.

All configuration is centralized here. Other modules import `settings` to
access API keys, model names, log levels, and scanner paths.
"""

from __future__ import annotations

import logging
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

# ---------------------------------------------------------------------------
# Load .env from project root (if present)
# ---------------------------------------------------------------------------
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
load_dotenv(_PROJECT_ROOT / ".env")


# ---------------------------------------------------------------------------
# Data class holding all runtime configuration
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Settings:
    """Immutable application settings populated from environment variables."""

    # AI provider: "openai", "groq", or "gemini"
    ai_provider: str = field(
        default_factory=lambda: os.getenv("AI_PROVIDER", "openai").lower()
    )

    # OpenAI
    openai_api_key: str = field(
        default_factory=lambda: os.getenv("OPENAI_API_KEY", "")
    )
    openai_model: str = field(
        default_factory=lambda: os.getenv("OPENAI_MODEL", "gpt-4o")
    )

    # Groq
    groq_api_key: str = field(
        default_factory=lambda: os.getenv("GROQ_API_KEY", "")
    )
    groq_model: str = field(
        default_factory=lambda: os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
    )

    # Gemini (via OpenAI-compatible endpoint)
    gemini_api_key: str = field(
        default_factory=lambda: os.getenv("GEMINI_API_KEY", "")
    )
    gemini_model: str = field(
        default_factory=lambda: os.getenv("GEMINI_MODEL", "gemini-2.5-pro")
    )

    # Logging
    log_level: str = field(
        default_factory=lambda: os.getenv("LOG_LEVEL", "INFO").upper()
    )

    # Paths
    reports_dir: str = field(
        default_factory=lambda: os.getenv("REPORTS_DIR", "reports_output")
    )

    def validate(self) -> list[str]:
        """Return a list of configuration problems (empty = all good)."""
        problems: list[str] = []
        if self.ai_provider == "openai" and not self.openai_api_key:
            problems.append("OPENAI_API_KEY is not set (required when AI_PROVIDER=openai)")
        if self.ai_provider == "groq" and not self.groq_api_key:
            problems.append("GROQ_API_KEY is not set (required when AI_PROVIDER=groq)")
        if self.ai_provider == "gemini" and not self.gemini_api_key:
            problems.append("GEMINI_API_KEY is not set (required when AI_PROVIDER=gemini)")
        if self.ai_provider not in ("openai", "groq", "gemini"):
            problems.append(f"AI_PROVIDER must be 'openai', 'groq', or 'gemini', got '{self.ai_provider}'")
        return problems


# ---------------------------------------------------------------------------
# Singleton settings instance
# ---------------------------------------------------------------------------
settings = Settings()


# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------
def setup_logging(level: str | None = None) -> logging.Logger:
    """Configure and return the application-wide logger.

    Args:
        level: Override the log level from settings.

    Returns:
        The root ``sdlc_assistant`` logger.
    """
    effective_level = level or settings.log_level

    # Root logger for the package
    logger = logging.getLogger("sdlc_assistant")
    if logger.handlers:
        return logger  # already configured

    logger.setLevel(getattr(logging, effective_level, logging.INFO))

    handler = logging.StreamHandler(sys.stderr)
    handler.setLevel(logger.level)

    formatter = logging.Formatter(
        fmt="%(asctime)s │ %(levelname)-8s │ %(name)s │ %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)

    return logger
