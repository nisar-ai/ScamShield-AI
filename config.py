"""Application configuration for ScamShield AI."""

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent

# Load private local environment variables from .env.
load_dotenv(BASE_DIR / ".env")


class Config:
    """Default Flask application settings."""

    SECRET_KEY = os.environ.get("SECRET_KEY")

    if not SECRET_KEY or SECRET_KEY in {
        "replace-with-a-long-random-secret",
        "change-me",
        "your-secret-key",
    }:
        raise RuntimeError(
            "SECRET_KEY is missing or invalid. "
            "Generate a secure key and add it to your private .env file."
        )

    # When DATABASE_URL is configured, use PostgreSQL.
    # Otherwise, use the local SQLite database.
    DATABASE_URL = os.environ.get("DATABASE_URL")

    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        str(BASE_DIR / "instance" / "scamshield.db"),
    )

    MAX_MESSAGE_LENGTH = 4000
    MAX_CONTENT_LENGTH = 6 * 1024 * 1024