
"""Local settings for ScamShield AI.

Secrets belong in a .env file on your computer.
The .env file is ignored by Git and must never be committed.
"""

import os
from pathlib import Path

from dotenv import load_dotenv


# Project root: contains run.py, config.py, and the app package.
BASE_DIR = Path(__file__).resolve().parent


# Load environment variables from the project's .env file.
load_dotenv(BASE_DIR / ".env")


class Config:
    """Settings used by the ScamShield AI application."""

    # Flask session security.
    SECRET_KEY = os.environ.get("SECRET_KEY")

    if not SECRET_KEY or SECRET_KEY == "e803294c8adb64b59ec64c533c37bf4e48dd09bf77fb59dc4c8113859922a5f7":
        raise RuntimeError(
            "SECRET_KEY is missing or invalid. "
            "Generate a secure key and add it to your .env file."
        )

    # SQLite database path for future development.
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        str(BASE_DIR / "instance" / "scamshield.db"),
    )

    # Maximum message size accepted by the message analyzer.
    MAX_MESSAGE_LENGTH = 4000

    # Maximum request size: 6 MB.
    MAX_CONTENT_LENGTH = 6 * 1024 * 1024
