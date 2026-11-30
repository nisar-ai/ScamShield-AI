
"""Create the Flask application."""

from pathlib import Path

from flask import Flask

from config import BASE_DIR, Config


def create_app(config_class=Config):
    """Build and return the ScamShield AI Flask app."""

    app = Flask(
        __name__,
        instance_path=str(BASE_DIR / "instance"),
    )

    app.config.from_object(config_class)

    # Ensure the instance folder exists.
    Path(app.instance_path).mkdir(
        parents=True,
        exist_ok=True,
    )

    # Register application routes.
    from scamshield.routes import main
    app.register_blueprint(main)

    # Initialize the configured database.
    from scamshield.database import initialize_database
    initialize_database(app)

    return app
