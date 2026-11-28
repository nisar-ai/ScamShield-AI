"""Start the ScamShield AI development server.

From the project folder, after the virtual environment is active:

    python run.py

Then open http://127.0.0.1:5000 in a browser.
"""

import os

from app import create_app

app = create_app()


if __name__ == "__main__":
    # Local development only. The server listens on this computer, not the network.
    debug = os.environ.get("FLASK_DEBUG", "1") == "1"
    app.run(debug=debug, host="127.0.0.1", port=5000)
