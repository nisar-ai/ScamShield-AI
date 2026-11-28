# ScamShield AI

Detect threats. Understand risks. Protect your digital life.

ScamShield AI is an early hackathon build of a digital safety platform. The goal is to help people review suspicious SMS messages, emails, WhatsApp messages, URLs, and QR codes, with support planned for English, Urdu, and Roman Urdu.

This version is the project foundation only. It shows the landing page and a health check. It does not analyze messages, links, or QR codes, and it does not call an AI service.

## Requirements

- Windows
- Python 3.10 or newer
- An internet connection the first time, so `pip` can download Flask

Check Python from Command Prompt:

```cmd
python --version
```

## Virtual environment

A virtual environment keeps this project's Python packages separate from other projects.

If you already have a `venv` or `.venv` folder in this project, do not create another one. Activate the existing environment and continue at the install step.

Create the environment once, from the project folder:

```cmd
cd /d C:\ScamShieldAI
python -m venv venv
```

Activate it in Command Prompt. You should see `(venv)` at the start of the line:

```cmd
venv\Scripts\activate.bat
```

If the existing environment is named `.venv` instead, activate that folder:

```cmd
.venv\Scripts\activate.bat
```

Install the packages listed in `requirements.txt`:

```cmd
pip install -r requirements.txt
```

Leave the environment later with:

```cmd
deactivate
```

## Run the app

Use Command Prompt, with the virtual environment still active:

```cmd
cd /d C:\ScamShieldAI
venv\Scripts\activate.bat
python run.py
```

Then open these addresses in a browser:

- Landing page: http://127.0.0.1:5000
- Health check: http://127.0.0.1:5000/health

The health check returns JSON: `{"status":"ok","service":"ScamShield AI"}`.

Stop the server with `Ctrl+C`.

The development server is for your own computer. It uses a placeholder `SECRET_KEY` until you create a `.env` file. No API keys are required for this version.

## Optional local settings

```cmd
copy .env.example .env
```

Edit `.env` and replace `SECRET_KEY` with a long random string of your own. Do not commit `.env`.

## Project layout

| File | Purpose |
| --- | --- |
| `run.py` | Starts the local Flask server. |
| `config.py` | Reads local settings, including the secret key and future database path. |
| `app/__init__.py` | Builds the Flask app and connects the routes. |
| `app/routes.py` | Serves the landing page and the `/health` check. |
| `app/templates/base.html` | Shared page frame: navigation, footer, and CSS/JS links. |
| `app/templates/index.html` | Landing page content. |
| `app/static/css/style.css` | Custom dark theme. |
| `app/static/js/main.js` | Updates the footer year and navbar style while scrolling. |
| `instance/` | Reserved for the local SQLite database later. |
| `.env.example` | Sample setting names. Safe to commit. No real secrets. |
| `.gitignore` | Tells git to skip virtual environments, secrets, cache files, local databases, and logs. |
| `requirements.txt` | Python packages needed to run the app. |
