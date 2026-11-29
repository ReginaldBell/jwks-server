"""Entry point: `python -m jwks_server.main` serves on port 8080.

The database is created in the current working directory, where the Gradebot
client looks for it. NOT_MY_KEY must be set in the environment.
"""

import uvicorn

from .app import create_app


def main() -> None:
    """Create the app (and the database) and serve it on 127.0.0.1:8080."""
    try:
        app = create_app()
    except RuntimeError as exc:  # NOT_MY_KEY missing: exit with the message, no traceback
        raise SystemExit(str(exc)) from exc
    uvicorn.run(app, host="127.0.0.1", port=8080)


if __name__ == "__main__":
    main()
