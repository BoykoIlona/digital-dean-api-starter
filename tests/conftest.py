"""Ensure an ephemeral test JWT secret exists before importing app.main."""
import os
import secrets

os.environ.setdefault("DEAN_JWT_SECRET_HEX", secrets.token_hex(32))
