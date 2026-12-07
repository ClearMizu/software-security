"""Student fixes for the Week 5 XSS and CSRF exercise."""

import html
import secrets


def render_name(value: str) -> str:
    """Encode untrusted names for HTML text."""
    return html.escape(value)


def render_comment(value: str) -> str:
    """Encode untrusted comments for HTML text."""
    return html.escape(value)


def allow_post(session_cookie: str, submitted_token: str, expected_token: str) -> bool:
    """Allow posts only for the sandbox session and its nonempty CSRF token."""
    if session_cookie != "abc123":
        return False
    if not submitted_token or not expected_token:
        return False
    if not secrets.compare_digest(submitted_token.encode(), expected_token.encode()):
        return False
    return True
