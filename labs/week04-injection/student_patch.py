"""Student fixes for the Week 4 injection lab."""

import re
import sqlite3


def authenticate(user: str, pw: str, db_path: str = "/tmp/week04.db") -> bool:
    """Authenticate without allowing user input to become SQL syntax."""
    con = sqlite3.connect(db_path)
    try:
        row = con.execute(
            "SELECT password FROM users WHERE username = ?",
            (user,),
        ).fetchone()
    finally:
        con.close()
    return row is not None and row[0] == pw


def ping_argv(host: str) -> list[str]:
    """Return a shell-free ping argument vector for a validated host."""
    if not isinstance(host, str):
        raise ValueError("invalid host")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", host):
        raise ValueError("invalid host")
    if host.startswith("-"):
        raise ValueError("invalid host")
    return ["ping", "-c", "1", host]
