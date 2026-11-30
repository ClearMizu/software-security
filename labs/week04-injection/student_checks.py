"""Small checker for the Week 4 student patch."""

import os
import sqlite3
import tempfile

from student_patch import authenticate, ping_argv


def make_db():
    handle = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    handle.close()
    con = sqlite3.connect(handle.name)
    con.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)"
    )
    con.executemany(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        [("alice", "alicepw"), ("bob", "bobpw")],
    )
    con.commit()
    con.close()
    return handle.name


def rejected(call, value):
    try:
        call(value)
    except (TypeError, ValueError):
        return True
    return False


def main():
    db_path = make_db()
    try:
        assert authenticate("alice", "alicepw", db_path)
        assert not authenticate("alice", "wrongpw", db_path)
        assert not authenticate("alice'--", "x", db_path)
        assert not authenticate("x' OR '1'='1'--", "x", db_path)

        assert ping_argv("127.0.0.1") == ["ping", "-c", "1", "127.0.0.1"]
        assert ping_argv("localhost") == ["ping", "-c", "1", "localhost"]
        assert rejected(ping_argv, "127.0.0.1;id")
        assert rejected(ping_argv, "127.0.0.1|whoami")
        assert rejected(ping_argv, "-f")

        print("PASS: valid login accepted")
        print("PASS: wrong password rejected")
        print("PASS: SQL comment/OR injection rejected")
        print("PASS: valid ping argument accepted")
        print("PASS: shell separators rejected")
        print("PASS: ping option rejected")
        print("ALL STUDENT CHECKS PASSED")
    finally:
        os.unlink(db_path)


if __name__ == "__main__":
    main()
