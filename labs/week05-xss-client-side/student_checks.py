"""Standalone checks for the Week 5 student controls."""

import html

from student_patch import allow_post, render_comment, render_name


def main():
    payload = '<script>alert("XSS")</script> & text'
    for render in (render_name, render_comment):
        assert render("Alice") == "Alice", "Ordinary text must remain unchanged"
        result = render(payload)
        assert "<script>" not in result, "HTML tags must render as text"
        assert html.unescape(result) == payload, "Attack text must be preserved"

    assert allow_post("abc123", "token", "token"), "Valid post must pass"
    assert not allow_post("", "token", "token"), "Missing session must fail"
    assert not allow_post("wrong", "token", "token"), "Wrong session must fail"
    assert not allow_post("abc123", "", "token"), "Missing token must fail"
    assert not allow_post("abc123", "wrong", "token"), "Wrong token must fail"
    assert not allow_post("abc123", "", ""), "Empty expected token must fail"
    assert not allow_post("abc123", "é", "token"), "Non-ASCII token must fail"
    print("Week 5 controls passed")


if __name__ == "__main__":
    main()
