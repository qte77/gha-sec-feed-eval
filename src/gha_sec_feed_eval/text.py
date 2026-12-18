"""Make text from the feed visible before it goes into a report or a log."""


def visible(text: str, also: str = "") -> str:
    r"""Replace every non-printable character, and those in `also`, by `\u{<hex>}`.

    The result is a single line without control, line-separator or
    text-direction characters.
    """
    return "".join(
        ch if ch.isprintable() and ch not in also else f"\\u{{{ord(ch):x}}}" for ch in text
    )
