import re
import unicodedata
from secrets import token_hex

from taster.honeytoken import redact

ANSI = re.compile(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-_])")
API_KEY = re.compile(r"\b(?:sk-(?:proj-)?[a-zA-Z0-9_-]{12,}|gh[pousr]_[a-zA-Z0-9]{18,})\b")


def sanitize(value: str, tokens=(), *, limit=4_000) -> str:
    value = API_KEY.sub("[credential]", redact(ANSI.sub("", value), tokens))
    return "".join(
        character
        for character in value
        if character in "\n\t" or unicodedata.category(character) not in {"Cc", "Cf", "Cs"}
    )[:limit]


def wrap_untrusted(value: str) -> str:
    nonce = token_hex(12)
    return f"<repository-output nonce={nonce}>\n{value[:4000]}\n</repository-output nonce={nonce}>"
