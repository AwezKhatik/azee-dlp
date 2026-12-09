"""Custom policy expressions use Google's RE2, never a backtracking fallback."""
import re2

MAX_PATTERN_LENGTH = 256
MAX_MATCHES = 100
MAX_MEMORY = 1024 * 1024


class PatternError(ValueError):
    """Invalid or unsupported custom expression."""


def compile_pattern(pattern: str):
    if not isinstance(pattern, str) or not 1 <= len(pattern) <= MAX_PATTERN_LENGTH:
        raise PatternError("RE2 patterns must contain 1–256 characters")
    options = re2.Options()
    options.case_sensitive = False
    options.max_mem = MAX_MEMORY
    # Native compiler messages can contain policy text. Return a safe message.
    options.log_errors = False
    try:
        return re2.compile(pattern, options=options)
    except re2.error:
        raise PatternError("Invalid or unsupported RE2 expression; lookaround and backreferences are not supported") from None


def count_pattern_matches(pattern: str, text: str) -> int:
    compiled = compile_pattern(pattern)
    count = 0
    try:
        for _ in compiled.finditer(text):
            count += 1
            if count >= MAX_MATCHES:
                break
    except re2.error:
        raise PatternError("RE2 inspection could not complete") from None
    return count
