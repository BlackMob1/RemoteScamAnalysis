"""Bounded lexical evidence helpers. Never evaluate or execute input code."""
import re

_START = re.compile(r"//|/\*|/|[\"'`]")


def lexical_spans(text, javascript=False):
    """Yield content spans of real literals, excluding comments and JS regexes.

    A quote-pair regex alone desynchronizes on quotes inside regular expressions
    and comments, accidentally turning property accesses into hostname literals.
    Interpolated templates are not constant strings and are deliberately excluded.
    """
    cursor = 0
    while True:
        match = _START.search(text, cursor)
        if not match:
            return
        start = match.start(); token = match.group()
        if token == '//':
            end = text.find('\n', match.end())
            cursor = len(text) if end < 0 else end + 1
            yield start,cursor,'comment'
            continue
        if token == '/*':
            end = text.find('*/', match.end())
            cursor = len(text) if end < 0 else end + 2
            yield start,cursor,'comment'
            continue
        if token == '/':
            # Regex literals occur where an operand is expected, not after a
            # value (division). This is lexical, not a JavaScript interpreter.
            prefix = text[max(0, start-32):start].rstrip()
            operand = not prefix or prefix[-1:] in '=(:,[!&|?{};>' or bool(re.search(r'\b(?:return|case|throw)\s*$', prefix))
            if not (javascript and operand):
                cursor = match.end(); continue
            i = match.end(); bracket = False; escaped = False
            while i < len(text) and text[i] not in '\r\n':
                c = text[i]
                if escaped: escaped = False
                elif c == '\\': escaped = True
                elif c == '[': bracket = True
                elif c == ']': bracket = False
                elif c == '/' and not bracket: break
                i += 1
            cursor = i+1 if i < len(text) and text[i] == '/' else match.end()
            if cursor > match.end():yield start,cursor,'regex'
            continue
        i = match.end(); escaped = False; dynamic = False
        while i < len(text):
            c = text[i]
            if escaped: escaped = False
            elif c == '\\': escaped = True
            elif c == token: break
            elif token == '`' and text.startswith('${', i): dynamic = True
            elif c in '\r\n' and token != '`': break
            i += 1
        if i < len(text) and text[i] == token:
            yield start,i+1,'dynamic_template' if dynamic else 'string'
            cursor = i+1
        else:
            cursor = i+1


def string_spans(text, javascript=False):
    for a,b,kind in lexical_spans(text,javascript):
        if kind=='string':yield a+1,b-1


def bounded_evidence(text, limit=1024):
    text = re.sub(r'\s+', ' ', text).strip()
    return text if len(text) <= limit else text[:limit] + ' [evidence truncated]'
