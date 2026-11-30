"""Exact translations for the supported subset of GeoSite hostname regexps."""

import json
import re
from re import _constants as C
from re import _parser

DOMAIN_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-._")
DIGITS = frozenset("0123456789")
# Large finite sets belong in a matcher, rather than thousands of iOS rules.
MAX_EXPANSION = 1_024
BEGIN = (C.AT, C.AT_BEGINNING)
END = (C.AT, C.AT_END)


class UnportableRegex(ValueError):
    """The available hostname rules cannot express this pattern within our limits."""


def _union(left, right):
    values = left | right
    if len(values) > MAX_EXPANSION:
        raise UnportableRegex("finite expansion exceeds the rule limit")
    return values


def _join(left, right):
    if len(left) * len(right) > MAX_EXPANSION:
        raise UnportableRegex("finite expansion exceeds the rule limit")
    return {a + b for a in left for b in right}


def _characters(tokens):
    chars = set()
    for operation, value in tokens:
        if operation == C.LITERAL:
            chars.add(chr(value))
        elif operation == C.RANGE:
            first, last = value
            if last - first > len(DOMAIN_CHARS):
                raise UnportableRegex("character range is outside normalized hostnames")
            chars.update(chr(number) for number in range(first, last + 1))
        elif operation == C.CATEGORY and value == C.CATEGORY_DIGIT:
            chars.update(DIGITS)
        elif operation == C.CATEGORY and value == C.CATEGORY_WORD:
            chars.update(DOMAIN_CHARS - {".", "-"})
        else:
            raise UnportableRegex("character class requires regexp semantics")
    if not chars or not chars <= DOMAIN_CHARS:
        raise UnportableRegex("character class is outside normalized hostnames")
    return chars


def _repeat(minimum, maximum, child):
    unit = _expand(child)
    if maximum == C.MAXREPEAT:
        if unit == {"?"}:
            return {"?" * minimum + "*"}
        raise UnportableRegex("unbounded repetition of a restricted character or group")
    if maximum > 253:
        raise UnportableRegex("repeat bound exceeds the hostname length limit")
    current, result = {""}, set()
    for count in range(maximum + 1):
        if count >= minimum:
            result = _union(result, current)
        if count < maximum:
            current = _join(current, unit)
    return result


def _token(operation, value):
    if operation == C.LITERAL:
        return _characters([(operation, value)])
    if operation == C.ANY:
        return {"?"}
    if operation in (C.IN, C.CATEGORY):
        return _characters(value if operation == C.IN else [(operation, value)])
    if operation == C.SUBPATTERN:
        _, added, removed, child = value
        if not added and not removed:
            return _expand(child)
    if operation == C.BRANCH:
        result = set()
        for branch in value[1]:
            result = _union(result, _expand(branch))
        return result
    if operation in (C.MAX_REPEAT, C.MIN_REPEAT):
        return _repeat(*value)
    raise UnportableRegex(f"operator requires regexp semantics: {operation}")


def _expand(tokens):
    result = {""}
    for operation, value in tokens:
        result = _join(result, _token(operation, value))
    return result


def _domain_boundary(token):
    operation, value = token
    if operation == C.SUBPATTERN:
        _, added, removed, child = value
        if not added and not removed and len(child) == 1:
            return _domain_boundary(child[0])
    if operation == C.BRANCH:
        alternatives = [list(branch) for branch in value[1]]
        return len(alternatives) == 2 and all(
            branch in alternatives for branch in ([BEGIN], [(C.LITERAL, ord("."))])
        )
    return False


def _covered_by_suffix(tokens, suffixes):
    # A literal dot before the registered suffix is required. A partial last
    # label such as the "example.com" in "otherexample.com" proves no match.
    tail = []
    for operation, value in reversed(tokens):
        if operation != C.LITERAL:
            break
        tail.append(chr(value))
    text = "".join(reversed(tail))
    return any(text[index + 1:] in suffixes for index, char in enumerate(text) if char == ".")


def convert_regex(expression, existing_suffixes):
    """Return (status, rules). A 'covered' pattern already matches a GeoSite suffix."""
    try:
        parsed = _parser.parse(expression, re.ASCII)
    except re.error as error:
        raise UnportableRegex(str(error)) from error
    tokens = list(parsed)
    if parsed.state.flags != re.ASCII or len(tokens) < 2 or tokens[-1] != END:
        raise UnportableRegex("need an end anchor and ordinary ASCII regexp semantics")
    mode = "search"
    if tokens[0] == BEGIN:
        mode = "exact"
    elif _domain_boundary(tokens[0]):
        mode = "suffix"
    start = 0 if mode == "search" else 1
    body = tokens[start:-1]
    if _covered_by_suffix(body, existing_suffixes):
        return "covered", set()

    rules = set()
    for value in _expand(body):
        if not value:
            raise UnportableRegex("empty hostname match")
        if mode == "search":
            rules.add(("DOMAIN-WILDCARD", "*" + value))
        elif "*" in value or "?" in value:
            rules.add(("DOMAIN-WILDCARD", value))
            if mode == "suffix":
                rules.add(("DOMAIN-WILDCARD", "*." + value))
        else:
            kind = "DOMAIN" if mode == "exact" else "DOMAIN-SUFFIX"
            rules.add((kind, value))
    return "converted", rules


def mihomo_rule(rule):
    kind, value = rule
    if kind != "DOMAIN-WILDCARD":
        return rule
    chars = {"*": ".*", "?": "."}
    expression = "".join(chars.get(char, re.escape(char)) for char in value)
    return "DOMAIN-REGEX", f"^{expression}$"


_SAFE_CATEGORIES = {C.CATEGORY_DIGIT, C.CATEGORY_WORD, C.CATEGORY_NOT_SPACE}
_SAFE_ESCAPES = frozenset(r"dSw.^$*+?{}[]\|()-")
_SINGLE_CHAR = {C.LITERAL, C.NOT_LITERAL, C.ANY, C.IN}


def _check_script_tokens(tokens):
    """Limit JavaScript backtracking to a few simple single-character repeats."""
    repeats = 0
    for operation, value in tokens:
        if operation in (C.LITERAL, C.NOT_LITERAL, C.ANY, C.RANGE, C.NEGATE):
            continue
        if operation == C.CATEGORY and value in _SAFE_CATEGORIES:
            continue
        if operation == C.AT and value in (C.AT_BEGINNING, C.AT_END):
            continue
        if operation == C.IN:
            repeats += _check_script_tokens(value)
        elif operation == C.SUBPATTERN and not (value[1] or value[2]):
            repeats += _check_script_tokens(value[3])
        elif operation == C.BRANCH:
            repeats += max(_check_script_tokens(branch) for branch in value[1])
        elif operation in (C.MAX_REPEAT, C.MIN_REPEAT):
            minimum, maximum, body = value
            if maximum != C.MAXREPEAT and maximum > 253:
                raise UnportableRegex("script repeat bound exceeds the hostname length limit")
            if maximum > 1 and (len(body) != 1 or body[0][0] not in _SINGLE_CHAR):
                raise UnportableRegex("script requires repeated atoms of width one")
            repeats += _check_script_tokens(body) + (maximum != minimum)
        else:
            raise UnportableRegex(f"script does not support regexp operator: {operation}")
    return repeats


def check_script_pattern(expression):
    """Validate the shared RE2/JavaScript subset on ASCII hostnames."""
    if not re.fullmatch(r"[!-~]{1,512}", expression):
        raise UnportableRegex("script requires a printable, whitespace-free ASCII regexp")
    if any(escape not in _SAFE_ESCAPES for escape in re.findall(r"\\(.)", expression)):
        raise UnportableRegex("script contains an unverified regexp escape")
    try:
        parsed = _parser.parse(expression, re.ASCII)
    except re.error as error:
        raise UnportableRegex(str(error)) from error
    if parsed.state.flags != re.ASCII or _check_script_tokens(parsed) > 3:
        raise UnportableRegex("script contains regexp flags or too many variable repeats")


def shadowrocket_script(expressions, *, ignore_case=False):
    """Emit a local hostname predicate for Shadowrocket's rule-script hook."""
    for expression in expressions:
        check_script_pattern(expression)
    patterns = json.dumps(sorted(set(expressions)), ensure_ascii=True)
    flags = json.dumps("i" if ignore_case else "")
    return (
        "// Generated from hostname rules.\n"
        f"var expressions = {patterns};\n"
        "var request = typeof $request === 'object' && $request ? $request : {};\n"
        "var host = request.hostname || request.host || '';\n"
        "var valid = typeof host === 'string' && host.length > 0 && host.length <= 253\n"
        "  && !/[^A-Za-z0-9_.-]/.test(host);\n"
        "var matched = valid && expressions.some(function (pattern) {\n"
        f"  return new RegExp(pattern, {flags}).test(host);\n"
        "});\n"
        "$done({matched: matched});\n"
    ).encode()
