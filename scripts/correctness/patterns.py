"""Regular expressions: Python's own tools, and a small separate backtracking matcher."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from collections import Counter
from collections.abc import Callable, Iterator
from itertools import product
from typing import Any

ALPHABET = [chr(i) for i in range(128)]
_CLASSES = {
    "d": set("0123456789"),
    "s": set(" \t\n\r\f\v"),
    "w": {c for c in ALPHABET if c.isalnum() or c == "_"},
}
State = tuple[int, dict[int, str]]
Node = Callable[[str, State], Iterator[State]]


class Matcher:
    """Source B: ECMAScript syntax for the parts used here, ASCII text, leftmost match first."""

    def __init__(self, pattern: str, flags: str = "") -> None:
        self.pattern, self.flags = pattern, flags
        self.at = self.groups = self.steps = 0
        self.samples: set[str] = set()
        self.node = self._either()
        if self.at != len(pattern):
            raise ValueError("unbalanced )")

    def _accept(self, text: str) -> bool:
        found = self.pattern.startswith(text, self.at)
        self.at += len(text) * found
        return found

    def _next(self) -> str:
        if self.at >= len(self.pattern):
            raise ValueError("unexpected end")
        self.at += 1
        return self.pattern[self.at - 1]

    def _either(self) -> Node:
        choices = [self._sequence()]
        while self._accept("|"):
            choices.append(self._sequence())

        def node(text: str, state: State) -> Iterator[State]:
            for choice in choices:
                yield from choice(text, state)

        return node

    def _sequence(self) -> Node:
        parts: list[Node] = []
        while self.at < len(self.pattern) and self.pattern[self.at] not in "|)":
            before = self.groups
            item = self._atom()
            parts.append(self._repeat(item, set(range(before + 1, self.groups + 1))))

        def run(index: int, text: str, state: State) -> Iterator[State]:
            if index == len(parts):
                yield state
                return
            for after in parts[index](text, state):
                yield from run(index + 1, text, after)

        return lambda text, state: run(0, text, state)

    def _repeat(self, item: Node, inside: set[int]) -> Node:
        if self._accept("*"):
            low, high = 0, None
        elif self._accept("+"):
            low, high = 1, None
        elif self._accept("?"):
            low, high = 0, 1
        elif counts := re.compile(r"\{(\d+)(,?)(\d*)\}").match(self.pattern, self.at):
            self.at = counts.end()
            low = int(counts[1])
            high = int(counts[3]) if counts[3] else None if counts[2] else low
            if high is not None and high < low:
                raise ValueError("counts out of order")
        else:
            return item
        lazy = self._accept("?")

        def run(done: int, text: str, state: State) -> Iterator[State]:
            def more() -> Iterator[State]:
                if high is None or done < high:
                    # ECMAScript forgets the groups inside at the start of every round.
                    kept = {
                        group: found for group, found in state[1].items() if group not in inside
                    }
                    for after in item(text, (state[0], kept)):
                        # An empty round beyond the minimum would repeat for ever.
                        if after[0] != state[0] or done < low:
                            yield from run(done + 1, text, after)

            if lazy and done >= low:
                yield state
            yield from more()
            if not lazy and done >= low:
                yield state

        return lambda text, state: run(0, text, state)

    def _atom(self) -> Node:
        char = self._next()
        if char == "(":
            return self._group()
        if char in "*+?":
            raise ValueError("nothing to repeat")
        if char in "^$":
            step = -1 if char == "^" else 0

            def edge(text: str, state: State) -> Iterator[State]:
                outside = state[0] == (0 if char == "^" else len(text))
                if outside or ("m" in self.flags and text[state[0] + step] == "\n"):
                    yield state

            return edge
        if char == "\\" and self.pattern[self.at : self.at + 1] in ("b", "B"):
            wanted = self._next() == "b"

            def boundary(text: str, state: State) -> Iterator[State]:
                around = [
                    0 <= i < len(text) and text[i] in _CLASSES["w"]
                    for i in (state[0] - 1, state[0])
                ]
                if (around[0] != around[1]) == wanted:
                    yield state

            return boundary
        if char == "\\" and self.pattern[self.at : self.at + 1].isdigit():
            number = int(self._next())

            def repeated(text: str, state: State) -> Iterator[State]:
                if text.startswith(state[1].get(number, ""), state[0]):
                    yield state[0] + len(state[1].get(number, "")), state[1]

            return repeated
        return self._one_of(self._set(char))

    def _set(self, char: str) -> set[str]:
        if char == ".":
            return set(ALPHABET) - (set() if "s" in self.flags else {"\n", "\r"})
        if char == "\\":
            char = self._next()
            if char.lower() in _CLASSES:
                found = _CLASSES[char.lower()]
                return found if char.islower() else set(ALPHABET) - found
            if char.isalnum():
                raise ValueError(f"unknown escape {char}")
            return {char}
        if char != "[":
            return {char}
        negated, found = self._accept("^"), set()
        while not self._accept("]"):
            first = self._set(self._next())
            if self.pattern[self.at : self.at + 1] == "-" and self.pattern[self.at + 1] != "]":
                self._next()
                first = {chr(i) for i in range(ord(min(first)), ord(self._next()) + 1)}
            found |= first
        return set(ALPHABET) - found if negated else found

    def _one_of(self, allowed: set[str]) -> Node:
        if "i" in self.flags:
            allowed = {v for c in allowed for v in (c.lower(), c.upper())}
        self.samples.add(min(allowed))

        def one(text: str, state: State) -> Iterator[State]:
            self.steps += 1
            if state[0] < len(text) and text[state[0]] in allowed:
                yield state[0] + 1, state[1]

        return one

    def _group(self) -> Node:
        kind = next((mark for mark in ("?:", "?=", "?!") if self._accept(mark)), "")
        if not kind and self._accept("?"):
            raise ValueError("unknown kind of group")
        if not kind:
            self.groups += 1
        number, inner = self.groups, self._either()
        if not self._accept(")"):
            raise ValueError("missing )")

        def group(text: str, state: State) -> Iterator[State]:
            if kind == "?!":
                if next(inner(text, state), None) is None:
                    yield state
            elif kind == "?=":
                if (found := next(inner(text, state), None)) is not None:
                    yield state[0], found[1]
            else:
                for end, groups in inner(text, state):
                    yield end, groups if kind else {**groups, number: text[state[0] : end]}

        return group

    def all(self, text: str) -> Iterator[tuple[int, int, dict[int, str]]]:
        """Start, end and groups of every match. An empty match moves on by one place."""
        start = 0
        while start <= len(text):
            found = next(self.node(text, (start, {})), None)
            if found:
                yield start, found[0], found[1]
            start = found[0] if found and found[0] > start else start + 1


def _python(args: dict[str, Any]) -> tuple[re.Pattern[str], int]:
    flags = args.get("flags", "g")
    if set(flags) - set("gims") or not args.get("test_string", "").isascii():
        raise ValueError("only the flags g, i, m and s, and ASCII text")
    bits = re.ASCII
    for name, bit in (("i", re.IGNORECASE), ("m", re.MULTILINE), ("s", re.DOTALL)):
        bits |= bit if name in flags else 0
    return re.compile(args["pattern"], bits), 0 if "g" in flags else 1


def _matches_python(args: dict[str, Any]) -> list[list[str]]:
    pattern, limit = _python(args)
    found = list(pattern.finditer(args["test_string"]))[: limit or None]
    return [
        [m[0], str(m.start()), *([", ".join(m.groups())] if pattern.groups else [])] for m in found
    ]


def _matches_own(args: dict[str, Any]) -> list[list[str]]:
    matcher, text = Matcher(args["pattern"], args.get("flags", "g")), args["test_string"]
    result = []
    for start, end, groups in matcher.all(text):
        shown = [", ".join(groups[i + 1] for i in range(matcher.groups))] if matcher.groups else []
        result.append([text[start:end], str(start), *shown])
    return result if "g" in args.get("flags", "g") else result[:1]


def _replace_python(args: dict[str, Any]) -> str:
    pattern, limit = _python(args)
    return pattern.sub(
        re.sub(r"\$(\d)", r"\\g<\1>", args["replacement"]), args["test_string"], limit
    )


def _replace_own(args: dict[str, Any]) -> str:
    matcher, text = Matcher(args["pattern"], args.get("flags", "g")), args["test_string"]
    result, last = "", 0
    for start, end, groups in matcher.all(text):
        new = args["replacement"]
        for number, value in groups.items():
            new = new.replace(f"${number}", value)
        if re.search(r"\$\d", new):
            raise ValueError("the replacement uses a group without a value")
        result, last = result + text[last:start] + new, end
        if "g" not in args.get("flags", "g"):
            break
    return result + text[last:]


def _valid(build: Callable[[str], Any]) -> Callable[[dict[str, Any]], str]:
    def compute(args: dict[str, Any]) -> str:
        try:
            build(args["pattern"])
        except (ValueError, re.error):
            return "✗ Invalid"
        return "✓ Valid"

    return compute


# Patterns in Python source: (pattern, line, column), both counted from 1.
def _by_syntax_tree(source: str) -> list[tuple[str, int, int]]:
    found = []
    for node in ast.walk(ast.parse(source)):
        match node:
            case ast.Call(
                func=ast.Attribute(value=ast.Name(id="re")),
                args=[ast.Constant(value=str(pattern)), *_],
            ):
                found.append((pattern, node.lineno, node.col_offset + 1))
    return sorted(found, key=lambda item: item[1:])


def _by_tokens(source: str) -> list[tuple[str, int, int]]:
    tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    found = []
    for i in range(len(tokens) - 4):
        name, dot, _, bracket, text = tokens[i : i + 5]
        if (name.string, dot.string, bracket.string) == ("re", ".", "(") and text.string[0] == "r":
            found.append((text.string[2:-1], name.start[0], name.start[1] + 1))
    return found


def _first(find: Any, part: int) -> Callable[[dict[str, Any]], Any]:
    return lambda args: find(args["content"])[0][part]


def _distinct(find: Any) -> Callable[[dict[str, Any]], int]:
    return lambda args: len({item[0] for item in find(args["content"])})


# Catastrophic backtracking.
class _Automaton:
    """Positions of the pattern and how many ways lead from one to the next (Glushkov)."""

    def __init__(self, pattern: str) -> None:
        self.sets: list[set[str]] = []
        self.follow: Counter[tuple[int, int]] = Counter()
        # Python's own parser of patterns. There is no public name for it.
        self._walk(re._parser.parse(pattern))  # type: ignore[attr-defined]

    def _walk(self, items: Any) -> tuple[Counter[int], Counter[int], bool]:
        first: Counter[int] = Counter()
        last: Counter[int] = Counter()
        empty = True
        for name, value in items:
            begin, end, skip = self._item(str(name), value)
            for a, b in product(last, begin):
                self.follow[a, b] += last[a] * begin[b]
            first += begin if empty else Counter()
            last = end + (last if skip else Counter())
            empty = empty and skip
        return first, last, empty

    def _item(self, name: str, value: Any) -> tuple[Counter[int], Counter[int], bool]:
        if name == "AT":
            return Counter(), Counter(), True
        if name == "SUBPATTERN":
            return self._walk(value[3])
        if name == "BRANCH":
            parts = [self._walk(part) for part in value[1]]
            begins: Counter[int] = sum((part[0] for part in parts), Counter())
            ends: Counter[int] = sum((part[1] for part in parts), Counter())
            return begins, ends, any(part[2] for part in parts)
        if name == "MAX_REPEAT":
            low, high, inner = value
            first, last, empty = self._walk(inner)
            if empty or (high != 1 and str(high) != "MAXREPEAT"):
                raise ValueError("this kind of repeat is not supported")
            if high != 1:
                for a, b in product(last, first):
                    self.follow[a, b] += last[a] * first[b]
            return first, last, low == 0
        if name == "LITERAL":
            allowed = {chr(value)}
        elif name == "IN" and all(
            str(kind) in ("LITERAL", "RANGE", "CATEGORY") for kind, _ in value
        ):
            allowed = set()
            for kind, part in value:
                if str(kind) == "CATEGORY":
                    allowed |= _CLASSES[{"DIGIT": "d", "SPACE": "s", "WORD": "w"}[str(part)[9:]]]
                else:
                    low, high = part if str(kind) == "RANGE" else (part, part)
                    allowed |= {chr(i) for i in range(low, high + 1)}
        else:
            raise ValueError(f"{name} is not supported")
        self.sets.append(allowed)
        here = Counter([len(self.sets) - 1])
        return here, here, False


def _explodes_by_ambiguity(args: dict[str, Any]) -> bool:
    """Exponential exactly when some loop can read the same text in two ways."""
    automaton = _Automaton(_first(_by_syntax_tree, 0)(args))
    sets, follow = automaton.sets, automaton.follow
    steps: dict[tuple[int, int], set[tuple[int, int]]] = {}
    for (a, c), (b, d) in product(follow, follow):
        if sets[c] & sets[d]:
            steps.setdefault((a, b), set()).add((c, d))

    def reach(start: tuple[int, int]) -> set[tuple[int, int]]:
        seen, todo = set(), [start]
        while todo:
            for after in steps.get(todo.pop(), set()) - seen:
                seen.add(after)
                todo.append(after)
        return seen

    for q in range(len(sets)):
        loop = {pair for pair in reach((q, q)) if (q, q) in reach(pair)}
        if any(a != b for a, b in loop):
            return True
        if any(follow[a, c] > 1 for a, _ in loop for c, _ in loop):
            return True
    return False


def _explodes_by_counting(args: dict[str, Any]) -> bool:
    """Count the steps of the matcher on short repeated texts that end in a mismatch."""
    pattern, worst = _first(_by_tokens, 0)(args), 0.0
    samples = sorted(Matcher(pattern).samples)
    for word in (*samples, *map("".join, product(samples, repeat=2))):
        counts = []
        for size in (8, 16):
            matcher = Matcher(pattern)
            next(matcher.node((word * size)[:size] + "\0", (0, {})), None)
            counts.append(matcher.steps)
        worst = max(worst, counts[1] / counts[0])
    # Twice the length: cubic growth is 8 times the steps, exponential growth far more.
    if 9 < worst < 20:
        raise ValueError(f"unclear growth: {worst}")
    return worst >= 20


A, B = "Python re", "separate backtracking matcher"
TREE, TOKENS = "Python syntax tree", "Python tokenizer"
CHECKS = {
    "matches": (A, _matches_python, B, _matches_own),
    "matches_groups": (A, _matches_python, B, _matches_own),
    "replace": (A, _replace_python, B, _replace_own),
    "valid": (A, _valid(re.compile), B, _valid(Matcher)),
    "first_pattern": (TREE, _first(_by_syntax_tree, 0), TOKENS, _first(_by_tokens, 0)),
    "first_line": (TREE, _first(_by_syntax_tree, 1), TOKENS, _first(_by_tokens, 1)),
    "first_column": (TREE, _first(_by_syntax_tree, 2), TOKENS, _first(_by_tokens, 2)),
    "distinct": (TREE, _distinct(_by_syntax_tree), TOKENS, _distinct(_by_tokens)),
    "explodes": (
        "ambiguous loops in the pattern's automaton",
        _explodes_by_ambiguity,
        "steps of a separate matcher on growing texts",
        _explodes_by_counting,
    ),
}
