"""Zero-dependency YAML/JSON loader with optional PyYAML acceleration."""

from __future__ import annotations

import json
from typing import Any


def load_yaml_or_json(text: str) -> Any:
    """Parse YAML or JSON text into Python primitives.

    Uses PyYAML (yaml.safe_load) when installed; otherwise falls back to a
    deterministic pure-Python YAML 1.2 subset parser supporting mappings,
    sequences, nested blocks, inline collections, comments, and scalars.
    """
    stripped = text.lstrip()
    if not stripped:
        return {}
    if stripped[0] in ("{", "["):
        return json.loads(text)

    try:
        import yaml  # type: ignore[import-not-found]

        data = yaml.safe_load(text)
        return {} if data is None else data
    except ImportError:
        return _parse_yaml_fallback(text)


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1] in (" ", "\t"):
                return line[:idx].rstrip()
    return line.rstrip()


def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth_sq = 0
    depth_br = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
                buf.append(ch)
            elif ch == "]":
                depth_sq -= 1
                buf.append(ch)
            elif ch == "{":
                depth_br += 1
                buf.append(ch)
            elif ch == "}":
                depth_br -= 1
                buf.append(ch)
            elif ch == sep and depth_sq == 0 and depth_br == 0:
                parts.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _find_colon(text: str) -> int:
    in_single = False
    in_double = False
    escaped = False
    depth_sq = 0
    depth_br = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq -= 1
            elif ch == "{":
                depth_br += 1
            elif ch == "}":
                depth_br -= 1
            elif ch == ":" and depth_sq == 0 and depth_br == 0:
                if idx + 1 == len(text) or text[idx + 1] in (" ", "\t"):
                    return idx
    return -1


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return None
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        if val[0] == '"':
            return json.loads(val)
        return val[1:-1].replace("''", "'")
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_top_level(inner, ",")]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for item in _split_top_level(inner, ","):
            colon = _find_colon(item)
            if colon == -1:
                raise ValueError(f"Invalid inline mapping entry: {item!r}")
            k = str(_parse_scalar(item[:colon]))
            v = _parse_scalar(item[colon + 1 :])
            result[k] = v
        return result
    lower = val.lower()
    if lower in ("null", "~"):
        return None
    if lower == "true":
        return True
    if lower == "false":
        return False
    try:
        if val.startswith(("0x", "0X")):
            return int(val, 16)
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        return val


def _parse_yaml_fallback(text: str) -> Any:
    lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if "\t" in cleaned[:indent]:
            raise ValueError("Tabs are not allowed for YAML indentation")
        lines.append((indent, cleaned.strip()))

    if not lines:
        return {}

    def parse_block(index: int, expected_indent: int) -> tuple[Any, int]:
        if index >= len(lines):
            return None, index
        indent, content = lines[index]
        if indent < expected_indent:
            return None, index

        if content.startswith("- ") or content == "-":
            items: list[Any] = []
            while index < len(lines):
                cur_indent, cur = lines[index]
                if cur_indent < expected_indent:
                    break
                if cur_indent != expected_indent or not (
                    cur.startswith("- ") or cur == "-"
                ):
                    break
                rest = cur[2:].strip() if cur.startswith("- ") else ""
                index += 1
                if not rest:
                    if index < len(lines) and lines[index][0] > cur_indent:
                        item, index = parse_block(index, lines[index][0])
                    else:
                        item = None
                    items.append(item)
                else:
                    colon = _find_colon(rest)
                    if colon != -1 and not rest.startswith(("{", "[")):
                        item_dict: dict[str, Any] = {}
                        key = str(_parse_scalar(rest[:colon]))
                        val_str = rest[colon + 1 :].strip()
                        item_indent = cur_indent + 2
                        if val_str:
                            item_dict[key] = _parse_scalar(val_str)
                        else:
                            if index < len(lines) and lines[index][0] > item_indent:
                                item_dict[key], index = parse_block(
                                    index, lines[index][0]
                                )
                            else:
                                item_dict[key] = None
                        while index < len(lines) and lines[index][0] >= item_indent:
                            if lines[index][0] > item_indent:
                                raise ValueError(
                                    f"Unexpected indentation at line: {lines[index][1]!r}"
                                )
                            sub_cur = lines[index][1]
                            sub_colon = _find_colon(sub_cur)
                            if sub_colon == -1:
                                raise ValueError(
                                    f"Expected key: value in mapping, got {sub_cur!r}"
                                )
                            sub_k = str(_parse_scalar(sub_cur[:sub_colon]))
                            sub_v = sub_cur[sub_colon + 1 :].strip()
                            index += 1
                            if sub_v:
                                item_dict[sub_k] = _parse_scalar(sub_v)
                            else:
                                if (
                                    index < len(lines)
                                    and lines[index][0] > item_indent
                                ):
                                    item_dict[sub_k], index = parse_block(
                                        index, lines[index][0]
                                    )
                                else:
                                    item_dict[sub_k] = None
                        items.append(item_dict)
                    else:
                        items.append(_parse_scalar(rest))
            return items, index

        mapping: dict[str, Any] = {}
        while index < len(lines):
            cur_indent, cur = lines[index]
            if cur_indent < expected_indent:
                break
            if cur_indent > expected_indent:
                raise ValueError(f"Unexpected indentation at line: {cur!r}")
            colon = _find_colon(cur)
            if colon == -1:
                raise ValueError(f"Expected key: value mapping, got {cur!r}")
            key = str(_parse_scalar(cur[:colon]))
            val_str = cur[colon + 1 :].strip()
            index += 1
            if val_str:
                mapping[key] = _parse_scalar(val_str)
            else:
                if index < len(lines) and lines[index][0] > cur_indent:
                    mapping[key], index = parse_block(index, lines[index][0])
                else:
                    mapping[key] = None
        return mapping, index

    parsed, _ = parse_block(0, lines[0][0])
    return parsed
