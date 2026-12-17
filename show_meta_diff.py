#!/usr/bin/env python3
"""Generate a Telegram-friendly metadata diff summary."""

from __future__ import annotations

import argparse
import difflib
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

TYPE_PREFIX = "Api::OneMe::Types::"
STOP_WORDS = {
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "by",
    "cannot",
    "could",
    "creating",
    "do",
    "empty",
    "error",
    "failed",
    "for",
    "found",
    "from",
    "get",
    "has",
    "have",
    "id",
    "in",
    "invalid",
    "is",
    "it",
    "message",
    "new",
    "no",
    "not",
    "of",
    "on",
    "or",
    "removed",
    "response",
    "server",
    "set",
    "status",
    "the",
    "this",
    "to",
    "trying",
    "unknown",
    "unsupported",
    "update",
    "was",
    "when",
    "with",
}
LOG_THEME_KEYWORDS = [
    ("folders", {"folder", "folders", "favorites", "included", "excluded"}),
    ("diagnostics", {"diagnostics"}),
    ("sessions", {"session", "sessions"}),
    ("stories", {"story", "stories"}),
    ("media", {"media", "video", "audio", "upload", "codec", "frame"}),
    ("observers", {"observer", "observers", "controller"}),
    ("network", {"resolve", "host", "socket"}),
]


def load_json_from_git(rev: str, path: str) -> dict[str, Any]:
    spec = f"{rev}:{path}"
    res = subprocess.run(
        ["git", "show", spec],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return json.loads(res.stdout)



def load_json_from_file(path: str) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))



def j(val: Any) -> str:
    return json.dumps(val, ensure_ascii=False, separators=(", ", ": "))



def value_repr(val: Any) -> str:
    text = j(val)
    return text if len(text) <= 100 else text[:97] + "..."



def as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}



def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []



def compact_type_name(name: str) -> str:
    return name.removeprefix(TYPE_PREFIX)



def version_label(meta: dict[str, Any]) -> str:
    meta_block = as_dict(meta.get("meta"))
    version = meta_block.get("app_version", "unknown")
    build = meta_block.get("build_number", "?")
    return f"{version} ({build})"



def get_summary_count(meta: dict[str, Any], key: str, fallback: int) -> int:
    summary = as_dict(meta.get("summary"))
    val = summary.get(key)
    return val if isinstance(val, int) else fallback



def truncated(items: list[str], max_items: int, more_fmt: str = "  … and {count} more") -> list[str]:
    if len(items) <= max_items:
        return items
    kept = items[:max_items]
    kept.append(more_fmt.format(count=len(items) - max_items))
    return kept



FORMAT_PROFILES = {
    "short": {
        "feature_items": 6,
        "config_items": 4,
        "packet_items": 4,
        "root_items": 4,
        "source_items": 4,
        "log_examples": 0,
        "log_themes": 4,
    },
    "medium": {
        "feature_items": 10,
        "config_items": 6,
        "packet_items": 8,
        "root_items": 8,
        "source_items": 8,
        "log_examples": 3,
        "log_themes": 5,
    },
    "long": {
        "feature_items": 20,
        "config_items": 12,
        "packet_items": 16,
        "root_items": 16,
        "source_items": 16,
        "log_examples": 5,
        "log_themes": 6,
    },
}


def format_section(title: str, lines: list[str]) -> str:
    return "\n".join([f"• {title}:"] + [f"  {line}" for line in lines])



def format_group(title: str, sections: list[tuple[str, list[str]]]) -> str:
    rendered = [f"{title}:"]
    first = True
    for section_title, lines in sections:
        if not lines:
            continue
        if not first:
            rendered.append("")
        rendered.append(format_section(section_title, lines))
        first = False
    return "\n".join(rendered)



def compare_maps(old: dict[str, Any], new: dict[str, Any]) -> tuple[list[str], list[tuple[str, Any, Any]], list[str]]:
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = sorted(
        (key, old[key], new[key])
        for key in (set(old) & set(new))
        if old[key] != new[key]
    )
    return added, changed, removed



def build_summary_lines(
    old: dict[str, Any],
    new: dict[str, Any],
    fields: list[tuple[str, str, int, int]],
) -> list[str]:
    return [f"{label} {before}→{after}" for _key, label, before, after in fields if before != after]



def build_client_summary_section(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    fields = [
        (
            "total_packets",
            "packets",
            get_summary_count(old, "total_packets", len(as_list(old.get("packets_catalog")))),
            get_summary_count(new, "total_packets", len(as_list(new.get("packets_catalog")))),
        ),
        (
            "total_features",
            "features",
            get_summary_count(old, "total_features", len(as_dict(old.get("features")))),
            get_summary_count(new, "total_features", len(as_dict(new.get("features")))),
        ),
        (
            "total_source_files",
            "source_files",
            get_summary_count(old, "total_source_files", len(as_list(old.get("source_files")))),
            get_summary_count(new, "total_source_files", len(as_list(new.get("source_files")))),
        ),
        (
            "total_log_templates",
            "log_templates",
            get_summary_count(old, "total_log_templates", len(as_list(old.get("log_templates")))),
            get_summary_count(new, "total_log_templates", len(as_list(new.get("log_templates")))),
        ),
    ]
    return build_summary_lines(old, new, fields)



def build_schema_summary_section(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    fields = [
        (
            "total_models",
            "models",
            get_summary_count(old, "total_models", 0),
            get_summary_count(new, "total_models", 0),
        ),
        (
            "total_polymorphic_models",
            "polymorphic_roots",
            get_summary_count(old, "total_polymorphic_models", len(as_list(old.get("polymorphic_roots")))),
            get_summary_count(new, "total_polymorphic_models", len(as_list(new.get("polymorphic_roots")))),
        ),
    ]
    return build_summary_lines(old, new, fields)



def build_config_section(old: dict[str, Any], new: dict[str, Any], max_items: int) -> list[str]:
    old_cfg = as_dict(old.get("client_config"))
    new_cfg = as_dict(new.get("client_config"))
    added, changed, removed = compare_maps(old_cfg, new_cfg)

    lines = [f"+ {key}" for key in added]
    lines += [f"~ {key}: {value_repr(before)} → {value_repr(after)}" for key, before, after in changed]
    lines += [f"- {key}" for key in removed]
    return truncated(lines, max_items)



def build_features_section(old: dict[str, Any], new: dict[str, Any], max_items: int) -> list[str]:
    old_features = as_dict(old.get("features"))
    new_features = as_dict(new.get("features"))
    added, changed, removed = compare_maps(old_features, new_features)

    lines = [f"~ {key}: {before} → {after}" for key, before, after in changed]
    lines += [f"+ {key}" for key in added]
    lines += [f"- {key}" for key in removed]
    return truncated(lines, max_items)



def build_polymorphic_roots_section(old: dict[str, Any], new: dict[str, Any], max_items: int) -> list[str]:
    lines: list[str] = []
    old_roots = as_list(old.get("polymorphic_roots"))
    new_roots = as_list(new.get("polymorphic_roots"))

    old_root_names = {
        compact_type_name(as_dict(item).get("name", ""))
        for item in old_roots
        if as_dict(item).get("name")
    }
    new_root_names = {
        compact_type_name(as_dict(item).get("name", ""))
        for item in new_roots
        if as_dict(item).get("name")
    }

    if new_roots and not old_roots:
        lines.append(f"+ discovered {len(new_roots)} roots:")
        root_lines = [
            compact_type_name(as_dict(item).get("name", ""))
            for item in new_roots
            if as_dict(item).get("name")
        ]
        lines.extend(f"  {name}" for name in truncated(root_lines, max_items, "  … and {count} more roots"))
        return lines

    added_roots = sorted(new_root_names - old_root_names)
    removed_roots = sorted(old_root_names - new_root_names)
    if len(old_roots) != len(new_roots):
        lines.append(f"count {len(old_roots)}→{len(new_roots)}")
    lines.extend(f"+ {name}" for name in truncated(added_roots, max_items))
    lines.extend(f"- {name}" for name in truncated(removed_roots, max_items))
    return lines



def build_dumper_output_section(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    old_disc = as_dict(old.get("discriminators"))
    new_disc = as_dict(new.get("discriminators"))
    old_roots = as_list(old.get("polymorphic_roots"))
    new_roots = as_list(new.get("polymorphic_roots"))
    old_summary = as_dict(old.get("summary"))
    new_summary = as_dict(new.get("summary"))

    if old_disc and not new_disc and new_roots:
        lines.append("metadata schema changed")
        lines.append("- expanded discriminators block")
        lines.append("+ polymorphic_roots summary")
    elif len(old_disc) != len(new_disc):
        lines.append(f"~ discriminators roots: {len(old_disc)} → {len(new_disc)}")

    if "total_polymorphic_models" not in old_summary and "total_polymorphic_models" in new_summary:
        lines.append("+ summary.total_polymorphic_models")

    return lines



def summarize_handler(entry: dict[str, Any]) -> str | None:
    handler = entry.get("handler")
    if isinstance(handler, dict):
        cls = handler.get("class", "")
        method = handler.get("method", "")
        source = handler.get("source", "")
        return f"{cls}::{method} ({source})"
    if isinstance(handler, str):
        return handler
    return None



def build_packets_section(old: dict[str, Any], new: dict[str, Any], max_items: int) -> list[str]:
    old_packets = {
        item["opcode"]: item
        for item in as_list(old.get("packets_catalog"))
        if isinstance(item, dict) and "opcode" in item and "name" in item
    }
    new_packets = {
        item["opcode"]: item
        for item in as_list(new.get("packets_catalog"))
        if isinstance(item, dict) and "opcode" in item and "name" in item
    }

    lines: list[str] = []
    for opcode in sorted(set(old_packets) & set(new_packets)):
        old_item = old_packets[opcode]
        new_item = new_packets[opcode]
        old_name = str(old_item.get("name", ""))
        new_name = str(new_item.get("name", ""))
        if old_name != new_name:
            lines.append(f"~ {opcode}: {old_name} → {new_name}")
            continue

        old_handler = summarize_handler(old_item)
        new_handler = summarize_handler(new_item)
        if not old_handler and new_handler:
            lines.append(f"~ {new_name}: found handler")
        elif old_handler and not new_handler:
            lines.append(f"~ {new_name}: handler removed")
        elif old_handler and new_handler and old_handler != new_handler:
            lines.append(f"~ {new_name}: handler updated")

    lines += [f"+ {opcode} {new_packets[opcode]['name']}" for opcode in sorted(set(new_packets) - set(old_packets))]
    lines += [f"- {opcode} {old_packets[opcode]['name']}" for opcode in sorted(set(old_packets) - set(new_packets))]
    return truncated(lines, max_items)



def path_stem(path: str) -> str:
    return Path(path).stem or Path(path).name



def build_source_files_section(old: dict[str, Any], new: dict[str, Any], max_items: int) -> list[str]:
    old_files = sorted({str(x) for x in as_list(old.get("source_files"))})
    new_files = sorted({str(x) for x in as_list(new.get("source_files"))})

    removed = set(old_files) - set(new_files)
    added = set(new_files) - set(old_files)

    old_by_stem: dict[str, list[str]] = defaultdict(list)
    new_by_stem: dict[str, list[str]] = defaultdict(list)
    for path in removed:
        old_by_stem[path_stem(path)].append(path)
    for path in added:
        new_by_stem[path_stem(path)].append(path)

    moved: list[tuple[str, str, str]] = []
    for stem in sorted(set(old_by_stem) & set(new_by_stem)):
        if len(old_by_stem[stem]) == 1 and len(new_by_stem[stem]) == 1:
            old_path = old_by_stem[stem][0]
            new_path = new_by_stem[stem][0]
            moved.append((stem, old_path, new_path))
            removed.discard(old_path)
            added.discard(new_path)

    lines = []
    for stem, _old_path, new_path in moved:
        lines.append(f"~ {stem} moved to {Path(new_path).parent.as_posix()}")
    lines += [f"+ {path_stem(path)}" for path in sorted(added)]
    lines += [f"- {path_stem(path)}" for path in sorted(removed)]
    return truncated(lines, max_items)



def log_tokens(messages: Iterable[str]) -> Counter[str]:
    counter: Counter[str] = Counter()
    for message in messages:
        normalized = message.lower().replace("{}", " ")
        words = re.findall(r"[a-z][a-z0-9_/-]+", normalized)
        for word in words:
            token = word.strip("_/-")
            if len(token) < 3 or token in STOP_WORDS:
                continue
            counter[token] += 1
    return counter



def detect_log_themes(messages: Iterable[str], max_themes: int) -> list[str]:
    token_counts = log_tokens(messages)
    themes: list[str] = []
    for label, keywords in LOG_THEME_KEYWORDS:
        if any(token_counts.get(keyword, 0) > 0 for keyword in keywords):
            themes.append(label)
        if len(themes) >= max_themes:
            break
    if themes:
        return themes
    return [token for token, _count in token_counts.most_common(max_themes)]



def build_logs_section(
    old: dict[str, Any],
    new: dict[str, Any],
    max_themes: int,
    example_count: int,
) -> list[str]:
    old_logs = {str(x) for x in as_list(old.get("log_templates"))}
    new_logs = {str(x) for x in as_list(new.get("log_templates"))}
    added = sorted(new_logs - old_logs)
    removed = sorted(old_logs - new_logs)
    if not added and not removed:
        return []

    lines = [f"+ {len(added)} new / - {len(removed)} removed templates"]
    themes = detect_log_themes(added, max_themes)
    if themes:
        lines.append(f"+ many new logs around {' / '.join(themes)}")
    if example_count > 0 and added:
        lines.append("e.g.")
        for message in truncated(added, example_count, "… and {count} more templates"):
            cleaned = message.strip()
            prefix = "+ " if not cleaned.startswith("…") else ""
            lines.append(f"  {prefix}{cleaned}")
    return lines



def format_compact_metadata(data: dict[str, Any], include_logs: bool = True) -> list[str]:
    lines: list[str] = ["{"]
    keys = [k for k in data.keys() if include_logs or k != "log_templates"]

    for ki, k in enumerate(keys):
        v = data[k]
        is_last_section = ki == len(keys) - 1
        sec_comma = "" if is_last_section else ","

        if k == "packets_catalog" and isinstance(v, list):
            lines.append(f'  "{k}": [')
            for i, item in enumerate(v):
                c = "," if i + 1 < len(v) else ""
                if isinstance(item, dict) and "handler" in item and isinstance(item["handler"], dict):
                    h = item["handler"]
                    h_short = f'{h.get("class", "")}::{h.get("method", "")} ({h.get("source", "")})'
                    compact_item = {
                        "opcode": item["opcode"],
                        "name": item["name"],
                        "handler": h_short,
                    }
                    lines.append(f"    {j(compact_item)}{c}")
                else:
                    lines.append(f"    {j(item)}{c}")
            lines.append(f"  ]{sec_comma}")
        elif isinstance(v, dict):
            lines.append(f'  "{k}": {{')
            items = list(v.items())
            for i, (sk, sv) in enumerate(items):
                c = "," if i + 1 < len(items) else ""
                if isinstance(sv, dict):
                    lines.append(f'    "{sk}": {{')
                    sub_items = list(sv.items())
                    for si, (ssk, ssv) in enumerate(sub_items):
                        sc = "," if si + 1 < len(sub_items) else ""
                        lines.append(f'      "{ssk}": {j(ssv)}{sc}')
                    lines.append(f"    }}{c}")
                else:
                    lines.append(f'    "{sk}": {j(sv)}{c}')
            lines.append(f"  }}{sec_comma}")
        elif isinstance(v, list):
            lines.append(f'  "{k}": [')
            for i, item in enumerate(v):
                c = "," if i + 1 < len(v) else ""
                lines.append(f"    {j(item)}{c}")
            lines.append(f"  ]{sec_comma}")
        else:
            lines.append(f'  "{k}": {j(v)}{sec_comma}')

    lines.append("}")
    return lines



def find_enclosing_header(lines: list[str], idx: int) -> str | None:
    indent = len(lines[idx]) - len(lines[idx].lstrip(" "))
    for i in range(idx - 1, -1, -1):
        line = lines[i]
        cur_indent = len(line) - len(line.lstrip(" "))
        if cur_indent < indent and (line.endswith("{") or line.endswith("[")):
            return line.rstrip()
    return None



def generate_raw_diff(old_meta: dict[str, Any], new_meta: dict[str, Any], include_logs: bool = True) -> str:
    old_lines = format_compact_metadata(old_meta, include_logs=include_logs)
    new_lines = format_compact_metadata(new_meta, include_logs=include_logs)

    matcher = difflib.SequenceMatcher(None, old_lines, new_lines)
    out: list[str] = []
    last_header: str | None = None

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue

        header = (
            find_enclosing_header(new_lines, j1)
            if j1 < len(new_lines)
            else find_enclosing_header(old_lines, i1)
        )
        if header and header != last_header:
            if out:
                out.append("")
            out.append(header)
            last_header = header

        for line in old_lines[i1:i2]:
            out.append(f"-{line}")
        for line in new_lines[j1:j2]:
            out.append(f"+{line}")

    return "\n".join(out)



def generate_summary(
    old_meta: dict[str, Any],
    new_meta: dict[str, Any],
    include_logs: bool,
    fmt: str,
    max_items_override: int | None,
) -> str:
    profile = FORMAT_PROFILES[fmt].copy()
    if max_items_override is not None:
        for key in ["feature_items", "config_items", "packet_items", "root_items", "source_items"]:
            profile[key] = max(1, max_items_override)

    sections: list[str] = [f"{version_label(new_meta)} vs {version_label(old_meta)}"]

    client_sections: list[tuple[str, list[str]]] = []
    client_summary = build_client_summary_section(old_meta, new_meta)
    if client_summary:
        client_sections.append(("Summary", client_summary))
    packet_lines = build_packets_section(old_meta, new_meta, profile["packet_items"])
    if packet_lines:
        client_sections.append(("Packets", packet_lines))
    feature_lines = build_features_section(old_meta, new_meta, profile["feature_items"])
    if feature_lines:
        client_sections.append(("Features", feature_lines))
    config_lines = build_config_section(old_meta, new_meta, profile["config_items"])
    if config_lines:
        client_sections.append(("Config", config_lines))
    source_lines = build_source_files_section(old_meta, new_meta, profile["source_items"])
    if source_lines:
        client_sections.append(("Source files", source_lines))
    if include_logs:
        log_lines = build_logs_section(
            old_meta,
            new_meta,
            max_themes=profile["log_themes"],
            example_count=profile["log_examples"],
        )
        if log_lines:
            client_sections.append(("Logs", log_lines))
    if client_sections:
        sections.append(format_group("Client/protocol", client_sections))

    schema_sections: list[tuple[str, list[str]]] = []
    schema_summary = build_schema_summary_section(old_meta, new_meta)
    if schema_summary:
        schema_sections.append(("Summary", schema_summary))
    root_lines = build_polymorphic_roots_section(old_meta, new_meta, profile["root_items"])
    if root_lines:
        schema_sections.append(("Polymorphic roots", root_lines))
    if schema_sections:
        sections.append(format_group("Schema/models", schema_sections))

    dumper_sections: list[tuple[str, list[str]]] = []
    dumper_lines = build_dumper_output_section(old_meta, new_meta)
    if dumper_lines:
        dumper_sections.append(("Metadata format", dumper_lines))
    if dumper_sections:
        sections.append(format_group("Dumper output", dumper_sections))

    return "\n\n".join(sections)



def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        description="Generate a Telegram-friendly diff of metadata.json"
    )
    parser.add_argument(
        "--old",
        default="HEAD",
        help="Git revision or file path for old metadata.json (default: HEAD)",
    )
    parser.add_argument(
        "--new",
        default="metadata.json",
        help="File path or git revision for new metadata.json (default: metadata.json)",
    )
    parser.add_argument(
        "--path",
        default="metadata.json",
        help="Path inside git repo when using revisions",
    )
    parser.add_argument(
        "--no-logs",
        action="store_true",
        help="Omit log_templates/log summary section",
    )
    parser.add_argument(
        "--format",
        choices=sorted(FORMAT_PROFILES),
        default="medium",
        help="Summary verbosity preset (default: medium)",
    )
    parser.add_argument(
        "--max-items",
        type=int,
        default=None,
        help="Override per-section item limits for short/medium/long formats",
    )
    parser.add_argument(
        "--raw-diff",
        action="store_true",
        help="Emit the older raw compact diff instead of the Telegram summary",
    )
    args = parser.parse_args()

    old_path = Path(args.old)
    old_meta = (
        load_json_from_file(args.old)
        if old_path.is_file()
        else load_json_from_git(args.old, args.path)
    )

    new_path = Path(args.new)
    new_meta = (
        load_json_from_file(args.new)
        if new_path.is_file()
        else load_json_from_git(args.new, args.path)
    )

    if args.raw_diff:
        print(generate_raw_diff(old_meta, new_meta, include_logs=not args.no_logs))
    else:
        print(
            generate_summary(
                old_meta,
                new_meta,
                include_logs=not args.no_logs,
                fmt=args.format,
                max_items_override=args.max_items,
            )
        )


if __name__ == "__main__":
    main()
