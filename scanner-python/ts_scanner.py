"""CryptoBOM-Guard - Week 1: Tree-sitter AST scanner (Python version).

Parses Python, Java, Go and C/C++ source files with Tree-sitter, walks the
syntax tree, and reports cryptographic imports, algorithm calls and key sizes.

Usage:
    python ts_scanner.py <file-or-folder> [--out findings.json]
"""
import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

import tree_sitter_cpp
import tree_sitter_go
import tree_sitter_java
import tree_sitter_python
from tree_sitter import Language, Parser

from rules import RULES, LIBRARY, WEAK
from risk_scoring import score_report

__version__ = "0.1.0"

# file extension -> language name
EXT_LANG = {
    ".py": "python", ".java": "java", ".go": "go",
    ".c": "cpp", ".h": "cpp", ".cc": "cpp", ".cpp": "cpp",
    ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
}

# language name -> Tree-sitter parser
PARSERS = {
    "python": Parser(Language(tree_sitter_python.language())),
    "java": Parser(Language(tree_sitter_java.language())),
    "go": Parser(Language(tree_sitter_go.language())),
    "cpp": Parser(Language(tree_sitter_cpp.language())),
}

# language -> (syntax node types that are imports, node types that are calls)
NODE_KINDS = {
    "python": ({"import_statement", "import_from_statement"}, {"call"}),
    "java": ({"import_declaration"}, {"method_invocation", "object_creation_expression"}),
    "go": ({"import_spec"}, {"call_expression"}),
    "cpp": ({"preproc_include"}, {"call_expression"}),
}

SKIP_DIRS = {".git", "node_modules", "target", "venv", ".venv", "__pycache__", "vendor"}

# compile every regex once
COMPILED = [(rule, re.compile(rule.pattern)) for rule in RULES]


def scan_source(src, lang, rel_path):
    """Scan one file's text and return a list of finding dicts."""
    src_bytes = src.encode("utf-8")
    tree = PARSERS[lang].parse(src_bytes)
    import_kinds, call_kinds = NODE_KINDS[lang]
    lines = src.split("\n")
    findings = []
    seen = set()  # nested calls repeat the same text; report each match once

    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        stack.extend(reversed(node.children))

        if node.type in import_kinds:
            scope = "import"
        elif node.type in call_kinds:
            scope = "call"
        else:
            continue

        text = src_bytes[node.start_byte:node.end_byte].decode("utf-8", "replace")
        for rule, regex in COMPILED:
            if rule.lang != lang or rule.scope != scope:
                continue
            m = regex.search(text)
            if not m:
                continue

            # absolute byte position of the match inside the whole file
            abs_pos = node.start_byte + len(text[:m.start()].encode("utf-8"))
            if (rule.id, abs_pos) in seen:
                continue
            seen.add((rule.id, abs_pos))

            bits = m.groupdict().get("bits")
            bits = int(bits) if bits else None

            # key-size rules only matter when the key is too small
            if rule.category == WEAK and bits is not None and rule.min_safe_bits:
                if bits >= rule.min_safe_bits:
                    continue
            severity = rule.severity
            if bits is not None and rule.min_safe_bits and bits < rule.min_safe_bits:
                severity = "high"

            library = rule.library
            if library.startswith("@"):
                library = m.group(int(library[1:])) or ""

            line_no = src_bytes.count(b"\n", 0, abs_pos) + 1
            findings.append({
                "source": "static",
                "host": None,
                "file": rel_path,
                "line": line_no,
                "language": lang,
                "algorithm": rule.algorithm,
                "key_size": bits,
                "library": library,
                "category": rule.category,
                "severity": severity,
                "rule_id": rule.id,
                "evidence": lines[line_no - 1].strip()[:140],
            })
    return findings


def scan_path(root):
    """Scan a file or folder. Returns (number of files scanned, findings)."""
    root = Path(root)
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*")
        if p.is_file() and not (SKIP_DIRS & set(p.relative_to(root).parts[:-1]))
    )
    scanned = 0
    findings = []
    for path in files:
        lang = EXT_LANG.get(path.suffix.lower())
        if lang is None:
            continue
        try:
            src = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # skip binary / unreadable files
        rel = path.relative_to(root).as_posix() if root.is_dir() else path.name
        findings.extend(scan_source(src, lang, rel))
        scanned += 1
    findings.sort(key=lambda f: (f["file"], f["line"]))
    return scanned, findings


def main():
    ap = argparse.ArgumentParser(description="CryptoBOM-Guard Tree-sitter scanner")
    ap.add_argument("path", help="file or folder to scan")
    ap.add_argument("--out", help="write JSON report to this file")
    args = ap.parse_args()

    if not Path(args.path).exists():
        sys.exit("Path not found: " + args.path)

    scanned, findings = scan_path(args.path)

    # human-readable summary
    print("Scanned %d source files, %d findings" % (scanned, len(findings)), file=sys.stderr)
    for sev, n in sorted(Counter(f["severity"] for f in findings).items()):
        print("  %-9s %d" % (sev, n), file=sys.stderr)
    for f in findings:
        if f["category"] == LIBRARY:
            continue
        size = "-%d" % f["key_size"] if f["key_size"] else ""
        print("  [%s] %s:%d  %s%s  (%s)" % (f["severity"].upper(), f["file"], f["line"],
                                            f["algorithm"], size, f["category"]), file=sys.stderr)

    report = {
        "tool": "cryptobom-scanner",
        "version": __version__,
        "scanned_files": scanned,
        "total_findings": len(findings),
        "findings": findings,
    }
    report = score_report(report)
    text = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print("JSON written to " + args.out, file=sys.stderr)
    else:
        print(text)


if __name__ == "__main__":
    main()
