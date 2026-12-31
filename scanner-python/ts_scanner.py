"""CryptoBOM-Guard - Week 1: Tree-sitter AST scanner (Python version).

Parses Python, Java, Go and C/C++ source files with Tree-sitter, walks the
syntax tree, and reports cryptographic imports, algorithm calls and key sizes.

Usage:
    python ts_scanner.py <file-or-folder> [--out findings.json]
"""
import argparse
import ast
import json
import os
import re
import stat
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
    "go": ({"import_spec"}, {"call_expression", "composite_literal"}),
    "cpp": ({"preproc_include"}, {"call_expression"}),
}

SKIP_DIRS = {".git", "node_modules", "target", "venv", ".venv", "__pycache__", "vendor"}

# Match policy-gate's 2 MiB per-file default; cap aggregate traversal & reads.
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_VISITED_ENTRIES = 50_000
DEFAULT_MAX_SOURCE_FILES = 10_000
DEFAULT_MAX_DEPTH = 64

# compile every regex once
COMPILED = [(rule, re.compile(rule.pattern)) for rule in RULES]



def _node_text(node, src_bytes):
    if node is None:
        return ""
    return src_bytes[node.start_byte:node.end_byte].decode("utf-8", "replace")


def _walk_nodes(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.named_children))


JAVA_SCOPE_TYPES = {
    "block", "class_body", "constructor_body",
    "for_statement", "switch_block"
}

JAVA_ALLOWED_RECEIVERS = {
    "java-des": {"Cipher", "javax.crypto.Cipher", "KeyGenerator", "javax.crypto.KeyGenerator"},
    "java-3des": {"Cipher", "javax.crypto.Cipher", "KeyGenerator", "javax.crypto.KeyGenerator"},
    "java-rc4": {"Cipher", "javax.crypto.Cipher", "KeyGenerator", "javax.crypto.KeyGenerator"},
    "java-md5": {"MessageDigest", "java.security.MessageDigest"},
    "java-sha1": {"MessageDigest", "java.security.MessageDigest"},
    "java-sha256": {"MessageDigest", "java.security.MessageDigest"},
    "java-sha512": {"MessageDigest", "java.security.MessageDigest"},
    "java-aes-ecb": {"Cipher", "javax.crypto.Cipher"},
    "java-aes-gcm": {"Cipher", "javax.crypto.Cipher"},
    "java-aes-cbc": {"Cipher", "javax.crypto.Cipher"},
    "java-rsa": {"Cipher", "javax.crypto.Cipher", "KeyPairGenerator", "java.security.KeyPairGenerator"},
    "java-ec": {"KeyPairGenerator", "java.security.KeyPairGenerator"},
    "java-dh": {
        "KeyPairGenerator", "java.security.KeyPairGenerator",
        "KeyAgreement", "javax.crypto.KeyAgreement",
    },
    "java-x25519": {
        "KeyPairGenerator", "java.security.KeyPairGenerator",
        "KeyAgreement", "javax.crypto.KeyAgreement",
    },
    "java-ml-kem": {
        "KeyPairGenerator", "java.security.KeyPairGenerator",
        "KEM", "javax.crypto.KEM",
    },
    "java-old-tls": {"SSLContext", "javax.net.ssl.SSLContext"},
}

JAVA_KEYGEN_ALGO_RE = re.compile(
    r'(?:java\.security\.)?KeyPairGenerator\s*'
    r'\.getInstance\s*\(\s*"(?P<algo>RSA|DSA|DH|DiffieHellman)"'
    r'\s*(?:,.*)?\)',
    re.DOTALL,
)

GO_CRYPTO_PACKAGES = {
    "crypto/md5": "md5",
    "crypto/sha1": "sha1",
    "crypto/sha256": "sha256",
    "crypto/sha512": "sha512",
    "crypto/des": "des",
    "crypto/rc4": "rc4",
    "crypto/aes": "aes",
    "crypto/cipher": "cipher",
    "crypto/rsa": "rsa",
    "crypto/ecdsa": "ecdsa",
    "crypto/ecdh": "ecdh",
    "crypto/mlkem": "mlkem",
}

PY_STD_MODULES = {"hashlib", "ssl"}
PY_KNOWN_SYMBOLS = {
    ("Crypto.Cipher", "AES"): "AES",
    ("Cryptodome.Cipher", "AES"): "AES",
    ("Crypto.Cipher", "DES"): "DES",
    ("Cryptodome.Cipher", "DES"): "DES",
    ("Crypto.Cipher", "DES3"): "DES3",
    ("Cryptodome.Cipher", "DES3"): "DES3",
    ("Crypto.Cipher", "ARC4"): "ARC4",
    ("Cryptodome.Cipher", "ARC4"): "ARC4",
    ("Crypto.PublicKey", "RSA"): "RSA",
    ("Cryptodome.PublicKey", "RSA"): "RSA",
    ("cryptography.hazmat.primitives.asymmetric", "rsa"): "rsa",
    ("cryptography.hazmat.primitives.asymmetric", "ec"): "ec",
    ("cryptography.hazmat.primitives.asymmetric", "x25519"): "x25519",
    ("cryptography.hazmat.primitives.asymmetric.x25519", "X25519PrivateKey"): "X25519PrivateKey",
}

AES_KEY_BYTE_LENGTHS = {16: 128, 24: 192, 32: 256}


def _enclosing_java_scope(node):
    scope = node.parent
    while scope is not None and scope.type not in JAVA_SCOPE_TYPES:
        scope = scope.parent
    return scope


def _lookup_scoped_binding(name, node, bindings):
    candidates = [
        entry for entry in bindings
        if entry[0] == name
        and entry[1] < node.start_byte
        and entry[2] <= node.start_byte < entry[3]
    ]
    if not candidates:
        return None
    closest = max(candidates, key=lambda entry: (entry[2], entry[1]))
    return closest[4]


def _java_string_literal_value(node, src_bytes):
    if node is None or node.type != "string_literal":
        return None
    raw = _node_text(node, src_bytes)
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        return raw[1:-1]
    return None


def _java_string_bindings(root, src_bytes):
    bindings = []
    for node in _walk_nodes(root):
        if node.type in {"local_variable_declaration", "field_declaration"}:
            declared_type = _node_text(node.child_by_field_name("type"), src_bytes)
            scope = _enclosing_java_scope(node)
            if scope is None:
                continue
            for child in node.named_children:
                if child.type != "variable_declarator":
                    continue
                name = _node_text(child.child_by_field_name("name"), src_bytes)
                if not name:
                    continue
                val_node = child.child_by_field_name("value")
                if declared_type in {"String", "java.lang.String", "var"}:
                    str_val = _java_string_literal_value(val_node, src_bytes)
                    # Record None when initialized to a non-literal so it shadows outer bindings.
                    bindings.append((name, child.start_byte, scope.start_byte, scope.end_byte, str_val))
                else:
                    bindings.append((name, child.start_byte, scope.start_byte, scope.end_byte, None))
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and left.type == "identifier":
                scope = _enclosing_java_scope(node)
                if scope is not None:
                    str_val = _java_string_literal_value(right, src_bytes)
                    bindings.append((_node_text(left, src_bytes), node.start_byte, scope.start_byte, scope.end_byte, str_val))
    return bindings


def _java_asymmetric_keygen_algo(val_node, value, src_bytes, string_bindings):
    match = JAVA_KEYGEN_ALGO_RE.fullmatch(value)
    if match is not None:
        return match.group("algo")
    if val_node is not None and val_node.type == "method_invocation":
        obj = _node_text(val_node.child_by_field_name("object"), src_bytes)
        method = _node_text(val_node.child_by_field_name("name"), src_bytes)
        if obj in {"KeyPairGenerator", "java.security.KeyPairGenerator"} and method == "getInstance":
            args = _direct_arguments(val_node)
            if args and args[0].type == "identifier":
                resolved = _lookup_scoped_binding(_node_text(args[0], src_bytes), val_node, string_bindings)
                if resolved in {"RSA", "DSA", "DH", "DiffieHellman"}:
                    return resolved
    return None


def _java_generator_bindings(root, src_bytes, string_bindings=None):
    bindings = []
    string_bindings = string_bindings or []

    for node in _walk_nodes(root):
        if node.type in {"local_variable_declaration", "field_declaration"}:
            declared_type = _node_text(
                node.child_by_field_name("type"), src_bytes
            )
            scope = _enclosing_java_scope(node)
            if scope is None:
                continue

            for child in node.named_children:
                if child.type != "variable_declarator":
                    continue

                name = _node_text(child.child_by_field_name("name"), src_bytes)
                val_node = child.child_by_field_name("value")
                value = _node_text(val_node, src_bytes)
                algo = None
                if declared_type in {
                    "KeyPairGenerator",
                    "java.security.KeyPairGenerator",
                    "var",
                }:
                    algo = _java_asymmetric_keygen_algo(val_node, value, src_bytes, string_bindings)
                bindings.append((
                    name, child.start_byte,
                    scope.start_byte, scope.end_byte,
                    algo,
                ))
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and left.type == "identifier":
                scope = _enclosing_java_scope(node)
                if scope is not None:
                    name = _node_text(left, src_bytes)
                    algo = _java_asymmetric_keygen_algo(
                        right, _node_text(right, src_bytes), src_bytes, string_bindings
                    )
                    bindings.append((name, node.start_byte, scope.start_byte, scope.end_byte, algo))

    return bindings


def _java_key_generator_receiver(receiver, node, bindings):
    return _lookup_scoped_binding(receiver, node, bindings)


def _java_normalized_call_text(node, src_bytes, string_bindings):
    """Build call text with a resolved first String variable argument if available."""
    text = _node_text(node, src_bytes)
    args = _direct_arguments(node)
    if not args or args[0].type != "identifier":
        return text, False
    var_name = _node_text(args[0], src_bytes)
    resolved = _lookup_scoped_binding(var_name, node, string_bindings)
    if resolved is None:
        return text, False
    rel_start = args[0].start_byte - node.start_byte
    rel_end = args[0].end_byte - node.start_byte
    raw_bytes = src_bytes[node.start_byte:node.end_byte]
    replaced = (
        raw_bytes[:rel_start]
        + f'"{resolved}"'.encode("utf-8")
        + raw_bytes[rel_end:]
    ).decode("utf-8", "replace")
    return replaced, True


def _python_aliases(root, src_bytes):
    """Return (module_aliases, symbol_aliases) from Python imports."""
    module_aliases = {}  # alias -> canonical module name (e.g. 'h' -> 'hashlib')
    symbol_aliases = {}  # alias -> canonical symbol (e.g. 'digest' -> 'hashlib.md5')
    for node in _walk_nodes(root):
        if node.type == "import_statement":
            for child in node.named_children:
                if child.type == "aliased_import":
                    mod = _node_text(child.child_by_field_name("name"), src_bytes)
                    alias = _node_text(child.child_by_field_name("alias"), src_bytes)
                    if mod in PY_STD_MODULES or mod == "oqs":
                        module_aliases[alias] = mod
                elif child.type == "dotted_name":
                    mod = _node_text(child, src_bytes)
                    if mod in PY_STD_MODULES or mod == "oqs":
                        module_aliases[mod] = mod
        elif node.type == "import_from_statement":
            mod_node = node.child_by_field_name("module_name")
            mod = _node_text(mod_node, src_bytes)
            for child in node.named_children:
                if child == mod_node:
                    continue
                if child.type == "aliased_import":
                    sym = _node_text(child.child_by_field_name("name"), src_bytes)
                    alias = _node_text(child.child_by_field_name("alias"), src_bytes)
                elif child.type in {"dotted_name", "identifier"}:
                    sym = _node_text(child, src_bytes)
                    alias = sym
                else:
                    continue
                if mod in PY_STD_MODULES:
                    symbol_aliases[alias] = f"{mod}.{sym}"
                elif (mod, sym) in PY_KNOWN_SYMBOLS:
                    symbol_aliases[alias] = PY_KNOWN_SYMBOLS[(mod, sym)]
    return module_aliases, symbol_aliases


def _python_string_literal_value(node, src_bytes):
    if node is None or node.type != "string":
        return None
    raw = _node_text(node, src_bytes)
    try:
        val = ast.literal_eval(raw)
    except (SyntaxError, ValueError):
        return None
    return val if isinstance(val, str) else None


def _python_bytes_key_bits(node, src_bytes):
    if node is None or node.type != "string":
        return None
    raw = _node_text(node, src_bytes)
    try:
        val = ast.literal_eval(raw)
    except (SyntaxError, ValueError):
        return None
    if isinstance(val, (bytes, bytearray)) and len(val) in AES_KEY_BYTE_LENGTHS:
        return AES_KEY_BYTE_LENGTHS[len(val)]
    return None


def _python_string_bindings(root, src_bytes):
    """Collect scoped Python variable -> string literal bindings (None clears stale bindings)."""
    bindings = []
    py_scopes = {"module", "function_definition", "class_definition"}
    for node in _walk_nodes(root):
        if node.type == "assignment":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and left.type == "identifier":
                scope = node.parent
                while scope is not None and scope.type not in py_scopes:
                    scope = scope.parent
                if scope is not None:
                    val = _python_string_literal_value(right, src_bytes)
                    bindings.append((
                        _node_text(left, src_bytes),
                        node.start_byte,
                        scope.start_byte,
                        scope.end_byte,
                        val,
                    ))
    return bindings


def _python_shadowed_names(node, src_bytes):
    """Return parameter names in enclosing functions that shadow imported aliases."""
    shadowed = set()
    cur = node.parent
    while cur is not None:
        if cur.type == "function_definition":
            params = cur.child_by_field_name("parameters")
            if params is not None:
                for p in _walk_nodes(params):
                    if p.type == "identifier":
                        shadowed.add(_node_text(p, src_bytes))
        cur = cur.parent
    return shadowed


def _python_canonical_call(node, src_bytes, py_mod_aliases, py_sym_aliases, py_str_bindings):
    """Return canonical call string if aliases or string variables change it, else None."""
    func_node = node.child_by_field_name("function")
    if func_node is None:
        return None
    shadowed = _python_shadowed_names(node, src_bytes)
    func_text = _node_text(func_node, src_bytes)
    canonical_func = None
    if func_node.type == "identifier":
        if func_text in py_sym_aliases and func_text not in shadowed:
            canonical_func = py_sym_aliases[func_text]
    elif func_node.type == "attribute":
        obj_node = func_node.child_by_field_name("object")
        attr_node = func_node.child_by_field_name("attribute")
        if obj_node is not None and attr_node is not None:
            obj_text = _node_text(obj_node, src_bytes)
            attr_text = _node_text(attr_node, src_bytes)
            if obj_text in shadowed:
                return None
            if obj_text in py_mod_aliases and py_mod_aliases[obj_text] != obj_text:
                canonical_func = f"{py_mod_aliases[obj_text]}.{attr_text}"
            elif obj_text in py_sym_aliases and py_sym_aliases[obj_text] != obj_text:
                canonical_func = f"{py_sym_aliases[obj_text]}.{attr_text}"

    args_node = node.child_by_field_name("arguments")
    args_text = _node_text(args_node, src_bytes) if args_node is not None else "()"
    direct_args = _direct_arguments(node)

    # Resolve string variable for hashlib.new(alg)
    effective_func = canonical_func or func_text
    if effective_func == "hashlib.new" and direct_args and direct_args[0].type == "identifier":
        var_name = _node_text(direct_args[0], src_bytes)
        resolved = _lookup_scoped_binding(var_name, node, py_str_bindings)
        if resolved is not None:
            return f'hashlib.new("{resolved}")'

    if canonical_func is not None:
        return f"{canonical_func}{args_text}"
    return None


def _go_aliases(root, src_bytes):
    """Map Go import alias (or default package name) to canonical crypto short name."""
    aliases = {}
    for node in _walk_nodes(root):
        if node.type != "import_spec":
            continue
        path_node = node.child_by_field_name("path")
        if path_node is None:
            continue
        path = _node_text(path_node, src_bytes).strip('"')
        if path not in GO_CRYPTO_PACKAGES:
            continue
        name_node = node.child_by_field_name("name")
        alias = _node_text(name_node, src_bytes) if name_node is not None else path.rsplit("/", 1)[-1]
        if alias not in {"_", "."}:
            aliases[alias] = GO_CRYPTO_PACKAGES[path]
    return aliases


def _go_make_key_bits(arg_node, src_bytes):
    """Extract AES key size in bits from make([]byte, N)."""
    if arg_node is None or arg_node.type != "call_expression":
        return None
    fn = _node_text(arg_node.child_by_field_name("function"), src_bytes)
    if fn != "make":
        return None
    args = _direct_arguments(arg_node)
    if len(args) >= 2 and _node_text(args[0], src_bytes) == "[]byte":
        size_text = _node_text(args[1], src_bytes)
        if size_text.isdigit():
            n = int(size_text)
            if n in AES_KEY_BYTE_LENGTHS:
                return AES_KEY_BYTE_LENGTHS[n]
    return None


def _go_enclosing_scope(node):
    go_scopes = {"block", "function_declaration", "method_declaration", "func_literal", "source_file"}
    scope = node.parent
    while scope is not None and scope.type not in go_scopes:
        scope = scope.parent
    return scope


def _go_aes_bindings(root, src_bytes, go_aliases):
    """Map scoped Go variable names assigned from aes.NewCipher(make([]byte, N)) to key bits."""
    bindings = []
    for node in _walk_nodes(root):
        if node.type not in {"short_var_declaration", "assignment_statement"}:
            continue
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            continue
        scope = _go_enclosing_scope(node)
        if scope is None:
            continue
        lhs_vars = [c for c in left.named_children if c.type == "identifier"]
        rhs_exprs = list(right.named_children)
        if not lhs_vars:
            continue
        bits = None
        if rhs_exprs and rhs_exprs[0].type == "call_expression":
            call = rhs_exprs[0]
            fn_node = call.child_by_field_name("function")
            if fn_node is not None and fn_node.type == "selector_expression":
                pkg = _node_text(fn_node.child_by_field_name("operand"), src_bytes)
                field = _node_text(fn_node.child_by_field_name("field"), src_bytes)
                if go_aliases.get(pkg, pkg) == "aes" and field == "NewCipher":
                    args = _direct_arguments(call)
                    bits = _go_make_key_bits(args[0], src_bytes) if args else None
        # Record None on reassignment so stale key sizes do not leak.
        bindings.append((_node_text(lhs_vars[0], src_bytes), node.start_byte, scope.start_byte, scope.end_byte, bits))
    return bindings


def _go_shadowed_names(node, src_bytes):
    shadowed = set()
    cur = node.parent
    while cur is not None:
        if cur.type in {"function_declaration", "method_declaration", "func_literal"}:
            params = cur.child_by_field_name("parameters")
            if params is not None:
                for decl in params.named_children:
                    if decl.type == "parameter_declaration":
                        for c in decl.named_children:
                            if c.type == "identifier":
                                shadowed.add(_node_text(c, src_bytes))
        cur = cur.parent
    return shadowed


def _go_canonical_call(node, src_bytes, go_aliases):
    """Rewrite aliased crypto package prefix in a Go call_expression, else None."""
    fn_node = node.child_by_field_name("function")
    if fn_node is None or fn_node.type != "selector_expression":
        return None
    operand = fn_node.child_by_field_name("operand")
    field = fn_node.child_by_field_name("field")
    if operand is None or field is None:
        return None
    pkg = _node_text(operand, src_bytes)
    if pkg in _go_shadowed_names(node, src_bytes):
        return None
    canonical_pkg = go_aliases.get(pkg)
    if canonical_pkg is None or canonical_pkg == pkg:
        return None
    args_node = node.child_by_field_name("arguments")
    args_text = _node_text(args_node, src_bytes) if args_node is not None else "()"
    return f"{canonical_pkg}.{_node_text(field, src_bytes)}{args_text}"


def _direct_arguments(node):
    arguments = node.child_by_field_name("arguments")

    if arguments is None:
        return []

    result = []

    for argument in arguments.named_children:
        if argument.type == "keyword_argument":
            value = argument.child_by_field_name("value")
            if value is not None:
                result.append(value)
        else:
            result.append(argument)

    return result


def _py_aes_mode_matches(node, src_bytes, expected_modes):
    return any(
        argument.type in {"attribute", "identifier"}
        and _node_text(argument, src_bytes) in expected_modes
        for argument in _direct_arguments(node)
    )


def _valid_call_match(
    node, lang, rule, match, text, src_bytes, java_bindings, normalized=False
):
    if lang == "java":
        receiver_node = node.child_by_field_name("object")
        name_node = node.child_by_field_name("name")

        if receiver_node is None or name_node is None:
            return False

        receiver = _node_text(receiver_node, src_bytes)

        allowed = JAVA_ALLOWED_RECEIVERS.get(rule.id)
        if allowed is not None and receiver not in allowed:
            return False

        if rule.id == "java-keysize":
            if not _java_key_generator_receiver(receiver, node, java_bindings):
                return False

        if normalized:
            return True

        start = node.start_byte + len(text[:match.start()].encode("utf-8"))
        end = node.start_byte + len(text[:match.end()].encode("utf-8"))
        return (
            receiver_node.start_byte <= start < name_node.end_byte
            and end > name_node.end_byte
        )

    if lang == "go" and rule.id == "go-old-tls":
        if node.type != "composite_literal":
            return False
        type_node = node.child_by_field_name("type")
        type_text = _node_text(type_node, src_bytes)
        if type_text not in {"tls.Config", "Config"}:
            return False
        return True

    if node.type == "composite_literal":
        return False

    function = node.child_by_field_name("function")

    if function is None:
        return False

    function_text = _node_text(function, src_bytes)

    if rule.id == "py-old-tls":
        if function_text not in {
            "ssl.SSLContext",
            "ssl.wrap_socket",
            "ssl._create_unverified_context",
        }:
            return False

        start = node.start_byte + len(text[:match.start()].encode("utf-8"))
        end = node.start_byte + len(text[:match.end()].encode("utf-8"))
        return any(
            argument.type == "attribute"
            and argument.start_byte == start
            and argument.end_byte == end
            for argument in _direct_arguments(node)
        )

    if rule.id == "py-aes-ecb":
        return _py_aes_mode_matches(node, src_bytes, {"AES.MODE_ECB", "MODE_ECB"})
    if rule.id == "py-aes-gcm":
        return _py_aes_mode_matches(node, src_bytes, {"AES.MODE_GCM", "MODE_GCM"})
    if rule.id == "py-aes-cbc":
        return _py_aes_mode_matches(node, src_bytes, {"AES.MODE_CBC", "MODE_CBC"})

    if normalized:
        return True

    start = node.start_byte + len(text[:match.start()].encode("utf-8"))
    end = node.start_byte + len(text[:match.end()].encode("utf-8"))
    return (
        function.start_byte <= start < function.end_byte
        and end > function.end_byte
    )


def _extract_contextual_key_size(node, lang, rule, src_bytes, go_aes_bindings):
    if lang == "python" and rule.id in {"py-aes-ecb", "py-aes-gcm", "py-aes-cbc"}:
        args = _direct_arguments(node)
        if args:
            return _python_bytes_key_bits(args[0], src_bytes)
    elif lang == "go" and rule.id == "go-aes":
        args = _direct_arguments(node)
        if args:
            return _go_make_key_bits(args[0], src_bytes)
    elif lang == "go" and rule.id == "go-aes-gcm":
        args = _direct_arguments(node)
        if args and args[0].type == "identifier":
            return _lookup_scoped_binding(_node_text(args[0], src_bytes), node, go_aes_bindings)
    return None


def scan_source_with_meta(src, lang, rel_path):
    """Scan one file's text and return (findings, has_parse_error)."""
    src_bytes = src.encode("utf-8")
    tree = PARSERS[lang].parse(src_bytes)
    has_parse_error = bool(tree.root_node.has_error)
    import_kinds, call_kinds = NODE_KINDS[lang]
    java_string_bindings = (
        _java_string_bindings(tree.root_node, src_bytes)
        if lang == "java" else []
    )
    java_bindings = (
        _java_generator_bindings(tree.root_node, src_bytes, java_string_bindings)
        if lang == "java" else []
    )
    py_mod_aliases, py_sym_aliases = (
        _python_aliases(tree.root_node, src_bytes)
        if lang == "python" else ({}, {})
    )
    py_str_bindings = (
        _python_string_bindings(tree.root_node, src_bytes)
        if lang == "python" else {}
    )
    go_aliases = (
        _go_aliases(tree.root_node, src_bytes)
        if lang == "go" else {}
    )
    go_aes_bindings = (
        _go_aes_bindings(tree.root_node, src_bytes, go_aliases)
        if lang == "go" else {}
    )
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

        raw_text = src_bytes[node.start_byte:node.end_byte].decode("utf-8", "replace")
        text = raw_text
        normalized = False

        if scope == "call":
            if lang == "python":
                canonical = _python_canonical_call(
                    node, src_bytes, py_mod_aliases, py_sym_aliases, py_str_bindings
                )
                if canonical is not None:
                    text = canonical
                    normalized = True
            elif lang == "go":
                canonical = _go_canonical_call(node, src_bytes, go_aliases)
                if canonical is not None:
                    text = canonical
                    normalized = True
            elif lang == "java":
                text, normalized = _java_normalized_call_text(
                    node, src_bytes, java_string_bindings
                )

        for rule, regex in COMPILED:
            if rule.lang != lang or rule.scope != scope:
                continue
            if scope == "call":
                m = next(
                    (
                        candidate for candidate in regex.finditer(text)
                        if _valid_call_match(
                            node, lang, rule, candidate,
                            text, src_bytes, java_bindings,
                            normalized=normalized,
                        )
                    ),
                    None
                )
            else:
                m = regex.search(raw_text)

            if not m:
                continue

            # absolute byte position of the match inside the whole file
            abs_pos = node.start_byte if normalized else (
                node.start_byte + len(raw_text[:m.start()].encode("utf-8"))
            )
            if (rule.id, abs_pos) in seen:
                continue
            seen.add((rule.id, abs_pos))

            bits = m.groupdict().get("bits")
            bits = int(bits) if bits else _extract_contextual_key_size(
                node, lang, rule, src_bytes, go_aes_bindings
            )

            # key-size rules: keep undersized as weak-config high, and capture
            # RSA/DSA/DH >= 2048 bit initialize() calls as quantum-vulnerable inventory.
            algorithm = rule.algorithm
            category = rule.category
            rule_id = rule.id
            severity = rule.severity
            if rule.id == "java-keysize" and bits is not None and rule.min_safe_bits:
                if bits >= rule.min_safe_bits:
                    receiver = _node_text(node.child_by_field_name("object"), src_bytes)
                    gen_algo = _java_key_generator_receiver(receiver, node, java_bindings)
                    if gen_algo == "RSA":
                        algorithm = "RSA"
                        category = "quantum-vulnerable"
                        severity = "medium"
                        rule_id = "java-keysize-inventory"
                    elif gen_algo in {"DSA", "DH", "DiffieHellman"}:
                        algorithm = "DH" if gen_algo == "DiffieHellman" else gen_algo
                        category = "quantum-vulnerable"
                        severity = "medium"
                        rule_id = "java-keysize-inventory"
                    else:
                        continue
            elif rule.category == WEAK and bits is not None and rule.min_safe_bits:
                if bits >= rule.min_safe_bits:
                    continue
            if bits is not None and rule.min_safe_bits and bits < rule.min_safe_bits:
                severity = "high"

            mlkem_param = m.groupdict().get("mlkem")
            if mlkem_param and algorithm == "ML-KEM":
                algorithm = f"ML-KEM-{mlkem_param}"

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
                "algorithm": algorithm,
                "key_size": bits,
                "library": library,
                "category": category,
                "severity": severity,
                "rule_id": rule_id,
                "evidence": lines[line_no - 1].strip()[:140],
            })
    return findings, has_parse_error


def scan_source(src, lang, rel_path):
    """Scan one file's text and return a list of finding dicts."""
    findings, _ = scan_source_with_meta(src, lang, rel_path)
    return findings


def _is_within_root(candidate_path, canon_root):
    """Return True if resolved candidate_path is equal to or inside canon_root."""
    try:
        resolved = candidate_path.resolve(strict=True)
    except OSError:
        return False
    return resolved == canon_root or canon_root in resolved.parents


def _is_reparse_point(path):
    """Return True for symlinks and Windows NTFS junctions/reparse points."""
    try:
        if path.is_symlink():
            return True
        lst = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(lst, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(attrs & reparse_flag)


def _read_bounded_utf8(path, max_file_bytes, canon_root=None):
    """Lstat/fstat + identity check before bounded read; return (text, skip_reason, bytes_read)."""
    if _is_reparse_point(path):
        return None, "symlink-or-reparse-point-not-followed", 0
    if canon_root is not None and not _is_within_root(path, canon_root):
        return None, "outside-scan-root", 0
    try:
        st = os.lstat(path)
    except OSError as exc:
        return None, f"unreadable: {exc}", 0
    if not stat.S_ISREG(st.st_mode):
        return None, "not-a-regular-file", 0
    if st.st_size > max_file_bytes:
        return None, f"oversized ({st.st_size} bytes > limit {max_file_bytes})", 0

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), open_flags)
    except OSError as exc:
        return None, f"unreadable: {exc}", 0

    raw = b""
    try:
        with os.fdopen(fd, "rb") as handle:
            fst = os.fstat(handle.fileno())
            if not stat.S_ISREG(fst.st_mode):
                return None, "not-a-regular-file", 0
            if st.st_ino != 0 and (fst.st_ino != st.st_ino or fst.st_dev != st.st_dev):
                return None, "file-replaced-during-open", 0
            raw = handle.read(max_file_bytes + 1)
    except OSError as exc:
        return None, f"unreadable: {exc}", len(raw)

    consumed = len(raw)
    if consumed > max_file_bytes:
        return None, f"grew-during-read (>{max_file_bytes} bytes)", consumed
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, f"invalid-utf8: {exc}", consumed
    return text, None, consumed


def scan_path_with_stats(
    root,
    max_file_bytes=DEFAULT_MAX_FILE_BYTES,
    max_total_bytes=DEFAULT_MAX_TOTAL_BYTES,
    max_visited_entries=DEFAULT_MAX_VISITED_ENTRIES,
    max_source_files=DEFAULT_MAX_SOURCE_FILES,
    max_depth=DEFAULT_MAX_DEPTH,
):
    """Incrementally scan a file or folder with strict bounds. Returns (scanned, findings, stats)."""
    for name, val in (
        ("max_file_bytes", max_file_bytes),
        ("max_total_bytes", max_total_bytes),
        ("max_visited_entries", max_visited_entries),
        ("max_source_files", max_source_files),
        ("max_depth", max_depth),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
            raise ValueError(f"{name} must be a positive integer")

    root = Path(root)
    skipped = []
    parse_errors = []
    scanned = 0
    visited_entries = 0
    total_bytes_read = 0
    findings = []

    def _finish():
        findings.sort(key=lambda f: (f["file"], f["line"]))
        status = "incomplete" if (skipped or parse_errors) else "complete"
        stats = {
            "status": status,
            "scanned_files": scanned,
            "visited_entries": visited_entries,
            "skipped_files": skipped,
            "parse_errors": parse_errors,
            "total_bytes_read": total_bytes_read,
            "max_file_bytes": max_file_bytes,
            "max_total_bytes": max_total_bytes,
            "max_visited_entries": max_visited_entries,
            "max_source_files": max_source_files,
            "max_depth": max_depth,
        }
        return scanned, findings, stats

    def _scan_one(fp, rel, canon_root):
        nonlocal scanned, total_bytes_read
        if scanned >= max_source_files:
            reason = f"exceeds-max-source-files ({max_source_files})"
            skipped.append({"file": rel, "reason": reason})
            print(f"[warn] skipping {rel}: {reason}", file=sys.stderr)
            return
        remaining = max_total_bytes - total_bytes_read
        if remaining <= 0:
            reason = f"exceeds-max-total-bytes ({max_total_bytes})"
            skipped.append({"file": rel, "reason": reason})
            print(f"[warn] skipping {rel}: {reason}", file=sys.stderr)
            return
        effective_limit = min(max_file_bytes, remaining)
        src, skip_reason, consumed = _read_bounded_utf8(fp, effective_limit, canon_root=canon_root)
        # Count bytes actually consumed even when decode or growth checks fail.
        total_bytes_read += consumed
        if skip_reason is not None:
            skipped.append({"file": rel, "reason": skip_reason})
            print(f"[warn] skipping {rel}: {skip_reason}", file=sys.stderr)
            return
        lang = EXT_LANG.get(fp.suffix.lower())
        file_findings, has_error = scan_source_with_meta(src, lang, rel)
        if has_error:
            parse_errors.append({"file": rel, "reason": "syntax-error"})
            print(f"[warn] partial parse (syntax error): {rel}", file=sys.stderr)
        findings.extend(file_findings)
        scanned += 1

    if _is_reparse_point(root):
        skipped.append({"file": root.name, "reason": "symlink-not-followed"})
        print(f"[warn] skipping {root}: symlink-not-followed", file=sys.stderr)
        return _finish()

    try:
        canon_root = root.resolve(strict=True)
    except OSError as exc:
        skipped.append({"file": str(root), "reason": f"unreadable: {exc}"})
        print(f"[warn] skipping {root}: unreadable: {exc}", file=sys.stderr)
        return _finish()

    if root.is_file():
        visited_entries = 1
        if EXT_LANG.get(root.suffix.lower()) is not None:
            _scan_one(root, root.name, canon_root)
        return _finish()

    def _on_walk_error(err):
        bad_path = getattr(err, "filename", None) or str(root)
        skipped.append({"file": str(bad_path), "reason": f"walk-error: {err}"})
        print(f"[warn] directory traversal error at {bad_path}: {err}", file=sys.stderr)

    stop_traversal = False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_on_walk_error):
        if stop_traversal:
            break
        dir_p = Path(dirpath)
        rel_dir = dir_p.relative_to(root)
        depth = 0 if rel_dir == Path(".") else len(rel_dir.parts)

        kept_dirs = []
        for d in sorted(dirnames):
            visited_entries += 1
            if visited_entries > max_visited_entries:
                skipped.append({"file": str(rel_dir / d), "reason": f"exceeds-max-visited-entries ({max_visited_entries})"})
                print(f"[warn] stopping traversal: exceeds-max-visited-entries ({max_visited_entries})", file=sys.stderr)
                stop_traversal = True
                break
            if d in SKIP_DIRS:
                continue
            dp = dir_p / d
            rel_sub = dp.relative_to(root).as_posix()
            if depth + 1 > max_depth:
                skipped.append({"file": rel_sub, "reason": f"exceeds-max-depth ({max_depth})"})
                print(f"[warn] skipping {rel_sub}: exceeds-max-depth ({max_depth})", file=sys.stderr)
                continue
            if _is_reparse_point(dp):
                skipped.append({"file": rel_sub, "reason": "symlink-dir-not-followed"})
                print(f"[warn] skipping {rel_sub}: symlink-dir-not-followed", file=sys.stderr)
                continue
            if not _is_within_root(dp, canon_root):
                skipped.append({"file": rel_sub, "reason": "outside-scan-root"})
                print(f"[warn] skipping {rel_sub}: outside-scan-root", file=sys.stderr)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        if stop_traversal:
            break

        for fname in sorted(filenames):
            visited_entries += 1
            fp = dir_p / fname
            rel = fp.relative_to(root).as_posix()
            if visited_entries > max_visited_entries:
                skipped.append({"file": rel, "reason": f"exceeds-max-visited-entries ({max_visited_entries})"})
                print(f"[warn] stopping traversal: exceeds-max-visited-entries ({max_visited_entries})", file=sys.stderr)
                stop_traversal = True
                break
            if EXT_LANG.get(fp.suffix.lower()) is None:
                continue
            if _is_reparse_point(fp):
                skipped.append({"file": rel, "reason": "symlink-not-followed"})
                print(f"[warn] skipping {rel}: symlink-not-followed", file=sys.stderr)
                continue
            if not _is_within_root(fp, canon_root):
                skipped.append({"file": rel, "reason": "outside-scan-root"})
                print(f"[warn] skipping {rel}: outside-scan-root", file=sys.stderr)
                continue
            _scan_one(fp, rel, canon_root)

    return _finish()


def scan_path(root, max_file_bytes=DEFAULT_MAX_FILE_BYTES, max_total_bytes=DEFAULT_MAX_TOTAL_BYTES):
    """Scan a file or folder. Returns (number of files scanned, findings)."""
    scanned, findings, _ = scan_path_with_stats(
        root, max_file_bytes=max_file_bytes, max_total_bytes=max_total_bytes
    )
    return scanned, findings


def main():
    ap = argparse.ArgumentParser(description="CryptoBOM-Guard Tree-sitter scanner")
    ap.add_argument("path", help="file or folder to scan")
    ap.add_argument("--out", help="write JSON report to this file")
    ap.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"maximum source file size in bytes (default {DEFAULT_MAX_FILE_BYTES})",
    )
    ap.add_argument(
        "--max-total-bytes",
        type=int,
        default=DEFAULT_MAX_TOTAL_BYTES,
        help=f"maximum aggregate bytes scanned per directory (default {DEFAULT_MAX_TOTAL_BYTES})",
    )
    ap.add_argument(
        "--max-visited-entries",
        type=int,
        default=DEFAULT_MAX_VISITED_ENTRIES,
        help=f"maximum filesystem entries visited (default {DEFAULT_MAX_VISITED_ENTRIES})",
    )
    ap.add_argument(
        "--max-source-files",
        type=int,
        default=DEFAULT_MAX_SOURCE_FILES,
        help=f"maximum supported source files scanned (default {DEFAULT_MAX_SOURCE_FILES})",
    )
    ap.add_argument(
        "--max-depth",
        type=int,
        default=DEFAULT_MAX_DEPTH,
        help=f"maximum directory recursion depth (default {DEFAULT_MAX_DEPTH})",
    )
    ap.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="exit 0 instead of 2 when scan_status is incomplete (preserves partial findings)",
    )
    ap.add_argument(
        "--fail-on-incomplete",
        action="store_true",
        help="deprecated alias (default behavior already exits with code 2 on incomplete scans)",
    )
    args = ap.parse_args()

    if not Path(args.path).exists():
        sys.exit("Path not found: " + args.path)

    try:
        scanned, findings, stats = scan_path_with_stats(
            args.path,
            max_file_bytes=args.max_file_bytes,
            max_total_bytes=args.max_total_bytes,
            max_visited_entries=args.max_visited_entries,
            max_source_files=args.max_source_files,
            max_depth=args.max_depth,
        )
    except ValueError as exc:
        sys.exit(f"Invalid scanner configuration: {exc}")

    # human-readable summary
    print(
        "Scanned %d source files, %d findings (status=%s, skipped=%d, parse_errors=%d)"
        % (
            scanned,
            len(findings),
            stats["status"],
            len(stats["skipped_files"]),
            len(stats["parse_errors"]),
        ),
        file=sys.stderr,
    )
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
        "scan_status": stats["status"],
        "scan_completeness": stats,
        "findings": findings,
    }
    report = score_report(report)
    text = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print("JSON written to " + args.out, file=sys.stderr)
    else:
        print(text)

    if stats["status"] != "complete" and not args.allow_incomplete:
        sys.exit(2)


if __name__ == "__main__":
    main()
