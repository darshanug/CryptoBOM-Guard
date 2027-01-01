use regex::Regex;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

#[derive(Debug, Clone)]
pub struct ScopedBinding {
    pub name: String,
    pub decl_start: usize,
    pub scope_start: usize,
    pub scope_end: usize,
    pub value: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ScopedBitsBinding {
    pub name: String,
    pub decl_start: usize,
    pub scope_start: usize,
    pub scope_end: usize,
    pub bits: Option<u64>,
}

pub fn node_text<'a>(node: Node<'a>, src: &'a [u8]) -> &'a str {
    std::str::from_utf8(&src[node.start_byte()..node.end_byte()]).unwrap_or("")
}

pub fn walk_named_nodes<'a>(root: Node<'a>) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        out.push(node);
        let count = node.named_child_count();
        for i in (0..count).rev() {
            if let Some(child) = node.named_child(i) {
                stack.push(child);
            }
        }
    }
    out
}

pub fn direct_arguments<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let Some(args) = node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut result = Vec::new();
    for i in 0..args.named_child_count() {
        if let Some(arg) = args.named_child(i) {
            if arg.kind() == "keyword_argument" {
                if let Some(val) = arg.child_by_field_name("value") {
                    result.push(val);
                }
            } else {
                result.push(arg);
            }
        }
    }
    result
}

pub fn lookup_scoped_binding<'a>(
    name: &str,
    node: Node<'_>,
    bindings: &'a [ScopedBinding],
) -> Option<&'a str> {
    let pos = node.start_byte();
    bindings
        .iter()
        .filter(|b| {
            b.name == name && b.decl_start < pos && b.scope_start <= pos && pos < b.scope_end
        })
        .max_by_key(|b| (b.scope_start, b.decl_start))
        .and_then(|b| b.value.as_deref())
}

pub fn lookup_scoped_bits(
    name: &str,
    node: Node<'_>,
    bindings: &[ScopedBitsBinding],
) -> Option<u64> {
    let pos = node.start_byte();
    bindings
        .iter()
        .filter(|b| {
            b.name == name && b.decl_start < pos && b.scope_start <= pos && pos < b.scope_end
        })
        .max_by_key(|b| (b.scope_start, b.decl_start))
        .and_then(|b| b.bits)
}

fn aes_key_bits_from_len(len: usize) -> Option<u64> {
    match len {
        16 => Some(128),
        24 => Some(192),
        32 => Some(256),
        _ => None,
    }
}

// ---------------------------------- Java ----------------------------------

fn enclosing_java_scope<'a>(node: Node<'a>) -> Option<Node<'a>> {
    let mut cur = node.parent();
    while let Some(s) = cur {
        match s.kind() {
            "block" | "class_body" | "constructor_body" | "for_statement" | "switch_block" => {
                return Some(s);
            }
            _ => cur = s.parent(),
        }
    }
    None
}

fn java_string_literal_value(node: Option<Node<'_>>, src: &[u8]) -> Option<String> {
    let n = node?;
    if n.kind() != "string_literal" {
        return None;
    }
    let raw = node_text(n, src);
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        Some(raw[1..raw.len() - 1].to_string())
    } else {
        None
    }
}

pub fn java_string_bindings(root: Node<'_>, src: &[u8]) -> Vec<ScopedBinding> {
    let mut bindings = Vec::new();
    for node in walk_named_nodes(root) {
        match node.kind() {
            "local_variable_declaration" | "field_declaration" => {
                let declared_type = node
                    .child_by_field_name("type")
                    .map(|n| node_text(n, src))
                    .unwrap_or("");
                let Some(scope) = enclosing_java_scope(node) else {
                    continue;
                };
                for i in 0..node.named_child_count() {
                    let Some(child) = node.named_child(i) else {
                        continue;
                    };
                    if child.kind() != "variable_declarator" {
                        continue;
                    }
                    let Some(name_node) = child.child_by_field_name("name") else {
                        continue;
                    };
                    let name = node_text(name_node, src);
                    if name.is_empty() {
                        continue;
                    }
                    let value = if matches!(declared_type, "String" | "java.lang.String" | "var") {
                        java_string_literal_value(child.child_by_field_name("value"), src)
                    } else {
                        None
                    };
                    bindings.push(ScopedBinding {
                        name: name.to_string(),
                        decl_start: child.start_byte(),
                        scope_start: scope.start_byte(),
                        scope_end: scope.end_byte(),
                        value,
                    });
                }
            }
            "assignment_expression" => {
                let left = node.child_by_field_name("left");
                let right = node.child_by_field_name("right");
                if let Some(l) = left {
                    if l.kind() == "identifier" {
                        if let Some(scope) = enclosing_java_scope(node) {
                            bindings.push(ScopedBinding {
                                name: node_text(l, src).to_string(),
                                decl_start: node.start_byte(),
                                scope_start: scope.start_byte(),
                                scope_end: scope.end_byte(),
                                value: java_string_literal_value(right, src),
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
    bindings
}

fn java_asymmetric_keygen_algo(
    val_node: Option<Node<'_>>,
    value: &str,
    src: &[u8],
    string_bindings: &[ScopedBinding],
    keygen_re: &Regex,
) -> Option<String> {
    if let Some(caps) = keygen_re.captures(value) {
        if caps
            .get(0)
            .map(|m| m.start() == 0 && m.end() == value.len())
            .unwrap_or(false)
        {
            return caps.name("algo").map(|m| m.as_str().to_string());
        }
    }
    if let Some(vn) = val_node {
        if vn.kind() == "method_invocation" {
            let obj = vn
                .child_by_field_name("object")
                .map(|n| node_text(n, src))
                .unwrap_or("");
            let method = vn
                .child_by_field_name("name")
                .map(|n| node_text(n, src))
                .unwrap_or("");
            if matches!(obj, "KeyPairGenerator" | "java.security.KeyPairGenerator")
                && method == "getInstance"
            {
                let args = direct_arguments(vn);
                if let Some(first) = args.first() {
                    if first.kind() == "identifier" {
                        if let Some(resolved) =
                            lookup_scoped_binding(node_text(*first, src), vn, string_bindings)
                        {
                            if matches!(resolved, "RSA" | "DSA" | "DH" | "DiffieHellman") {
                                return Some(resolved.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

pub fn java_generator_bindings(
    root: Node<'_>,
    src: &[u8],
    string_bindings: &[ScopedBinding],
) -> Vec<ScopedBinding> {
    let keygen_re = Regex::new(
        r#"(?s)(?:java\.security\.)?KeyPairGenerator\s*\.getInstance\s*\(\s*"(?P<algo>RSA|DSA|DH|DiffieHellman)"\s*(?:,.*)?\)"#,
    )
    .expect("valid java keygen regex");

    let mut bindings = Vec::new();
    for node in walk_named_nodes(root) {
        match node.kind() {
            "local_variable_declaration" | "field_declaration" => {
                let declared_type = node
                    .child_by_field_name("type")
                    .map(|n| node_text(n, src))
                    .unwrap_or("");
                let Some(scope) = enclosing_java_scope(node) else {
                    continue;
                };
                for i in 0..node.named_child_count() {
                    let Some(child) = node.named_child(i) else {
                        continue;
                    };
                    if child.kind() != "variable_declarator" {
                        continue;
                    }
                    let name = child
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src))
                        .unwrap_or("");
                    let val_node = child.child_by_field_name("value");
                    let value = val_node.map(|n| node_text(n, src)).unwrap_or("");
                    let algo = if matches!(
                        declared_type,
                        "KeyPairGenerator" | "java.security.KeyPairGenerator" | "var"
                    ) {
                        java_asymmetric_keygen_algo(
                            val_node,
                            value,
                            src,
                            string_bindings,
                            &keygen_re,
                        )
                    } else {
                        None
                    };
                    bindings.push(ScopedBinding {
                        name: name.to_string(),
                        decl_start: child.start_byte(),
                        scope_start: scope.start_byte(),
                        scope_end: scope.end_byte(),
                        value: algo,
                    });
                }
            }
            "assignment_expression" => {
                let left = node.child_by_field_name("left");
                let right = node.child_by_field_name("right");
                if let Some(l) = left {
                    if l.kind() == "identifier" {
                        if let Some(scope) = enclosing_java_scope(node) {
                            let val_str = right.map(|n| node_text(n, src)).unwrap_or("");
                            let algo = java_asymmetric_keygen_algo(
                                right,
                                val_str,
                                src,
                                string_bindings,
                                &keygen_re,
                            );
                            bindings.push(ScopedBinding {
                                name: node_text(l, src).to_string(),
                                decl_start: node.start_byte(),
                                scope_start: scope.start_byte(),
                                scope_end: scope.end_byte(),
                                value: algo,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
    bindings
}

pub fn java_normalized_call_text(
    node: Node<'_>,
    src: &[u8],
    string_bindings: &[ScopedBinding],
) -> (String, bool) {
    let raw = node_text(node, src);
    let args = direct_arguments(node);
    let Some(first) = args.first() else {
        return (raw.to_string(), false);
    };
    if first.kind() != "identifier" {
        return (raw.to_string(), false);
    }
    let Some(resolved) = lookup_scoped_binding(node_text(*first, src), node, string_bindings)
    else {
        return (raw.to_string(), false);
    };
    let rel_start = first.start_byte() - node.start_byte();
    let rel_end = first.end_byte() - node.start_byte();
    let raw_bytes = &src[node.start_byte()..node.end_byte()];
    let mut out = Vec::with_capacity(raw_bytes.len() + resolved.len() + 2);
    out.extend_from_slice(&raw_bytes[..rel_start]);
    out.push(b'"');
    out.extend_from_slice(resolved.as_bytes());
    out.push(b'"');
    out.extend_from_slice(&raw_bytes[rel_end..]);
    (String::from_utf8_lossy(&out).into_owned(), true)
}

pub fn java_allowed_receivers(rule_id: &str) -> Option<&'static [&'static str]> {
    match rule_id {
        "java-des" | "java-3des" | "java-rc4" => Some(&[
            "Cipher",
            "javax.crypto.Cipher",
            "KeyGenerator",
            "javax.crypto.KeyGenerator",
        ]),
        "java-md5" | "java-sha1" | "java-sha256" | "java-sha512" => {
            Some(&["MessageDigest", "java.security.MessageDigest"])
        }
        "java-aes-ecb" | "java-aes-gcm" | "java-aes-cbc" => {
            Some(&["Cipher", "javax.crypto.Cipher"])
        }
        "java-rsa" => Some(&[
            "Cipher",
            "javax.crypto.Cipher",
            "KeyPairGenerator",
            "java.security.KeyPairGenerator",
        ]),
        "java-ec" => Some(&["KeyPairGenerator", "java.security.KeyPairGenerator"]),
        "java-dh" | "java-x25519" => Some(&[
            "KeyPairGenerator",
            "java.security.KeyPairGenerator",
            "KeyAgreement",
            "javax.crypto.KeyAgreement",
        ]),
        "java-ml-kem" => Some(&[
            "KeyPairGenerator",
            "java.security.KeyPairGenerator",
            "KEM",
            "javax.crypto.KEM",
        ]),
        "java-old-tls" => Some(&["SSLContext", "javax.net.ssl.SSLContext"]),
        _ => None,
    }
}

// --------------------------------- Python ---------------------------------

fn is_py_std_module(m: &str) -> bool {
    matches!(m, "hashlib" | "ssl")
}

fn py_known_symbol(module: &str, sym: &str) -> Option<&'static str> {
    match (module, sym) {
        ("Crypto.Cipher" | "Cryptodome.Cipher", "AES") => Some("AES"),
        ("Crypto.Cipher" | "Cryptodome.Cipher", "DES") => Some("DES"),
        ("Crypto.Cipher" | "Cryptodome.Cipher", "DES3") => Some("DES3"),
        ("Crypto.Cipher" | "Cryptodome.Cipher", "ARC4") => Some("ARC4"),
        ("Crypto.PublicKey" | "Cryptodome.PublicKey", "RSA") => Some("RSA"),
        ("cryptography.hazmat.primitives.asymmetric", "rsa") => Some("rsa"),
        ("cryptography.hazmat.primitives.asymmetric", "ec") => Some("ec"),
        ("cryptography.hazmat.primitives.asymmetric", "x25519") => Some("x25519"),
        ("cryptography.hazmat.primitives.asymmetric.x25519", "X25519PrivateKey") => {
            Some("X25519PrivateKey")
        }
        _ => None,
    }
}

pub fn python_aliases(
    root: Node<'_>,
    src: &[u8],
) -> (HashMap<String, String>, HashMap<String, String>) {
    let mut mod_aliases = HashMap::new();
    let mut sym_aliases = HashMap::new();
    for node in walk_named_nodes(root) {
        match node.kind() {
            "import_statement" => {
                for i in 0..node.named_child_count() {
                    let Some(child) = node.named_child(i) else {
                        continue;
                    };
                    match child.kind() {
                        "aliased_import" => {
                            let m = child
                                .child_by_field_name("name")
                                .map(|n| node_text(n, src))
                                .unwrap_or("");
                            let a = child
                                .child_by_field_name("alias")
                                .map(|n| node_text(n, src))
                                .unwrap_or("");
                            if is_py_std_module(m) || m == "oqs" {
                                mod_aliases.insert(a.to_string(), m.to_string());
                            }
                        }
                        "dotted_name" => {
                            let m = node_text(child, src);
                            if is_py_std_module(m) || m == "oqs" {
                                mod_aliases.insert(m.to_string(), m.to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
            "import_from_statement" => {
                let mod_node = node.child_by_field_name("module_name");
                let mod_name = mod_node.map(|n| node_text(n, src)).unwrap_or("");
                let mod_id = mod_node.map(|n| n.id());
                for i in 0..node.named_child_count() {
                    let Some(child) = node.named_child(i) else {
                        continue;
                    };
                    if Some(child.id()) == mod_id {
                        continue;
                    }
                    let (sym, alias) = match child.kind() {
                        "aliased_import" => (
                            child
                                .child_by_field_name("name")
                                .map(|n| node_text(n, src))
                                .unwrap_or(""),
                            child
                                .child_by_field_name("alias")
                                .map(|n| node_text(n, src))
                                .unwrap_or(""),
                        ),
                        "dotted_name" | "identifier" => {
                            let s = node_text(child, src);
                            (s, s)
                        }
                        _ => continue,
                    };
                    if is_py_std_module(mod_name) {
                        sym_aliases.insert(alias.to_string(), format!("{mod_name}.{sym}"));
                    } else if let Some(canon) = py_known_symbol(mod_name, sym) {
                        sym_aliases.insert(alias.to_string(), canon.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    (mod_aliases, sym_aliases)
}

fn unescape_python_string_content(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('\'') => out.push('\''),
                Some('"') => out.push('"'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn python_string_literal_value(node: Option<Node<'_>>, src: &[u8]) -> Option<String> {
    let n = node?;
    if n.kind() != "string" {
        return None;
    }
    let raw = node_text(n, src);
    // Reject bytes literals (b"...") and f-strings (f"...")
    let trimmed = raw.trim_start_matches(['r', 'R', 'u', 'U']);
    let prefix_len = raw.len() - trimmed.len();
    let prefix = &raw[..prefix_len];
    if prefix.contains('b') || prefix.contains('B') || prefix.contains('f') || prefix.contains('F')
    {
        return None;
    }
    let is_raw = prefix.contains('r') || prefix.contains('R');
    let body = if (trimmed.starts_with("\"\"\"") && trimmed.ends_with("\"\"\"")
        || trimmed.starts_with("'''") && trimmed.ends_with("'''"))
        && trimmed.len() >= 6
    {
        &trimmed[3..trimmed.len() - 3]
    } else if (trimmed.starts_with('"') && trimmed.ends_with('"')
        || trimmed.starts_with('\'') && trimmed.ends_with('\''))
        && trimmed.len() >= 2
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        return None;
    };
    if is_raw {
        Some(body.to_string())
    } else {
        Some(unescape_python_string_content(body))
    }
}

pub fn python_bytes_key_bits(node: Node<'_>, src: &[u8]) -> Option<u64> {
    if node.kind() != "string" {
        return None;
    }
    let raw = node_text(node, src);
    let lower_prefix_end = raw.find(['"', '\''])?;
    let prefix = &raw[..lower_prefix_end].to_ascii_lowercase();
    if !prefix.contains('b') {
        return None;
    }
    let trimmed = &raw[lower_prefix_end..];
    let body = if (trimmed.starts_with("\"\"\"") && trimmed.ends_with("\"\"\"")
        || trimmed.starts_with("'''") && trimmed.ends_with("'''"))
        && trimmed.len() >= 6
    {
        &trimmed[3..trimmed.len() - 3]
    } else if (trimmed.starts_with('"') && trimmed.ends_with('"')
        || trimmed.starts_with('\'') && trimmed.ends_with('\''))
        && trimmed.len() >= 2
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        return None;
    };
    let byte_len = if prefix.contains('r') {
        body.len()
    } else {
        unescape_python_bytes_len(body)
    };
    aes_key_bits_from_len(byte_len)
}

fn unescape_python_bytes_len(body: &str) -> usize {
    let bytes = body.as_bytes();
    let mut i = 0;
    let mut len = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'x' if i + 3 < bytes.len() => {
                    len += 1;
                    i += 4;
                }
                b'0'..=b'7' => {
                    let mut j = i + 2;
                    let mut digits = 1;
                    while j < bytes.len() && digits < 3 && (b'0'..=b'7').contains(&bytes[j]) {
                        j += 1;
                        digits += 1;
                    }
                    len += 1;
                    i = j;
                }
                _ => {
                    len += 1;
                    i += 2;
                }
            }
        } else {
            len += 1;
            i += 1;
        }
    }
    len
}

pub fn python_string_bindings(root: Node<'_>, src: &[u8]) -> Vec<ScopedBinding> {
    let mut bindings = Vec::new();
    for node in walk_named_nodes(root) {
        if node.kind() != "assignment" {
            continue;
        }
        let Some(left) = node.child_by_field_name("left") else {
            continue;
        };
        if left.kind() != "identifier" {
            continue;
        }
        let right = node.child_by_field_name("right");
        let mut scope = node.parent();
        while let Some(s) = scope {
            if matches!(
                s.kind(),
                "module" | "function_definition" | "class_definition"
            ) {
                break;
            }
            scope = s.parent();
        }
        let Some(s) = scope else { continue };
        bindings.push(ScopedBinding {
            name: node_text(left, src).to_string(),
            decl_start: node.start_byte(),
            scope_start: s.start_byte(),
            scope_end: s.end_byte(),
            value: python_string_literal_value(right, src),
        });
    }
    bindings
}

fn python_shadowed_names(node: Node<'_>, src: &[u8]) -> HashSet<String> {
    let mut shadowed = HashSet::new();
    let mut cur = node.parent();
    while let Some(c) = cur {
        if c.kind() == "function_definition" {
            if let Some(params) = c.child_by_field_name("parameters") {
                for p in walk_named_nodes(params) {
                    if p.kind() == "identifier" {
                        shadowed.insert(node_text(p, src).to_string());
                    }
                }
            }
        }
        cur = c.parent();
    }
    shadowed
}

pub fn python_canonical_call(
    node: Node<'_>,
    src: &[u8],
    mod_aliases: &HashMap<String, String>,
    sym_aliases: &HashMap<String, String>,
    str_bindings: &[ScopedBinding],
) -> Option<String> {
    let func_node = node.child_by_field_name("function")?;
    let shadowed = python_shadowed_names(node, src);
    let func_text = node_text(func_node, src);
    let mut canonical_func: Option<String> = None;

    match func_node.kind() {
        "identifier" => {
            if let Some(c) = sym_aliases.get(func_text) {
                if !shadowed.contains(func_text) {
                    canonical_func = Some(c.clone());
                }
            }
        }
        "attribute" => {
            let obj_node = func_node.child_by_field_name("object")?;
            let attr_node = func_node.child_by_field_name("attribute")?;
            let obj_text = node_text(obj_node, src);
            let attr_text = node_text(attr_node, src);
            if shadowed.contains(obj_text) {
                return None;
            }
            if let Some(m) = mod_aliases.get(obj_text) {
                if m != obj_text {
                    canonical_func = Some(format!("{m}.{attr_text}"));
                }
            } else if let Some(s) = sym_aliases.get(obj_text) {
                if s != obj_text {
                    canonical_func = Some(format!("{s}.{attr_text}"));
                }
            }
        }
        _ => {}
    }

    let args_text = node
        .child_by_field_name("arguments")
        .map(|n| node_text(n, src))
        .unwrap_or("()");
    let direct_args = direct_arguments(node);
    let effective_func = canonical_func.as_deref().unwrap_or(func_text);

    if effective_func == "hashlib.new" {
        if let Some(first) = direct_args.first() {
            if first.kind() == "identifier" {
                if let Some(resolved) =
                    lookup_scoped_binding(node_text(*first, src), node, str_bindings)
                {
                    return Some(format!("hashlib.new(\"{resolved}\")"));
                }
            }
        }
    }

    canonical_func.map(|cf| format!("{cf}{args_text}"))
}

pub fn py_aes_mode_matches(node: Node<'_>, src: &[u8], expected: &[&str]) -> bool {
    direct_arguments(node).iter().any(|arg| {
        matches!(arg.kind(), "attribute" | "identifier") && expected.contains(&node_text(*arg, src))
    })
}

// ----------------------------------- Go -----------------------------------

fn go_crypto_package(path: &str) -> Option<&'static str> {
    match path {
        "crypto/md5" => Some("md5"),
        "crypto/sha1" => Some("sha1"),
        "crypto/sha256" => Some("sha256"),
        "crypto/sha512" => Some("sha512"),
        "crypto/des" => Some("des"),
        "crypto/rc4" => Some("rc4"),
        "crypto/aes" => Some("aes"),
        "crypto/cipher" => Some("cipher"),
        "crypto/rsa" => Some("rsa"),
        "crypto/ecdsa" => Some("ecdsa"),
        "crypto/ecdh" => Some("ecdh"),
        "crypto/mlkem" => Some("mlkem"),
        _ => None,
    }
}

pub fn go_aliases(root: Node<'_>, src: &[u8]) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
    for node in walk_named_nodes(root) {
        if node.kind() != "import_spec" {
            continue;
        }
        let Some(path_node) = node.child_by_field_name("path") else {
            continue;
        };
        let path = node_text(path_node, src).trim_matches('"');
        let Some(canon) = go_crypto_package(path) else {
            continue;
        };
        let alias = node
            .child_by_field_name("name")
            .map(|n| node_text(n, src))
            .unwrap_or_else(|| path.rsplit('/').next().unwrap_or(path));
        if !matches!(alias, "_" | ".") {
            aliases.insert(alias.to_string(), canon.to_string());
        }
    }
    aliases
}

pub fn go_make_key_bits(arg_node: Node<'_>, src: &[u8]) -> Option<u64> {
    if arg_node.kind() != "call_expression" {
        return None;
    }
    let fn_name = arg_node
        .child_by_field_name("function")
        .map(|n| node_text(n, src))
        .unwrap_or("");
    if fn_name != "make" {
        return None;
    }
    let args = direct_arguments(arg_node);
    if args.len() >= 2 && node_text(args[0], src) == "[]byte" {
        let size_text = node_text(args[1], src);
        if let Ok(n) = size_text.parse::<usize>() {
            return aes_key_bits_from_len(n);
        }
    }
    None
}

fn go_enclosing_scope<'a>(node: Node<'a>) -> Option<Node<'a>> {
    let mut cur = node.parent();
    while let Some(s) = cur {
        match s.kind() {
            "block"
            | "function_declaration"
            | "method_declaration"
            | "func_literal"
            | "source_file" => return Some(s),
            _ => cur = s.parent(),
        }
    }
    None
}

pub fn go_aes_bindings(
    root: Node<'_>,
    src: &[u8],
    aliases: &HashMap<String, String>,
) -> Vec<ScopedBitsBinding> {
    let mut bindings = Vec::new();
    for node in walk_named_nodes(root) {
        if !matches!(
            node.kind(),
            "short_var_declaration" | "assignment_statement"
        ) {
            continue;
        }
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            continue;
        };
        let Some(scope) = go_enclosing_scope(node) else {
            continue;
        };
        let mut first_lhs: Option<String> = None;
        for i in 0..left.named_child_count() {
            if let Some(c) = left.named_child(i) {
                if c.kind() == "identifier" {
                    first_lhs = Some(node_text(c, src).to_string());
                    break;
                }
            }
        }
        let Some(var_name) = first_lhs else { continue };
        let mut bits = None;
        if let Some(rhs0) = right.named_child(0) {
            if rhs0.kind() == "call_expression" {
                if let Some(fn_node) = rhs0.child_by_field_name("function") {
                    if fn_node.kind() == "selector_expression" {
                        let pkg = fn_node
                            .child_by_field_name("operand")
                            .map(|n| node_text(n, src))
                            .unwrap_or("");
                        let field = fn_node
                            .child_by_field_name("field")
                            .map(|n| node_text(n, src))
                            .unwrap_or("");
                        let resolved_pkg = aliases.get(pkg).map(|s| s.as_str()).unwrap_or(pkg);
                        if resolved_pkg == "aes" && field == "NewCipher" {
                            let args = direct_arguments(rhs0);
                            if let Some(a0) = args.first() {
                                bits = go_make_key_bits(*a0, src);
                            }
                        }
                    }
                }
            }
        }
        bindings.push(ScopedBitsBinding {
            name: var_name,
            decl_start: node.start_byte(),
            scope_start: scope.start_byte(),
            scope_end: scope.end_byte(),
            bits,
        });
    }
    bindings
}

fn go_shadowed_names(node: Node<'_>, src: &[u8]) -> HashSet<String> {
    let mut shadowed = HashSet::new();
    let mut cur = node.parent();
    while let Some(c) = cur {
        if matches!(
            c.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) {
            if let Some(params) = c.child_by_field_name("parameters") {
                for i in 0..params.named_child_count() {
                    if let Some(decl) = params.named_child(i) {
                        if decl.kind() == "parameter_declaration" {
                            for j in 0..decl.named_child_count() {
                                if let Some(id) = decl.named_child(j) {
                                    if id.kind() == "identifier" {
                                        shadowed.insert(node_text(id, src).to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        cur = c.parent();
    }
    shadowed
}

pub fn go_canonical_call(
    node: Node<'_>,
    src: &[u8],
    aliases: &HashMap<String, String>,
) -> Option<String> {
    let fn_node = node.child_by_field_name("function")?;
    if fn_node.kind() != "selector_expression" {
        return None;
    }
    let operand = fn_node.child_by_field_name("operand")?;
    let field = fn_node.child_by_field_name("field")?;
    let pkg = node_text(operand, src);
    if go_shadowed_names(node, src).contains(pkg) {
        return None;
    }
    let canon = aliases.get(pkg)?;
    if canon == pkg {
        return None;
    }
    let args_text = node
        .child_by_field_name("arguments")
        .map(|n| node_text(n, src))
        .unwrap_or("()");
    Some(format!("{canon}.{}{args_text}", node_text(field, src)))
}
