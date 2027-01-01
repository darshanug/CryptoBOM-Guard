pub mod fs_guard;
pub mod lang_resolve;
pub mod rules;
pub mod schema;

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use regex::Match;
use tree_sitter::{Node, Parser};

use crate::fs_guard::{
    is_reparse_point, is_skip_dir, is_within_root, read_bounded_utf8, sorted_dir_entries,
    to_posix_rel,
};
use crate::lang_resolve::{
    direct_arguments, go_aes_bindings, go_aliases, go_canonical_call, go_make_key_bits,
    java_allowed_receivers, java_generator_bindings, java_normalized_call_text,
    java_string_bindings, lookup_scoped_binding, lookup_scoped_bits, node_text,
    py_aes_mode_matches, python_aliases, python_bytes_key_bits, python_canonical_call,
    python_string_bindings, ScopedBinding, ScopedBitsBinding,
};
use crate::rules::{build_rules, CompiledRule, Lang, Scope, WEAK};
use crate::schema::{Finding, ScanCompleteness, ScanLimits, ScanReport, SkippedEntry};

pub const TOOL_NAME: &str = "cryptobom-scanner-rust";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn compiled_rules() -> &'static [CompiledRule] {
    static RULES: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    RULES.get_or_init(build_rules)
}

fn new_parser(lang: Lang) -> Result<Parser, String> {
    let mut parser = Parser::new();
    let ts_lang: tree_sitter::Language = match lang {
        Lang::Python => tree_sitter_python::LANGUAGE.into(),
        Lang::Java => tree_sitter_java::LANGUAGE.into(),
        Lang::Go => tree_sitter_go::LANGUAGE.into(),
        Lang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
    };
    parser
        .set_language(&ts_lang)
        .map_err(|e| format!("failed to load {} grammar: {e}", lang.as_str()))?;
    Ok(parser)
}

fn is_import_kind(lang: Lang, kind: &str) -> bool {
    match lang {
        Lang::Python => matches!(kind, "import_statement" | "import_from_statement"),
        Lang::Java => kind == "import_declaration",
        Lang::Go => kind == "import_spec",
        Lang::Cpp => kind == "preproc_include",
    }
}

fn is_call_kind(lang: Lang, kind: &str) -> bool {
    match lang {
        Lang::Python => kind == "call",
        Lang::Java => matches!(kind, "method_invocation" | "object_creation_expression"),
        Lang::Go => matches!(kind, "call_expression" | "composite_literal"),
        Lang::Cpp => kind == "call_expression",
    }
}

fn valid_call_match(
    node: Node<'_>,
    lang: Lang,
    rule_id: &str,
    m: &Match<'_>,
    src: &[u8],
    java_gen_bindings: &[ScopedBinding],
    normalized: bool,
) -> bool {
    if lang == Lang::Java {
        let (Some(receiver_node), Some(name_node)) = (
            node.child_by_field_name("object"),
            node.child_by_field_name("name"),
        ) else {
            return false;
        };
        let receiver = node_text(receiver_node, src);
        if let Some(allowed) = java_allowed_receivers(rule_id) {
            if !allowed.contains(&receiver) {
                return false;
            }
        }
        if rule_id == "java-keysize"
            && lookup_scoped_binding(receiver, node, java_gen_bindings).is_none()
        {
            return false;
        }
        if normalized {
            return true;
        }
        let start = node.start_byte() + m.start();
        let end = node.start_byte() + m.end();
        return receiver_node.start_byte() <= start
            && start < name_node.end_byte()
            && end > name_node.end_byte();
    }

    if lang == Lang::Go && rule_id == "go-old-tls" {
        if node.kind() != "composite_literal" {
            return false;
        }
        let type_text = node
            .child_by_field_name("type")
            .map(|n| node_text(n, src))
            .unwrap_or("");
        return matches!(type_text, "tls.Config" | "Config");
    }

    if node.kind() == "composite_literal" {
        return false;
    }

    let Some(function) = node.child_by_field_name("function") else {
        return false;
    };
    let function_text = node_text(function, src);

    if rule_id == "py-old-tls" {
        if !matches!(
            function_text,
            "ssl.SSLContext" | "ssl.wrap_socket" | "ssl._create_unverified_context"
        ) {
            return false;
        }
        let start = node.start_byte() + m.start();
        let end = node.start_byte() + m.end();
        return direct_arguments(node).iter().any(|arg| {
            arg.kind() == "attribute" && arg.start_byte() == start && arg.end_byte() == end
        });
    }

    if rule_id == "py-aes-ecb" {
        return py_aes_mode_matches(node, src, &["AES.MODE_ECB", "MODE_ECB"]);
    }
    if rule_id == "py-aes-gcm" {
        return py_aes_mode_matches(node, src, &["AES.MODE_GCM", "MODE_GCM"]);
    }
    if rule_id == "py-aes-cbc" {
        return py_aes_mode_matches(node, src, &["AES.MODE_CBC", "MODE_CBC"]);
    }

    if normalized {
        return true;
    }

    let start = node.start_byte() + m.start();
    let end = node.start_byte() + m.end();
    function.start_byte() <= start && start < function.end_byte() && end > function.end_byte()
}

fn extract_contextual_key_size(
    node: Node<'_>,
    lang: Lang,
    rule_id: &str,
    src: &[u8],
    go_aes_bindings: &[ScopedBitsBinding],
) -> Option<u64> {
    if lang == Lang::Python && matches!(rule_id, "py-aes-ecb" | "py-aes-gcm" | "py-aes-cbc") {
        let args = direct_arguments(node);
        return args.first().and_then(|a| python_bytes_key_bits(*a, src));
    }
    if lang == Lang::Go && rule_id == "go-aes" {
        let args = direct_arguments(node);
        return args.first().and_then(|a| go_make_key_bits(*a, src));
    }
    if lang == Lang::Go && rule_id == "go-aes-gcm" {
        let args = direct_arguments(node);
        if let Some(a0) = args.first() {
            if a0.kind() == "identifier" {
                return lookup_scoped_bits(node_text(*a0, src), node, go_aes_bindings);
            }
        }
    }
    None
}

pub fn scan_source_with_meta(
    src: &str,
    lang: Lang,
    rel_path: &str,
) -> Result<(Vec<Finding>, bool), String> {
    let mut parser = new_parser(lang)?;
    let src_bytes = src.as_bytes();
    let tree = parser
        .parse(src_bytes, None)
        .ok_or_else(|| format!("tree-sitter parse returned None for {rel_path}"))?;
    let root = tree.root_node();
    let has_parse_error = root.has_error();

    let java_str_bindings = if lang == Lang::Java {
        java_string_bindings(root, src_bytes)
    } else {
        Vec::new()
    };
    let java_gen_bindings = if lang == Lang::Java {
        java_generator_bindings(root, src_bytes, &java_str_bindings)
    } else {
        Vec::new()
    };
    let (py_mod_aliases, py_sym_aliases) = if lang == Lang::Python {
        python_aliases(root, src_bytes)
    } else {
        Default::default()
    };
    let py_str_bindings = if lang == Lang::Python {
        python_string_bindings(root, src_bytes)
    } else {
        Vec::new()
    };
    let go_alias_map = if lang == Lang::Go {
        go_aliases(root, src_bytes)
    } else {
        Default::default()
    };
    let go_aes_map = if lang == Lang::Go {
        go_aes_bindings(root, src_bytes, &go_alias_map)
    } else {
        Vec::new()
    };

    let lines: Vec<&str> = src.split('\n').collect();
    let mut findings = Vec::new();
    let mut seen: HashSet<(&'static str, usize)> = HashSet::new();
    let rules = compiled_rules();

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        for i in (0..node.child_count()).rev() {
            if let Some(ch) = node.child(i) {
                stack.push(ch);
            }
        }

        let scope = if is_import_kind(lang, node.kind()) {
            Scope::Import
        } else if is_call_kind(lang, node.kind()) {
            Scope::Call
        } else {
            continue;
        };

        let raw_text = node_text(node, src_bytes);
        let mut owned_text: Option<String> = None;
        let mut normalized = false;

        if scope == Scope::Call {
            match lang {
                Lang::Python => {
                    if let Some(canon) = python_canonical_call(
                        node,
                        src_bytes,
                        &py_mod_aliases,
                        &py_sym_aliases,
                        &py_str_bindings,
                    ) {
                        owned_text = Some(canon);
                        normalized = true;
                    }
                }
                Lang::Go => {
                    if let Some(canon) = go_canonical_call(node, src_bytes, &go_alias_map) {
                        owned_text = Some(canon);
                        normalized = true;
                    }
                }
                Lang::Java => {
                    let (t, n) = java_normalized_call_text(node, src_bytes, &java_str_bindings);
                    if n {
                        owned_text = Some(t);
                        normalized = true;
                    }
                }
                Lang::Cpp => {}
            }
        }

        let text: &str = owned_text.as_deref().unwrap_or(raw_text);

        for compiled in rules {
            let spec = &compiled.spec;
            if spec.lang != lang || spec.scope != scope {
                continue;
            }
            let caps = if scope == Scope::Call {
                compiled.regex.captures_iter(text).find(|c| {
                    let Some(m) = c.get(0) else { return false };
                    valid_call_match(
                        node,
                        lang,
                        spec.id,
                        &m,
                        src_bytes,
                        &java_gen_bindings,
                        normalized,
                    )
                })
            } else {
                compiled.regex.captures(raw_text)
            };
            let Some(caps) = caps else { continue };
            let Some(m) = caps.get(0) else { continue };

            let abs_pos = if normalized {
                node.start_byte()
            } else {
                node.start_byte() + m.start()
            };
            if !seen.insert((spec.id, abs_pos)) {
                continue;
            }

            let mut bits = caps
                .name("bits")
                .and_then(|g| g.as_str().parse::<u64>().ok())
                .or_else(|| {
                    extract_contextual_key_size(node, lang, spec.id, src_bytes, &go_aes_map)
                });

            let mut algorithm = spec.algorithm.to_string();
            let mut category = spec.category;
            let mut rule_id = spec.id;
            let mut severity = spec.severity;

            if spec.id == "java-keysize" {
                if let (Some(b), Some(min_bits)) = (bits, spec.min_safe_bits) {
                    if b >= min_bits {
                        let receiver = node
                            .child_by_field_name("object")
                            .map(|n| node_text(n, src_bytes))
                            .unwrap_or("");
                        let Some(gen_algo) =
                            lookup_scoped_binding(receiver, node, &java_gen_bindings)
                        else {
                            continue;
                        };
                        match gen_algo {
                            "RSA" => {
                                algorithm = "RSA".into();
                                category = "quantum-vulnerable";
                                severity = "medium";
                                rule_id = "java-keysize-inventory";
                            }
                            "DSA" => {
                                algorithm = "DSA".into();
                                category = "quantum-vulnerable";
                                severity = "medium";
                                rule_id = "java-keysize-inventory";
                            }
                            "DH" | "DiffieHellman" => {
                                algorithm = "DH".into();
                                category = "quantum-vulnerable";
                                severity = "medium";
                                rule_id = "java-keysize-inventory";
                            }
                            _ => continue,
                        }
                    }
                }
            } else if spec.category == WEAK {
                if let (Some(b), Some(min_bits)) = (bits, spec.min_safe_bits) {
                    if b >= min_bits {
                        continue;
                    }
                }
            }

            if let (Some(b), Some(min_bits)) = (bits, spec.min_safe_bits) {
                if b < min_bits {
                    severity = "high";
                }
            }

            if let Some(mlkem) = caps.name("mlkem") {
                if algorithm == "ML-KEM" {
                    algorithm = format!("ML-KEM-{}", mlkem.as_str());
                }
            }

            let library = if let Some(idx_str) = spec.library.strip_prefix('@') {
                let idx = idx_str.parse::<usize>().unwrap_or(1);
                caps.get(idx).map(|g| g.as_str()).unwrap_or("").to_string()
            } else {
                spec.library.to_string()
            };

            let line_no = src_bytes[..abs_pos.min(src_bytes.len())]
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
                + 1;
            let evidence = lines
                .get(line_no.saturating_sub(1))
                .map(|l| l.trim().chars().take(140).collect::<String>())
                .unwrap_or_default();

            // Normalize bits only if parsed cleanly
            if bits == Some(0) {
                bits = None;
            }

            findings.push(Finding {
                source: "static".into(),
                host: None,
                file: rel_path.to_string(),
                line: line_no,
                language: lang.as_str().into(),
                algorithm,
                key_size: bits,
                library,
                category: category.into(),
                severity: severity.into(),
                rule_id: rule_id.into(),
                evidence,
            });
        }
    }

    Ok((findings, has_parse_error))
}

pub fn scan_path_with_stats(root: &Path, limits: &ScanLimits) -> Result<ScanReport, String> {
    limits.validate()?;

    let mut skipped = Vec::new();
    let mut parse_errors = Vec::new();
    let mut findings = Vec::new();
    let mut scanned = 0usize;
    let mut visited_entries = 0usize;
    let mut total_bytes_read = 0u64;

    let finish = |scanned: usize,
                  visited_entries: usize,
                  total_bytes_read: u64,
                  mut findings: Vec<Finding>,
                  skipped: Vec<SkippedEntry>,
                  parse_errors: Vec<SkippedEntry>| {
        findings.sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
        let status = if !skipped.is_empty() || !parse_errors.is_empty() {
            "incomplete"
        } else {
            "complete"
        };
        let total_findings = findings.len();
        ScanReport {
            tool: TOOL_NAME.into(),
            version: VERSION.into(),
            scanned_files: scanned,
            total_findings,
            scan_status: status.into(),
            scan_completeness: ScanCompleteness {
                status: status.into(),
                scanned_files: scanned,
                visited_entries,
                skipped_files: skipped,
                parse_errors,
                total_bytes_read,
                max_file_bytes: limits.max_file_bytes,
                max_total_bytes: limits.max_total_bytes,
                max_visited_entries: limits.max_visited_entries,
                max_source_files: limits.max_source_files,
                max_depth: limits.max_depth,
            },
            findings,
        }
    };

    if is_reparse_point(root) {
        let name = root
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| root.display().to_string());
        skipped.push(SkippedEntry {
            file: name,
            reason: "symlink-not-followed".into(),
        });
        eprintln!("[warn] skipping {}: symlink-not-followed", root.display());
        return Ok(finish(
            scanned,
            visited_entries,
            total_bytes_read,
            findings,
            skipped,
            parse_errors,
        ));
    }

    let canon_root = match fs::canonicalize(root) {
        Ok(c) => c,
        Err(e) => {
            skipped.push(SkippedEntry {
                file: root.display().to_string(),
                reason: format!("unreadable: {e}"),
            });
            eprintln!("[warn] skipping {}: unreadable: {e}", root.display());
            return Ok(finish(
                scanned,
                visited_entries,
                total_bytes_read,
                findings,
                skipped,
                parse_errors,
            ));
        }
    };

    let scan_one = |fp: &Path,
                    rel: &str,
                    lang: Lang,
                    scanned: &mut usize,
                    total_bytes_read: &mut u64,
                    findings: &mut Vec<Finding>,
                    skipped: &mut Vec<SkippedEntry>,
                    parse_errors: &mut Vec<SkippedEntry>| {
        if *scanned >= limits.max_source_files {
            let reason = format!("exceeds-max-source-files ({})", limits.max_source_files);
            skipped.push(SkippedEntry {
                file: rel.into(),
                reason: reason.clone(),
            });
            eprintln!("[warn] skipping {rel}: {reason}");
            return;
        }
        let remaining = limits.max_total_bytes.saturating_sub(*total_bytes_read);
        if remaining == 0 {
            let reason = format!("exceeds-max-total-bytes ({})", limits.max_total_bytes);
            skipped.push(SkippedEntry {
                file: rel.into(),
                reason: reason.clone(),
            });
            eprintln!("[warn] skipping {rel}: {reason}");
            return;
        }
        let effective_limit = limits.max_file_bytes.min(remaining);
        let (maybe_src, skip_reason, consumed) =
            read_bounded_utf8(fp, effective_limit, Some(&canon_root));
        *total_bytes_read = total_bytes_read.saturating_add(consumed);
        if let Some(reason) = skip_reason {
            skipped.push(SkippedEntry {
                file: rel.into(),
                reason: reason.clone(),
            });
            eprintln!("[warn] skipping {rel}: {reason}");
            return;
        }
        let Some(src) = maybe_src else {
            skipped.push(SkippedEntry {
                file: rel.into(),
                reason: "unreadable: empty read result".into(),
            });
            eprintln!("[warn] skipping {rel}: unreadable: empty read result");
            return;
        };
        match scan_source_with_meta(&src, lang, rel) {
            Ok((file_findings, has_err)) => {
                if has_err {
                    parse_errors.push(SkippedEntry {
                        file: rel.into(),
                        reason: "syntax-error".into(),
                    });
                    eprintln!("[warn] partial parse (syntax error): {rel}");
                }
                findings.extend(file_findings);
                *scanned += 1;
            }
            Err(e) => {
                skipped.push(SkippedEntry {
                    file: rel.into(),
                    reason: format!("parse-failure: {e}"),
                });
                eprintln!("[warn] skipping {rel}: parse-failure: {e}");
            }
        }
    };

    if root.is_file() {
        visited_entries = 1;
        if let Some(ext) = root.extension().and_then(|e| e.to_str()) {
            if let Some(lang) = Lang::from_extension(ext) {
                let name = root
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                scan_one(
                    root,
                    &name,
                    lang,
                    &mut scanned,
                    &mut total_bytes_read,
                    &mut findings,
                    &mut skipped,
                    &mut parse_errors,
                );
            }
        }
        return Ok(finish(
            scanned,
            visited_entries,
            total_bytes_read,
            findings,
            skipped,
            parse_errors,
        ));
    }

    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut stop = false;
    while let Some((dir, depth)) = stack.pop() {
        if stop {
            break;
        }
        let entries = match sorted_dir_entries(&dir) {
            Ok(e) => e,
            Err(reason) => {
                let rel = to_posix_rel(root, &dir);
                skipped.push(SkippedEntry {
                    file: if rel.is_empty() {
                        root.display().to_string()
                    } else {
                        rel
                    },
                    reason: reason.clone(),
                });
                eprintln!(
                    "[warn] directory traversal error at {}: {reason}",
                    dir.display()
                );
                continue;
            }
        };

        let mut subdirs = Vec::new();
        for (name, path, is_dir) in entries {
            visited_entries += 1;
            let rel = to_posix_rel(root, &path);
            if visited_entries > limits.max_visited_entries {
                let reason = format!(
                    "exceeds-max-visited-entries ({})",
                    limits.max_visited_entries
                );
                skipped.push(SkippedEntry {
                    file: rel,
                    reason: reason.clone(),
                });
                eprintln!("[warn] stopping traversal: {reason}");
                stop = true;
                break;
            }

            if is_dir {
                if is_skip_dir(&name) {
                    continue;
                }
                if depth + 1 > limits.max_depth {
                    let reason = format!("exceeds-max-depth ({})", limits.max_depth);
                    skipped.push(SkippedEntry {
                        file: rel.clone(),
                        reason: reason.clone(),
                    });
                    eprintln!("[warn] skipping {rel}: {reason}");
                    continue;
                }
                if is_reparse_point(&path) {
                    skipped.push(SkippedEntry {
                        file: rel.clone(),
                        reason: "symlink-dir-not-followed".into(),
                    });
                    eprintln!("[warn] skipping {rel}: symlink-dir-not-followed");
                    continue;
                }
                if !is_within_root(&path, &canon_root) {
                    skipped.push(SkippedEntry {
                        file: rel.clone(),
                        reason: "outside-scan-root".into(),
                    });
                    eprintln!("[warn] skipping {rel}: outside-scan-root");
                    continue;
                }
                subdirs.push((path, depth + 1));
            } else {
                let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                    continue;
                };
                let Some(lang) = Lang::from_extension(ext) else {
                    continue;
                };
                if is_reparse_point(&path) {
                    skipped.push(SkippedEntry {
                        file: rel.clone(),
                        reason: "symlink-not-followed".into(),
                    });
                    eprintln!("[warn] skipping {rel}: symlink-not-followed");
                    continue;
                }
                if !is_within_root(&path, &canon_root) {
                    skipped.push(SkippedEntry {
                        file: rel.clone(),
                        reason: "outside-scan-root".into(),
                    });
                    eprintln!("[warn] skipping {rel}: outside-scan-root");
                    continue;
                }
                scan_one(
                    &path,
                    &rel,
                    lang,
                    &mut scanned,
                    &mut total_bytes_read,
                    &mut findings,
                    &mut skipped,
                    &mut parse_errors,
                );
            }
        }

        if !stop {
            for sub in subdirs.into_iter().rev() {
                stack.push(sub);
            }
        }
    }

    Ok(finish(
        scanned,
        visited_entries,
        total_bytes_read,
        findings,
        skipped,
        parse_errors,
    ))
}
