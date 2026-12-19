# CryptoBOM-Guard

CryptoBOM-Guard is a source-code scanner that identifies cryptographic
libraries, algorithms, and weak configurations so they can be reviewed as part
of a software bill of materials (SBOM) workflow.

## Python AST scanner

The current scanner uses Tree-sitter to inspect Python, Java, Go, and C/C++
source files. It reports detected libraries and cryptographic patterns in a
JSON report, including the file, line, algorithm, severity, and rule that
matched. It is a static-analysis aid; review findings in the context of the
application before making changes.

### Set up

```sh
cd scanner-python
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Scan a project

```sh
python ts_scanner.py path/to/source --out findings.json
```

The scanner prints a summary to the terminal and writes the detailed findings
to `findings.json`. Omit `--out findings.json` to print the JSON report to the
terminal instead.

See [scanner-python/README.md](scanner-python/README.md) for supported rules,
sample inputs, and the scanner-specific test instructions.
