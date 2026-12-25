use serde::Serialize;
use std::env;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Serialize)]
struct Finding {
    layer: String,
    algorithm: String,
    file: String,
    line: usize,
    evidence: String,
    quantum_vulnerable: bool,
    severity: String,
}

struct SourceRule {
    algorithm: &'static str,
    patterns: &'static [&'static str],
    quantum_vulnerable: bool,
    severity: &'static str,
}

const SOURCE_RULES: &[SourceRule] = &[
    SourceRule {
        algorithm: "MD5",
        patterns: &["MD5", "hashlib.md5", ".md5("],
        quantum_vulnerable: false,
        severity: "CRITICAL",
    },
    SourceRule {
        algorithm: "SHA-1",
        patterns: &["SHA-1", "sha1", "hashlib.sha1"],
        quantum_vulnerable: false,
        severity: "HIGH",
    },
    SourceRule {
        algorithm: "DES",
        patterns: &["DES/ECB", "\"DES", "'DES", "DESede"],
        quantum_vulnerable: false,
        severity: "CRITICAL",
    },
    SourceRule {
        algorithm: "RSA-1024",
        patterns: &["RSA-1024", "RSA.generate(1024)"],
        quantum_vulnerable: true,
        severity: "CRITICAL",
    },
    SourceRule {
        algorithm: "RSA-2048",
        patterns: &["RSA-2048"],
        quantum_vulnerable: true,
        severity: "HIGH",
    },
    SourceRule {
        algorithm: "SECRET_KEY",
        patterns: &["SECRET_KEY"],
        quantum_vulnerable: false,
        severity: "HIGH",
    },
];

const AES_SBOX_PREFIX: &[u8] = &[0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
const RSA_DER_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

fn is_source_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("py" | "java" | "go" | "c" | "cpp")
    )
}

fn is_binary_file(path: &Path) -> bool {
    match path.extension().and_then(|e| e.to_str()) {
        Some("bin" | "so" | "elf") => true,
        None => path.is_file(),
        _ => false,
    }
}

fn scan_source_file(path: &Path, findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let file_str = path.to_string_lossy().replace('\\', "/");

    for (idx, line) in content.lines().enumerate() {
        let line_num = idx + 1;
        for rule in SOURCE_RULES {
            if rule.patterns.iter().any(|pat| line.contains(pat)) {
                findings.push(Finding {
                    layer: "AST".to_string(),
                    algorithm: rule.algorithm.to_string(),
                    file: file_str.clone(),
                    line: line_num,
                    evidence: line.trim().to_string(),
                    quantum_vulnerable: rule.quantum_vulnerable,
                    severity: rule.severity.to_string(),
                });
            }
        }
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn scan_binary_file(path: &Path, findings: &mut Vec<Finding>) {
    let Ok(bytes) = fs::read(path) else {
        return;
    };
    let file_str = path.to_string_lossy().replace('\\', "/");

    if let Some(offset) = find_subsequence(&bytes, AES_SBOX_PREFIX) {
        findings.push(Finding {
            layer: "BINARY".to_string(),
            algorithm: "AES-SBOX".to_string(),
            file: file_str.clone(),
            line: 0,
            evidence: format!(
                "AES S-box signature (63 7c 77 7b f2 6b 6f c5) at offset 0x{:x}",
                offset
            ),
            quantum_vulnerable: false,
            severity: "MEDIUM".to_string(),
        });
    }

    if let Some(offset) = find_subsequence(&bytes, RSA_DER_OID) {
        findings.push(Finding {
            layer: "BINARY".to_string(),
            algorithm: "RSA-OID".to_string(),
            file: file_str,
            line: 0,
            evidence: format!(
                "DER-encoded RSA OID (1.2.840.113549.1.1.1) at offset 0x{:x}",
                offset
            ),
            quantum_vulnerable: true,
            severity: "HIGH".to_string(),
        });
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let target_dir = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("../mock-enterprise-repo");

    let mut findings: Vec<Finding> = Vec::new();

    for entry in WalkDir::new(target_dir).into_iter().filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if is_source_file(path) {
            scan_source_file(path, &mut findings);
        } else if is_binary_file(path) {
            scan_binary_file(path, &mut findings);
        }
    }

    let json = serde_json::to_string_pretty(&findings)
        .expect("Failed to serialize static findings");
    fs::write("static_findings.json", json).expect("Failed to write static_findings.json");
    println!(
        "Scanned {} -> {} findings written to static_findings.json",
        target_dir,
        findings.len()
    );
}

