"""Python fallback for scanner-rust when Cargo/Rust is not installed."""

import json
import sys
from pathlib import Path

SOURCE_EXTS = {".py", ".java", ".go", ".c", ".cpp"}
BINARY_EXTS = {".bin", ".so", ".elf", ""}

SOURCE_RULES = [
    {
        "algorithm": "MD5",
        "patterns": ["MD5", "hashlib.md5", ".md5("],
        "quantum_vulnerable": False,
        "severity": "CRITICAL",
    },
    {
        "algorithm": "SHA-1",
        "patterns": ["SHA-1", "sha1", "hashlib.sha1"],
        "quantum_vulnerable": False,
        "severity": "HIGH",
    },
    {
        "algorithm": "DES",
        "patterns": ["DES/ECB", '"DES', "'DES", "DESede"],
        "quantum_vulnerable": False,
        "severity": "CRITICAL",
    },
    {
        "algorithm": "RSA-1024",
        "patterns": ["RSA-1024", "RSA.generate(1024)"],
        "quantum_vulnerable": True,
        "severity": "CRITICAL",
    },
    {
        "algorithm": "RSA-2048",
        "patterns": ["RSA-2048"],
        "quantum_vulnerable": True,
        "severity": "HIGH",
    },
    {
        "algorithm": "SECRET_KEY",
        "patterns": ["SECRET_KEY"],
        "quantum_vulnerable": False,
        "severity": "HIGH",
    },
]

AES_SBOX_PREFIX = bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5])
RSA_DER_OID = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])


def scan_directory(target_dir: Path) -> list[dict]:
    findings: list[dict] = []

    for path in sorted(target_dir.rglob("*")):
        if not path.is_file():
            continue

        rel_str = path.as_posix()
        if path.suffix in SOURCE_EXTS:
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for idx, line in enumerate(lines, start=1):
                for rule in SOURCE_RULES:
                    if any(pat in line for pat in rule["patterns"]):
                        findings.append(
                            {
                                "layer": "AST",
                                "algorithm": rule["algorithm"],
                                "file": rel_str,
                                "line": idx,
                                "evidence": line.strip(),
                                "quantum_vulnerable": rule["quantum_vulnerable"],
                                "severity": rule["severity"],
                            }
                        )
        elif path.suffix in BINARY_EXTS:
            try:
                data = path.read_bytes()
            except OSError:
                continue

            aes_offset = data.find(AES_SBOX_PREFIX)
            if aes_offset != -1:
                findings.append(
                    {
                        "layer": "BINARY",
                        "algorithm": "AES-SBOX",
                        "file": rel_str,
                        "line": 0,
                        "evidence": (
                            f"AES S-box signature (63 7c 77 7b f2 6b 6f c5) "
                            f"at offset 0x{aes_offset:x}"
                        ),
                        "quantum_vulnerable": False,
                        "severity": "MEDIUM",
                    }
                )

            rsa_offset = data.find(RSA_DER_OID)
            if rsa_offset != -1:
                findings.append(
                    {
                        "layer": "BINARY",
                        "algorithm": "RSA-OID",
                        "file": rel_str,
                        "line": 0,
                        "evidence": (
                            "DER-encoded RSA OID (1.2.840.113549.1.1.1) "
                            f"at offset 0x{rsa_offset:x}"
                        ),
                        "quantum_vulnerable": True,
                        "severity": "HIGH",
                    }
                )

    return findings


def main() -> None:
    scanner_dir = Path(__file__).resolve().parent
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else scanner_dir.parent / "mock-enterprise-repo"
    findings = scan_directory(target)
    out_file = scanner_dir / "static_findings.json"
    out_file.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    print(f"Scanned {target} -> {len(findings)} findings written to {out_file}")


if __name__ == "__main__":
    main()

