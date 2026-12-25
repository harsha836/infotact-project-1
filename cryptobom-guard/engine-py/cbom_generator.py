"""CycloneDX 1.6 CBOM Generator & HNDL Quantum Risk Scorer (stdlib only)."""

from __future__ import annotations

import argparse
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

BASE_SEVERITY = {
    "CRITICAL": 7.5,
    "HIGH": 5.5,
    "MEDIUM": 3.5,
    "LOW": 1.5,
}

REMEDIATION_MAP = {
    "MD5": "Replace MD5 with SHA-256 or SHA3-256 for integrity checks, or Argon2id for passwords.",
    "SHA-1": "Migrate from SHA-1 to SHA-256 or SHA3-256 immediately.",
    "DES": "Replace DES/ECB with authenticated encryption AES-256-GCM or ChaCha20-Poly1305.",
    "RSA-1024": "Decommission RSA-1024 immediately; migrate to ML-KEM-768 / ML-DSA-65 (or RSA-3072+ transitional).",
    "RSA-2048": "Plan PQC migration from RSA-2048 to ML-KEM-768 / ML-DSA-65 (NIST FIPS 203/204).",
    "RSA-OID": "Audit binary for classical RSA key usage and upgrade to hybrid PQC certificates.",
    "AES-SBOX": "Verify AES key size is >= 256-bit (AES-256-GCM) for Grover's algorithm margin.",
    "SECRET_KEY": "Remove hardcoded SECRET_KEY; load from KMS/Vault or environment secrets.",
}


def compute_hndl_score(severity: str, quantum_vulnerable: bool, retention_years: int) -> float:
    base = BASE_SEVERITY.get(severity.upper(), 3.5)
    if quantum_vulnerable:
        retention_bonus = min(2.5, (retention_years / 10.0) * 2.5)
    else:
        retention_bonus = min(1.0, (retention_years / 10.0) * 0.5)
    return round(min(10.0, max(0.0, base + retention_bonus)), 1)


def infer_primitive(algorithm: str, layer: str) -> str:
    alg = algorithm.upper()
    if alg in {"MD5", "SHA-1"}:
        return "hash"
    if alg in {"DES", "AES-SBOX"}:
        return "block-cipher"
    if "RSA" in alg:
        return "pke"
    if layer == "NETWORK_TLS":
        return "key-agree"
    return "other"


def infer_remediation(algorithm: str, layer: str) -> str:
    if algorithm in REMEDIATION_MAP:
        return REMEDIATION_MAP[algorithm]
    if layer == "NETWORK_TLS":
        return (
            "Enforce TLS 1.3 with hybrid Post-Quantum key exchange (X25519+ML-KEM-768) "
            "and AEAD ciphers (TLS_AES_256_GCM_SHA384)."
        )
    return "Upgrade to NIST-approved post-quantum or 256-bit classical primitives."


def load_json_list(path: Path) -> list[dict]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, list) else []


def build_component(item: dict, retention_years: int) -> dict:
    layer = item.get("layer", "AST")
    severity = item.get("severity", "MEDIUM").upper()
    quantum_vulnerable = bool(item.get("quantum_vulnerable", False))
    hndl_score = compute_hndl_score(severity, quantum_vulnerable, retention_years)

    if layer == "NETWORK_TLS":
        algorithm = item.get("cipher_suite", "UNKNOWN_CIPHER")
        protocol = item.get("protocol", "TLS")
        location = f"{item.get('src_ip', '0.0.0.0')} -> {item.get('dst_ip', '0.0.0.0')}:{item.get('dst_port', 443)}"
        line = 0
        evidence_ctx = f"Observed {protocol} ServerHello negotiating {algorithm}"
        asset_type = "protocol"
    else:
        algorithm = item.get("algorithm", "UNKNOWN")
        protocol = "static"
        location = item.get("file", "unknown")
        line = int(item.get("line", 0))
        evidence_ctx = item.get("evidence", "")
        asset_type = "algorithm"

    remediation = infer_remediation(algorithm, layer)
    primitive = infer_primitive(algorithm, layer)

    component = {
        "bom-ref": f"crypto-{uuid.uuid4().hex[:12]}",
        "type": "cryptographic-asset",
        "name": algorithm,
        "version": protocol,
        "cryptoProperties": {
            "assetType": asset_type,
            "algorithmProperties": {
                "primitive": primitive,
                "nistQuantumSecurityLevel": 0 if quantum_vulnerable else 1,
            },
        },
        "evidence": {
            "occurrences": [
                {
                    "location": location,
                    "line": line,
                    "additionalContext": evidence_ctx,
                }
            ]
        },
        "properties": [
            {"name": "cryptobom:layer", "value": layer},
            {"name": "cryptobom:severity", "value": severity},
            {"name": "cryptobom:quantum_vulnerable", "value": str(quantum_vulnerable).lower()},
            {"name": "cryptobom:hndl_risk_score", "value": str(hndl_score)},
            {"name": "cryptobom:retention_years", "value": str(retention_years)},
            {"name": "cryptobom:remediation", "value": remediation},
        ],
    }
    return component


def compute_readiness_score(components: list[dict]) -> int:
    if not components:
        return 100
    scores = []
    qv_count = 0
    crit_count = 0
    for comp in components:
        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        scores.append(float(props.get("cryptobom:hndl_risk_score", "0")))
        if props.get("cryptobom:quantum_vulnerable") == "true":
            qv_count += 1
        if props.get("cryptobom:severity") == "CRITICAL":
            crit_count += 1

    avg_hndl = sum(scores) / len(scores)
    qv_ratio = qv_count / len(components)
    crit_penalty = min(20.0, crit_count * 3.0)
    raw = 100.0 - (avg_hndl * 6.0) - (qv_ratio * 20.0) - crit_penalty
    return max(0, min(100, round(raw)))


def generate_cbom(
    static_path: Path,
    tls_path: Path,
    fallback_tls_path: Path,
    out_path: Path,
    retention_years: int = 10,
) -> dict:
    static_findings = load_json_list(static_path)
    if tls_path.exists():
        tls_findings = load_json_list(tls_path)
    else:
        tls_findings = load_json_list(fallback_tls_path)

    all_findings = static_findings + tls_findings
    components = [build_component(item, retention_years) for item in all_findings]

    readiness_score = compute_readiness_score(components)
    qv_count = sum(
        1
        for c in components
        if any(
            p["name"] == "cryptobom:quantum_vulnerable" and p["value"] == "true"
            for p in c.get("properties", [])
        )
    )
    crit_count = sum(
        1
        for c in components
        if any(
            p["name"] == "cryptobom:severity" and p["value"] == "CRITICAL"
            for p in c.get("properties", [])
        )
    )

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "CryptoBOM-Guard",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": "enterprise-crypto-target",
                "version": "1.0.0",
            },
            "properties": [
                {"name": "cryptobom:quantum_readiness_score", "value": str(readiness_score)},
                {"name": "cryptobom:retention_years", "value": str(retention_years)},
                {"name": "cryptobom:total_assets", "value": str(len(components))},
                {"name": "cryptobom:quantum_vulnerable_count", "value": str(qv_count)},
                {"name": "cryptobom:critical_risk_count", "value": str(crit_count)},
            ],
        },
        "components": components,
    }

    out_path.write_text(json.dumps(cbom, indent=2), encoding="utf-8")
    print(
        f"Generated CycloneDX 1.6 CBOM at {out_path} | "
        f"Assets: {len(components)} | Readiness: {readiness_score}/100 | "
        f"Quantum-Vulnerable: {qv_count} | Critical: {crit_count}"
    )
    return cbom


def main() -> None:
    engine_dir = Path(__file__).resolve().parent
    root_dir = engine_dir.parent

    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.6 CBOM")
    parser.add_argument(
        "--static",
        type=Path,
        default=root_dir / "scanner-rust" / "static_findings.json",
    )
    parser.add_argument(
        "--tls",
        type=Path,
        default=root_dir / "tls-sniffer-go" / "tls_findings.json",
    )
    parser.add_argument(
        "--fallback-tls",
        type=Path,
        default=root_dir / "tls-sniffer-go" / "sample_tls_findings.json",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=engine_dir / "cbom_cyclonedx.json",
    )
    parser.add_argument("--retention-years", type=int, default=10)
    args = parser.parse_args()

    generate_cbom(
        static_path=args.static,
        tls_path=args.tls,
        fallback_tls_path=args.fallback_tls,
        out_path=args.out,
        retention_years=args.retention_years,
    )


if __name__ == "__main__":
    main()

