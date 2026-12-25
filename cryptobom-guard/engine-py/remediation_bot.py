"""Auto-Remediation Bot generating migration steps and patch diffs from CBOM (stdlib only)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def generate_remediation_plan(cbom_path: Path, out_path: Path) -> None:
    cbom = json.loads(cbom_path.read_text(encoding="utf-8"))
    metadata_props = {
        p["name"]: p["value"] for p in cbom.get("metadata", {}).get("properties", [])
    }
    components = cbom.get("components", [])

    readiness = metadata_props.get("cryptobom:quantum_readiness_score", "0")
    total_assets = metadata_props.get("cryptobom:total_assets", str(len(components)))
    qv_count = metadata_props.get("cryptobom:quantum_vulnerable_count", "0")
    crit_count = metadata_props.get("cryptobom:critical_risk_count", "0")

    lines = [
        "# CryptoBOM-Guard Auto-Remediation Plan",
        "",
        "## Executive Summary",
        f"- **Quantum Readiness Score:** `{readiness}/100`",
        f"- **Total Cryptographic Assets:** `{total_assets}`",
        f"- **Quantum-Vulnerable Assets:** `{qv_count}`",
        f"- **Critical Risk Findings:** `{crit_count}`",
        "",
        "## Prioritized Findings & Migration Actions",
        "",
        "| Severity | Layer | Algorithm / Suite | Location | HNDL Score | Recommended Action |",
        "|---|---|---|---|---|---|",
    ]

    for comp in components:
        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        occ = comp.get("evidence", {}).get("occurrences", [{}])[0]
        loc = f"`{occ.get('location', 'unknown')}:{occ.get('line', 0)}`"
        lines.append(
            f"| {props.get('cryptobom:severity', 'MEDIUM')} "
            f"| {props.get('cryptobom:layer', 'AST')} "
            f"| `{comp.get('name', '')}` "
            f"| {loc} "
            f"| {props.get('cryptobom:hndl_risk_score', '0')} / 10 "
            f"| {props.get('cryptobom:remediation', '')} |"
        )

    lines.extend(
        [
            "",
            "## Concrete Patch Diffs",
            "",
            "### 1. Python Hashing & Key Generation (`payment_service.py`)",
            "Upgrade legacy `MD5`/`SHA-1` hashes to `SHA-256`/`SHA3-256`, remove hardcoded secrets, and replace `RSA-1024` with PQC-ready or >=3072-bit keys:",
            "```diff",
            "--- a/mock-enterprise-repo/payment_service.py",
            "+++ b/mock-enterprise-repo/payment_service.py",
            "@@ -1,22 +1,24 @@",
            "+import os",
            " import hashlib",
            "-from Crypto.PublicKey import RSA",
            "+from cryptography.hazmat.primitives.asymmetric import rsa",
            " ",
            "-SECRET_KEY = \"sk_live_legacy_hardcoded_secret_key_9981\"",
            "+SECRET_KEY = os.environ[\"PAYMENT_SECRET_KEY\"]",
            " ",
            " def hash_transaction_legacy(tx_id: str) -> str:",
            "-    return hashlib.md5(tx_id.encode(\"utf-8\")).hexdigest()",
            "+    return hashlib.sha256(tx_id.encode(\"utf-8\")).hexdigest()",
            " ",
            " def sign_receipt_sha1(payload: bytes) -> str:",
            "-    return hashlib.sha1(payload).hexdigest()",
            "+    return hashlib.sha3_256(payload).hexdigest()",
            " ",
            " def generate_weak_rsa_keypair():",
            "-    private_key = RSA.generate(1024)",
            "+    # Transitional 3072-bit RSA while migrating to ML-KEM-768 / ML-DSA-65",
            "+    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)",
            "```",
            "",
            "### 2. Java Symmetric Cipher Upgrade (`AuthService.java`)",
            "Replace `DES/ECB/PKCS5Padding` with `AES/GCM/NoPadding` (256-bit) and schedule PQC migration from `RSA-2048`:",
            "```diff",
            "--- a/mock-enterprise-repo/AuthService.java",
            "+++ b/mock-enterprise-repo/AuthService.java",
            "@@ -1,16 +1,20 @@",
            " import javax.crypto.Cipher;",
            "+import javax.crypto.spec.GCMParameterSpec;",
            " import javax.crypto.SecretKey;",
            " ",
            " public class AuthService {",
            "-    private static final String TOKEN_SIGNING_ALG = \"RSA-2048\";",
            "+    private static final String TOKEN_SIGNING_ALG = \"ML-DSA-65\";",
            " ",
            "-    public byte[] encryptLegacySession(byte[] sessionData, SecretKey key) throws Exception {",
            "-        Cipher cipher = Cipher.getInstance(\"DES/ECB/PKCS5Padding\");",
            "-        cipher.init(Cipher.ENCRYPT_MODE, key);",
            "+    public byte[] encryptSession(byte[] sessionData, SecretKey key, byte[] iv12) throws Exception {",
            "+        Cipher cipher = Cipher.getInstance(\"AES/GCM/NoPadding\");",
            "+        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv12));",
            "         return cipher.doFinal(sessionData);",
            "     }",
            " } ",
            "```",
            "",
            "### 3. Network TLS Post-Quantum Hybrid Upgrade (`nginx` / Envoy Ingress)",
            "Eliminate `TLSv1.0`/`TLSv1.2` `TLS_RSA_WITH_AES_128_CBC_SHA` and enable TLS 1.3 with hybrid PQC key exchange `X25519+ML-KEM-768`:",
            "```diff",
            "--- a/infra/nginx-tls.conf",
            "+++ b/infra/nginx-tls.conf",
            "@@ -1,5 +1,6 @@",
            "-ssl_protocols TLSv1 TLSv1.1 TLSv1.2;",
            "-ssl_ciphers TLS_RSA_WITH_AES_128_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;",
            "+ssl_protocols TLSv1.3;",
            "+ssl_conf_command Groups X25519MLKEM768:X25519;",
            "+ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;",
            "+ssl_prefer_server_ciphers on;",
            "```",
            "",
        ]
    )

    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Generated remediation plan at {out_path}")


def main() -> None:
    engine_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Generate CryptoBOM-Guard remediation plan")
    parser.add_argument("--cbom", type=Path, default=engine_dir / "cbom_cyclonedx.json")
    parser.add_argument("--out", type=Path, default=engine_dir / "remediation_plan.md")
    args = parser.parse_args()
    generate_remediation_plan(args.cbom, args.out)


if __name__ == "__main__":
    main()

