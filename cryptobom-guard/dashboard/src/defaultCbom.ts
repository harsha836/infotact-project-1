import type { CycloneDXCBOM } from "./types";

export const DEFAULT_CBOM: CycloneDXCBOM = {
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  serialNumber: "urn:uuid:65dcdc26-5d3c-44df-a5db-f5a5a0777144",
  version: 1,
  metadata: {
    timestamp: "2026-12-22T13:48:16.146319+00:00",
    component: {
      name: "enterprise-crypto-target",
      version: "1.0.0",
    },
    properties: [
      { name: "cryptobom:quantum_readiness_score", value: "27" },
      { name: "cryptobom:retention_years", value: "10" },
      { name: "cryptobom:total_assets", value: "15" },
      { name: "cryptobom:quantum_vulnerable_count", value: "7" },
      { name: "cryptobom:critical_risk_count", value: "6" },
    ],
  },
  components: [
    {
      "bom-ref": "crypto-856d7c7cc2f7",
      type: "cryptographic-asset",
      name: "RSA-2048",
      version: "static",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "pke", nistQuantumSecurityLevel: 0 },
      },
      evidence: {
        occurrences: [
          {
            location: "../mock-enterprise-repo/AuthService.java",
            line: 10,
            additionalContext: 'private static final String TOKEN_SIGNING_ALG = "RSA-2048";',
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "AST" },
        { name: "cryptobom:severity", value: "HIGH" },
        { name: "cryptobom:quantum_vulnerable", value: "true" },
        { name: "cryptobom:hndl_risk_score", value: "8.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value: "Plan PQC migration from RSA-2048 to ML-KEM-768 / ML-DSA-65 (NIST FIPS 203/204).",
        },
      ],
    },
    {
      "bom-ref": "crypto-9f8fb7eb07b2",
      type: "cryptographic-asset",
      name: "DES",
      version: "static",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "block-cipher", nistQuantumSecurityLevel: 1 },
      },
      evidence: {
        occurrences: [
          {
            location: "../mock-enterprise-repo/AuthService.java",
            line: 13,
            additionalContext: 'Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");',
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "AST" },
        { name: "cryptobom:severity", value: "CRITICAL" },
        { name: "cryptobom:quantum_vulnerable", value: "false" },
        { name: "cryptobom:hndl_risk_score", value: "8.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value: "Replace DES/ECB with authenticated encryption AES-256-GCM or ChaCha20-Poly1305.",
        },
      ],
    },
    {
      "bom-ref": "crypto-7a968716d41b",
      type: "cryptographic-asset",
      name: "RSA-2048",
      version: "static",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "pke", nistQuantumSecurityLevel: 0 },
      },
      evidence: {
        occurrences: [
          {
            location: "../mock-enterprise-repo/AuthService.java",
            line: 20,
            additionalContext: "kpg.initialize(2048); // RSA-2048 baseline",
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "AST" },
        { name: "cryptobom:severity", value: "HIGH" },
        { name: "cryptobom:quantum_vulnerable", value: "true" },
        { name: "cryptobom:hndl_risk_score", value: "8.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value: "Plan PQC migration from RSA-2048 to ML-KEM-768 / ML-DSA-65 (NIST FIPS 203/204).",
        },
      ],
    },
    {
      "bom-ref": "crypto-4bbb93cd243b",
      type: "cryptographic-asset",
      name: "AES-SBOX",
      version: "static",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "block-cipher", nistQuantumSecurityLevel: 1 },
      },
      evidence: {
        occurrences: [
          {
            location: "../mock-enterprise-repo/legacy_crypto.bin",
            line: 0,
            additionalContext: "AES S-box signature (63 7c 77 7b f2 6b 6f c5) at offset 0x60",
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "BINARY" },
        { name: "cryptobom:severity", value: "MEDIUM" },
        { name: "cryptobom:quantum_vulnerable", value: "false" },
        { name: "cryptobom:hndl_risk_score", value: "4.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value: "Verify AES key size is >= 256-bit (AES-256-GCM) for Grover's algorithm margin.",
        },
      ],
    },
    {
      "bom-ref": "crypto-2f25acfca1fb",
      type: "cryptographic-asset",
      name: "RSA-OID",
      version: "static",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "pke", nistQuantumSecurityLevel: 0 },
      },
      evidence: {
        occurrences: [
          {
            location: "../mock-enterprise-repo/legacy_crypto.bin",
            line: 0,
            additionalContext: "DER-encoded RSA OID (1.2.840.113549.1.1.1) at offset 0x88",
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "BINARY" },
        { name: "cryptobom:severity", value: "HIGH" },
        { name: "cryptobom:quantum_vulnerable", value: "true" },
        { name: "cryptobom:hndl_risk_score", value: "8.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value: "Audit binary for classical RSA key usage and upgrade to hybrid PQC certificates.",
        },
      ],
    },
    {
      "bom-ref": "crypto-9c822c2e90bf",
      type: "cryptographic-asset",
      name: "SECRET_KEY",
      version: "static",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "other", nistQuantumSecurityLevel: 1 },
      },
      evidence: {
        occurrences: [
          {
            location: "../mock-enterprise-repo/payment_service.py",
            line: 6,
            additionalContext: 'SECRET_KEY = "sk_live_legacy_hardcoded_secret_key_9981"',
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "AST" },
        { name: "cryptobom:severity", value: "HIGH" },
        { name: "cryptobom:quantum_vulnerable", value: "false" },
        { name: "cryptobom:hndl_risk_score", value: "6.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value: "Remove hardcoded SECRET_KEY; load from KMS/Vault or environment secrets.",
        },
      ],
    },
    {
      "bom-ref": "crypto-6f6e5e054baf",
      type: "cryptographic-asset",
      name: "MD5",
      version: "static",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "hash", nistQuantumSecurityLevel: 1 },
      },
      evidence: {
        occurrences: [
          {
            location: "../mock-enterprise-repo/payment_service.py",
            line: 10,
            additionalContext: '"""Hash a transaction ID using weak MD5."""',
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "AST" },
        { name: "cryptobom:severity", value: "CRITICAL" },
        { name: "cryptobom:quantum_vulnerable", value: "false" },
        { name: "cryptobom:hndl_risk_score", value: "8.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value: "Replace MD5 with SHA-256 or SHA3-256 for integrity checks, or Argon2id for passwords.",
        },
      ],
    },
    {
      "bom-ref": "crypto-2ba6f8dce7ba",
      type: "cryptographic-asset",
      name: "MD5",
      version: "static",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "hash", nistQuantumSecurityLevel: 1 },
      },
      evidence: {
        occurrences: [
          {
            location: "../mock-enterprise-repo/payment_service.py",
            line: 11,
            additionalContext: 'return hashlib.md5(tx_id.encode("utf-8")).hexdigest()',
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "AST" },
        { name: "cryptobom:severity", value: "CRITICAL" },
        { name: "cryptobom:quantum_vulnerable", value: "false" },
        { name: "cryptobom:hndl_risk_score", value: "8.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value: "Replace MD5 with SHA-256 or SHA3-256 for integrity checks, or Argon2id for passwords.",
        },
      ],
    },
    {
      "bom-ref": "crypto-b3112887dee4",
      type: "cryptographic-asset",
      name: "SHA-1",
      version: "static",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "hash", nistQuantumSecurityLevel: 1 },
      },
      evidence: {
        occurrences: [
          {
            location: "../mock-enterprise-repo/payment_service.py",
            line: 14,
            additionalContext: "def sign_receipt_sha1(payload: bytes) -> str:",
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "AST" },
        { name: "cryptobom:severity", value: "HIGH" },
        { name: "cryptobom:quantum_vulnerable", value: "false" },
        { name: "cryptobom:hndl_risk_score", value: "6.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value: "Migrate from SHA-1 to SHA-256 or SHA3-256 immediately.",
        },
      ],
    },
    {
      "bom-ref": "crypto-515af5436232",
      type: "cryptographic-asset",
      name: "SHA-1",
      version: "static",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "hash", nistQuantumSecurityLevel: 1 },
      },
      evidence: {
        occurrences: [
          {
            location: "../mock-enterprise-repo/payment_service.py",
            line: 15,
            additionalContext: '"""Generate a legacy SHA-1 digest for receipt verification."""',
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "AST" },
        { name: "cryptobom:severity", value: "HIGH" },
        { name: "cryptobom:quantum_vulnerable", value: "false" },
        { name: "cryptobom:hndl_risk_score", value: "6.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value: "Migrate from SHA-1 to SHA-256 or SHA3-256 immediately.",
        },
      ],
    },
    {
      "bom-ref": "crypto-632cad942ad0",
      type: "cryptographic-asset",
      name: "SHA-1",
      version: "static",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "hash", nistQuantumSecurityLevel: 1 },
      },
      evidence: {
        occurrences: [
          {
            location: "../mock-enterprise-repo/payment_service.py",
            line: 16,
            additionalContext: "return hashlib.sha1(payload).hexdigest()",
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "AST" },
        { name: "cryptobom:severity", value: "HIGH" },
        { name: "cryptobom:quantum_vulnerable", value: "false" },
        { name: "cryptobom:hndl_risk_score", value: "6.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value: "Migrate from SHA-1 to SHA-256 or SHA3-256 immediately.",
        },
      ],
    },
    {
      "bom-ref": "crypto-38465a9f8a7a",
      type: "cryptographic-asset",
      name: "RSA-1024",
      version: "static",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "pke", nistQuantumSecurityLevel: 0 },
      },
      evidence: {
        occurrences: [
          {
            location: "../mock-enterprise-repo/payment_service.py",
            line: 21,
            additionalContext: "private_key = RSA.generate(1024)",
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "AST" },
        { name: "cryptobom:severity", value: "CRITICAL" },
        { name: "cryptobom:quantum_vulnerable", value: "true" },
        { name: "cryptobom:hndl_risk_score", value: "10.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value: "Decommission RSA-1024 immediately; migrate to ML-KEM-768 / ML-DSA-65 (or RSA-3072+ transitional).",
        },
      ],
    },
    {
      "bom-ref": "crypto-a1a864197cc5",
      type: "cryptographic-asset",
      name: "TLS_RSA_WITH_AES_128_CBC_SHA",
      version: "TLSv1.2",
      cryptoProperties: {
        assetType: "protocol",
        algorithmProperties: { primitive: "pke", nistQuantumSecurityLevel: 0 },
      },
      evidence: {
        occurrences: [
          {
            location: "10.24.8.14 -> 172.16.40.105:443",
            line: 0,
            additionalContext: "Observed TLSv1.2 ServerHello negotiating TLS_RSA_WITH_AES_128_CBC_SHA",
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "NETWORK_TLS" },
        { name: "cryptobom:severity", value: "CRITICAL" },
        { name: "cryptobom:quantum_vulnerable", value: "true" },
        { name: "cryptobom:hndl_risk_score", value: "10.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value:
            "Enforce TLS 1.3 with hybrid Post-Quantum key exchange (X25519+ML-KEM-768) and AEAD ciphers (TLS_AES_256_GCM_SHA384).",
        },
      ],
    },
    {
      "bom-ref": "crypto-a2c59b0000c9",
      type: "cryptographic-asset",
      name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
      version: "TLSv1.2",
      cryptoProperties: {
        assetType: "protocol",
        algorithmProperties: { primitive: "pke", nistQuantumSecurityLevel: 0 },
      },
      evidence: {
        occurrences: [
          {
            location: "10.24.8.22 -> 172.16.40.210:443",
            line: 0,
            additionalContext:
              "Observed TLSv1.2 ServerHello negotiating TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "NETWORK_TLS" },
        { name: "cryptobom:severity", value: "HIGH" },
        { name: "cryptobom:quantum_vulnerable", value: "true" },
        { name: "cryptobom:hndl_risk_score", value: "8.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value:
            "Enforce TLS 1.3 with hybrid Post-Quantum key exchange (X25519+ML-KEM-768) and AEAD ciphers (TLS_AES_256_GCM_SHA384).",
        },
      ],
    },
    {
      "bom-ref": "crypto-a5292720f893",
      type: "cryptographic-asset",
      name: "TLS_RSA_WITH_AES_256_CBC_SHA",
      version: "TLSv1.0",
      cryptoProperties: {
        assetType: "protocol",
        algorithmProperties: { primitive: "pke", nistQuantumSecurityLevel: 0 },
      },
      evidence: {
        occurrences: [
          {
            location: "10.24.9.5 -> 172.16.40.88:443",
            line: 0,
            additionalContext: "Observed TLSv1.0 ServerHello negotiating TLS_RSA_WITH_AES_256_CBC_SHA",
          },
        ],
      },
      properties: [
        { name: "cryptobom:layer", value: "NETWORK_TLS" },
        { name: "cryptobom:severity", value: "CRITICAL" },
        { name: "cryptobom:quantum_vulnerable", value: "true" },
        { name: "cryptobom:hndl_risk_score", value: "10.0" },
        { name: "cryptobom:retention_years", value: "10" },
        {
          name: "cryptobom:remediation",
          value:
            "Enforce TLS 1.3 with hybrid Post-Quantum key exchange (X25519+ML-KEM-768) and AEAD ciphers (TLS_AES_256_GCM_SHA384).",
        },
      ],
    },
  ],
};

