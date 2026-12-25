# CryptoBOM-Guard Auto-Remediation Plan

## Executive Summary
- **Quantum Readiness Score:** `27/100`
- **Total Cryptographic Assets:** `15`
- **Quantum-Vulnerable Assets:** `7`
- **Critical Risk Findings:** `6`

## Prioritized Findings & Migration Actions

| Severity | Layer | Algorithm / Suite | Location | HNDL Score | Recommended Action |
|---|---|---|---|---|---|
| HIGH | AST | `RSA-2048` | `../mock-enterprise-repo/AuthService.java:10` | 8.0 / 10 | Plan PQC migration from RSA-2048 to ML-KEM-768 / ML-DSA-65 (NIST FIPS 203/204). |
| CRITICAL | AST | `DES` | `../mock-enterprise-repo/AuthService.java:13` | 8.0 / 10 | Replace DES/ECB with authenticated encryption AES-256-GCM or ChaCha20-Poly1305. |
| HIGH | AST | `RSA-2048` | `../mock-enterprise-repo/AuthService.java:20` | 8.0 / 10 | Plan PQC migration from RSA-2048 to ML-KEM-768 / ML-DSA-65 (NIST FIPS 203/204). |
| MEDIUM | BINARY | `AES-SBOX` | `../mock-enterprise-repo/legacy_crypto.bin:0` | 4.0 / 10 | Verify AES key size is >= 256-bit (AES-256-GCM) for Grover's algorithm margin. |
| HIGH | BINARY | `RSA-OID` | `../mock-enterprise-repo/legacy_crypto.bin:0` | 8.0 / 10 | Audit binary for classical RSA key usage and upgrade to hybrid PQC certificates. |
| HIGH | AST | `SECRET_KEY` | `../mock-enterprise-repo/payment_service.py:6` | 6.0 / 10 | Remove hardcoded SECRET_KEY; load from KMS/Vault or environment secrets. |
| CRITICAL | AST | `MD5` | `../mock-enterprise-repo/payment_service.py:10` | 8.0 / 10 | Replace MD5 with SHA-256 or SHA3-256 for integrity checks, or Argon2id for passwords. |
| CRITICAL | AST | `MD5` | `../mock-enterprise-repo/payment_service.py:11` | 8.0 / 10 | Replace MD5 with SHA-256 or SHA3-256 for integrity checks, or Argon2id for passwords. |
| HIGH | AST | `SHA-1` | `../mock-enterprise-repo/payment_service.py:14` | 6.0 / 10 | Migrate from SHA-1 to SHA-256 or SHA3-256 immediately. |
| HIGH | AST | `SHA-1` | `../mock-enterprise-repo/payment_service.py:15` | 6.0 / 10 | Migrate from SHA-1 to SHA-256 or SHA3-256 immediately. |
| HIGH | AST | `SHA-1` | `../mock-enterprise-repo/payment_service.py:16` | 6.0 / 10 | Migrate from SHA-1 to SHA-256 or SHA3-256 immediately. |
| CRITICAL | AST | `RSA-1024` | `../mock-enterprise-repo/payment_service.py:21` | 10.0 / 10 | Decommission RSA-1024 immediately; migrate to ML-KEM-768 / ML-DSA-65 (or RSA-3072+ transitional). |
| CRITICAL | NETWORK_TLS | `TLS_RSA_WITH_AES_128_CBC_SHA` | `10.24.8.14 -> 172.16.40.105:443:0` | 10.0 / 10 | Enforce TLS 1.3 with hybrid Post-Quantum key exchange (X25519+ML-KEM-768) and AEAD ciphers (TLS_AES_256_GCM_SHA384). |
| HIGH | NETWORK_TLS | `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` | `10.24.8.22 -> 172.16.40.210:443:0` | 8.0 / 10 | Enforce TLS 1.3 with hybrid Post-Quantum key exchange (X25519+ML-KEM-768) and AEAD ciphers (TLS_AES_256_GCM_SHA384). |
| CRITICAL | NETWORK_TLS | `TLS_RSA_WITH_AES_256_CBC_SHA` | `10.24.9.5 -> 172.16.40.88:443:0` | 10.0 / 10 | Enforce TLS 1.3 with hybrid Post-Quantum key exchange (X25519+ML-KEM-768) and AEAD ciphers (TLS_AES_256_GCM_SHA384). |

## Concrete Patch Diffs

### 1. Python Hashing & Key Generation (`payment_service.py`)
Upgrade legacy `MD5`/`SHA-1` hashes to `SHA-256`/`SHA3-256`, remove hardcoded secrets, and replace `RSA-1024` with PQC-ready or >=3072-bit keys:
```diff
--- a/mock-enterprise-repo/payment_service.py
+++ b/mock-enterprise-repo/payment_service.py
@@ -1,22 +1,24 @@
+import os
 import hashlib
-from Crypto.PublicKey import RSA
+from cryptography.hazmat.primitives.asymmetric import rsa
 
-SECRET_KEY = "sk_live_legacy_hardcoded_secret_key_9981"
+SECRET_KEY = os.environ["PAYMENT_SECRET_KEY"]
 
 def hash_transaction_legacy(tx_id: str) -> str:
-    return hashlib.md5(tx_id.encode("utf-8")).hexdigest()
+    return hashlib.sha256(tx_id.encode("utf-8")).hexdigest()
 
 def sign_receipt_sha1(payload: bytes) -> str:
-    return hashlib.sha1(payload).hexdigest()
+    return hashlib.sha3_256(payload).hexdigest()
 
 def generate_weak_rsa_keypair():
-    private_key = RSA.generate(1024)
+    # Transitional 3072-bit RSA while migrating to ML-KEM-768 / ML-DSA-65
+    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
```

### 2. Java Symmetric Cipher Upgrade (`AuthService.java`)
Replace `DES/ECB/PKCS5Padding` with `AES/GCM/NoPadding` (256-bit) and schedule PQC migration from `RSA-2048`:
```diff
--- a/mock-enterprise-repo/AuthService.java
+++ b/mock-enterprise-repo/AuthService.java
@@ -1,16 +1,20 @@
 import javax.crypto.Cipher;
+import javax.crypto.spec.GCMParameterSpec;
 import javax.crypto.SecretKey;
 
 public class AuthService {
-    private static final String TOKEN_SIGNING_ALG = "RSA-2048";
+    private static final String TOKEN_SIGNING_ALG = "ML-DSA-65";
 
-    public byte[] encryptLegacySession(byte[] sessionData, SecretKey key) throws Exception {
-        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
-        cipher.init(Cipher.ENCRYPT_MODE, key);
+    public byte[] encryptSession(byte[] sessionData, SecretKey key, byte[] iv12) throws Exception {
+        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
+        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv12));
         return cipher.doFinal(sessionData);
     }
 } 
```

### 3. Network TLS Post-Quantum Hybrid Upgrade (`nginx` / Envoy Ingress)
Eliminate `TLSv1.0`/`TLSv1.2` `TLS_RSA_WITH_AES_128_CBC_SHA` and enable TLS 1.3 with hybrid PQC key exchange `X25519+ML-KEM-768`:
```diff
--- a/infra/nginx-tls.conf
+++ b/infra/nginx-tls.conf
@@ -1,5 +1,6 @@
-ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
-ssl_ciphers TLS_RSA_WITH_AES_128_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
+ssl_protocols TLSv1.3;
+ssl_conf_command Groups X25519MLKEM768:X25519;
+ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
+ssl_prefer_server_ciphers on;
```
