# CryptoBOM-Guard: Automated Cryptographic Inventory & Crypto-Agility Engine

**CryptoBOM-Guard** is an end-to-end cryptographic discovery, Post-Quantum Cryptography (PQC) risk-scoring, CI/CD policy enforcement, and auto-remediation platform. It produces a **CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)** across source code, compiled binaries, and live/captured network TLS traffic.

---

## Problem Statement: "Harvest Now, Decrypt Later" (HNDL) & PQC Readiness

Adversaries are already capturing encrypted traffic and long-lived sensitive data today with the intent to decrypt it once cryptographically relevant quantum computers (CRQCs) arrive—a threat model known as **Harvest Now, Decrypt Later (HNDL)**.

Classical asymmetric primitives (`RSA-1024`, `RSA-2048`, `ECDHE`, `DSA`) are broken by Shor's algorithm, while legacy symmetric/hash algorithms (`MD5`, `SHA-1`, `DES`) are already classically broken. Organizations need automated visibility across all layers of their stack to measure **Quantum Readiness** and execute an agile migration to NIST-standardized Post-Quantum Cryptography (`ML-KEM-768`, `ML-DSA-65`).

---

## Architecture

```text
+-----------------------------------------------------------------------------+
|                        CryptoBOM-Guard Pipeline                             |
+-----------------------------------------------------------------------------+
|                                                                             |
|  +---------------------------+      +------------------------------------+  |
|  |   scanner-rust/           |      |   tls-sniffer-go/                  |  |
|  |   AST/Source & Binary     |      |   Passive TLS Fingerprinter        |  |
|  |   - .py .java .go .c .cpp |      |   - gopacket + BPF (tcp port 443)  |  |
|  |   - .bin .so .elf S-box   |      |   - ServerHello cipher extraction  |  |
|  +-------------+-------------+      +-----------------+------------------+  |
|                |                                      |                     |
|                v                                      v                     |
|      static_findings.json               tls_findings.json / sample_*.json   |
|                |                                      |                     |
|                +------------------+-------------------+                     |
|                                   |                                         |
|                                   v                                         |
|  +-----------------------------------------------------------------------+  |
|  |   engine-py/ (Python stdlib)                                          |  |
|  |   - cbom_generator.py  --> cbom_cyclonedx.json (CycloneDX 1.6 + HNDL) |  |
|  |   - policy_gate.py     --> CI/CD [PASS] / [FAIL] exit code            |  |
|  |   - remediation_bot.py --> remediation_plan.md (patches & PQC diffs)  |  |
|  +-----------------------------------+-----------------------------------+  |
|                                      |                                      |
|                                      v                                      |
|  +-----------------------------------------------------------------------+  |
|  |   dashboard/ (React + Vite + TypeScript + Tailwind CSS)               |  |
|  |   - Quantum Readiness KPIs                                            |  |
|  |   - Interactive SVG Dependency Graph                                  |  |
|  |   - Filterable Findings Table & JSON Upload                           |  |
|  +-----------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------+
```

---

## Setup & Run Commands (Windows / Linux)

### 1. Generate Mock Enterprise Binary
```bash
python mock-enterprise-repo/make_dummy_bin.py
```

### 2. Run Multi-Layer Static & Binary Scanner
With Rust/Cargo installed:
```bash
cd scanner-rust
cargo run -- ../mock-enterprise-repo
```
Without Rust/Cargo (Python fallback):
```bash
cd scanner-rust
python fallback_scanner.py ../mock-enterprise-repo
```
Produces `scanner-rust/static_findings.json`.

### 3. Passive TLS Fingerprinter (Go)
Offline `.pcap` or live interface capture (falls back to `tls-sniffer-go/sample_tls_findings.json` when no capture is present):
```bash
cd tls-sniffer-go
go run main.go -pcap capture.pcap -out tls_findings.json
```

### 4. Generate CycloneDX 1.6 CBOM, Run Policy Gate & Auto-Remediation
```bash
cd engine-py
python cbom_generator.py
python remediation_bot.py
python policy_gate.py
```

### 5. Launch Crypto-Agility Dashboard
```bash
cd dashboard
npm install
npm run dev
```
Open the local Vite URL in your browser. You can inspect the built-in CBOM dataset immediately or upload a freshly generated `engine-py/cbom_cyclonedx.json`.

---

## Expected Outputs

- **`engine-py/cbom_cyclonedx.json`**: Strict CycloneDX `1.6` CBOM JSON containing all normalized `cryptographic-asset` components, per-asset HNDL risk scores (`0–10` with a 10-year retention multiplier), and overall `cryptobom:quantum_readiness_score` (`27/100` on the mock enterprise repo across `15` assets, `7` quantum-vulnerable, `6` critical).
- **`engine-py/policy_gate.py`**: Exits with code `1` (`[FAIL]`) when any banned primitive (`MD5`, `SHA-1`, `sha1`, `DES`, `RSA-1024`) is present, blocking insecure builds in CI/CD; exits `0` (`[PASS]`) once remediated.
- **`engine-py/remediation_plan.md`**: Markdown remediation report with prioritized findings table and concrete patch diffs upgrading hashes to `SHA-256`/`SHA3-256`, symmetric ciphers to `AES-256-GCM`, and TLS ingress to hybrid PQC (`X25519+ML-KEM-768`).

