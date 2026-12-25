"""Legacy payment service with deliberate weak cryptographic primitives for CryptoBOM-Guard testing."""

import hashlib
from Crypto.PublicKey import RSA

SECRET_KEY = "sk_live_legacy_hardcoded_secret_key_9981"


def hash_transaction_legacy(tx_id: str) -> str:
    """Hash a transaction ID using weak MD5."""
    return hashlib.md5(tx_id.encode("utf-8")).hexdigest()


def sign_receipt_sha1(payload: bytes) -> str:
    """Generate a legacy SHA-1 digest for receipt verification."""
    return hashlib.sha1(payload).hexdigest()


def generate_weak_rsa_keypair():
    """Generate an insecure 1024-bit RSA keypair."""
    private_key = RSA.generate(1024)
    return private_key.export_key(), private_key.publickey().export_key()


if __name__ == "__main__":
    print("Legacy TX digest:", hash_transaction_legacy("TX-2026-0001"))

