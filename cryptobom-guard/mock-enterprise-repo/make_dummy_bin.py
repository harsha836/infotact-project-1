"""Generates a dummy ELF binary containing AES S-box and RSA OID signatures."""

from pathlib import Path


def main() -> None:
    out_path = Path(__file__).resolve().parent / "legacy_crypto.bin"

    # Minimal ELF magic header + padding
    elf_header = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56

    # AES S-box prefix: 0x63 0x7c 0x77 0x7b 0xf2 0x6b 0x6f 0xc5
    aes_sbox_prefix = bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5])

    # DER-encoded RSA OID (1.2.840.113549.1.1.1): 2a 86 48 86 f7 0d 01 01 01
    rsa_der_oid = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])

    payload = (
        elf_header
        + b"\x90" * 32
        + aes_sbox_prefix
        + b"\x00" * 32
        + rsa_der_oid
        + b"\x00" * 32
    )
    out_path.write_bytes(payload)
    print(f"Generated {out_path} ({len(payload)} bytes)")


if __name__ == "__main__":
    main()

