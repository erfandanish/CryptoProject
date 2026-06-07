import os
import time
import hashlib


# ─────────────────────────────────────────────
#  1. KEY GENERATION
# ─────────────────────────────────────────────
def generate_key(key_bytes: bytes) -> int:
    """
    Derive a 16-bit LFSR seed from arbitrary-length key material.
    Uses SHA-256 so that even weak keys produce well-distributed seeds.
    Returns a non-zero integer in range [1, 65535].
    """
    digest = hashlib.sha256(key_bytes).digest()
    seed = int.from_bytes(digest[:2], "big") & 0xFFFF
    # LFSR must never be seeded with zero (all-zero state → stuck)
    return seed if seed != 0 else 1


# ─────────────────────────────────────────────
#  2. KEYSTREAM GENERATION  (LFSR core)
# ─────────────────────────────────────────────

TAPS = (16, 14, 13, 11)   


def _lfsr_step(state: int) -> tuple[int, int]:
    """
    Advance the LFSR one clock cycle.
    Returns (new_state, output_bit).
    """
    # XOR the tap bits together to form the feedback bit
    feedback = 0
    for tap in TAPS:
        feedback ^= (state >> (16 - tap)) & 1

    # Shift left, insert feedback at LSB, mask to 16 bits
    new_state = ((state << 1) | feedback) & 0xFFFF
    output_bit = (state >> 15) & 1   
    return new_state, output_bit


def generate_keystream(seed: int, length_bytes: int) -> bytes:
    """
    Generate `length_bytes` bytes of pseudo-random keystream.
    8 LFSR clock cycles → 1 keystream byte.
    """
    state = seed
    keystream = bytearray()

    for _ in range(length_bytes):
        byte_val = 0
        for bit_pos in range(8):
            state, bit = _lfsr_step(state)
            byte_val = (byte_val << 1) | bit
        keystream.append(byte_val)

    return bytes(keystream)


# ─────────────────────────────────────────────
#  3. XOR ENCRYPTION / DECRYPTION
# ─────────────────────────────────────────────
def xor_encrypt(plaintext: bytes, keystream: bytes) -> bytes:
    """XOR each plaintext byte with the corresponding keystream byte."""
    return bytes(p ^ k for p, k in zip(plaintext, keystream))


# Decryption is identical to encryption (XOR is its own inverse)
xor_decrypt = xor_encrypt


# ─────────────────────────────────────────────
#  4. PUBLIC API
# ─────────────────────────────────────────────
def encrypt(plaintext: bytes, key: bytes) -> bytes:
    seed      = generate_key(key)
    keystream = generate_keystream(seed, len(plaintext))
    return xor_encrypt(plaintext, keystream)


def decrypt(ciphertext: bytes, key: bytes) -> bytes:
    seed      = generate_key(key)
    keystream = generate_keystream(seed, len(ciphertext))
    return xor_decrypt(ciphertext, keystream)


# ─────────────────────────────────────────────
#  5. DEMO 
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 55)
    print("  LFSR-Based Stream Cipher — Demo")
    print("=" * 55)

    key       = b"SecretKey2024"
    message   = b"Hello, Cryptography World! This is a secret message."

    print(f"\n[+] Plaintext  : {message.decode()}")
    print(f"[+] Key        : {key.decode()}")

    seed = generate_key(key)
    print(f"[+] LFSR Seed  : {seed} (16-bit)")

    ciphertext = encrypt(message, key)
    print(f"\n[+] Ciphertext (hex): {ciphertext.hex()}")

    recovered  = decrypt(ciphertext, key)
    print(f"[+] Decrypted  : {recovered.decode()}")

    print(f"\n[+] Integrity check: {'PASS ✓' if recovered == message else 'FAIL ✗'}")

    # Show first 16 keystream bytes
    ks = generate_keystream(seed, 16)
    print(f"\n[+] Keystream sample (first 16 bytes):")
    print(f"    {' '.join(f'{b:02X}' for b in ks)}")
    print("=" * 55)
