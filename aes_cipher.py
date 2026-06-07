import os
import time
import hashlib
from Crypto.Cipher import AES as _AES
from Crypto.Util.Padding import pad, unpad


# ─────────────────────────────────────────────
#  CONSTANTS
# ─────────────────────────────────────────────
BLOCK_SIZE = 16   # AES 128-bit blocks
KEY_SIZE   = 32   # 256-bit key (AES-256)  

# AES S-Box
AES_SBOX = [
    0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76,
    0xCA,0x82,0xC9,0x7D,0xFA,0x59,0x47,0xF0,0xAD,0xD4,0xA2,0xAF,0x9C,0xA4,0x72,0xC0,
    0xB7,0xFD,0x93,0x26,0x36,0x3F,0xF7,0xCC,0x34,0xA5,0xE5,0xF1,0x71,0xD8,0x31,0x15,
    0x04,0xC7,0x23,0xC3,0x18,0x96,0x05,0x9A,0x07,0x12,0x80,0xE2,0xEB,0x27,0xB2,0x75,
    0x09,0x83,0x2C,0x1A,0x1B,0x6E,0x5A,0xA0,0x52,0x3B,0xD6,0xB3,0x29,0xE3,0x2F,0x84,
    0x53,0xD1,0x00,0xED,0x20,0xFC,0xB1,0x5B,0x6A,0xCB,0xBE,0x39,0x4A,0x4C,0x58,0xCF,
    0xD0,0xEF,0xAA,0xFB,0x43,0x4D,0x33,0x85,0x45,0xF9,0x02,0x7F,0x50,0x3C,0x9F,0xA8,
    0x51,0xA3,0x40,0x8F,0x92,0x9D,0x38,0xF5,0xBC,0xB6,0xDA,0x21,0x10,0xFF,0xF3,0xD2,
    0xCD,0x0C,0x13,0xEC,0x5F,0x97,0x44,0x17,0xC4,0xA7,0x7E,0x3D,0x64,0x5D,0x19,0x73,
    0x60,0x81,0x4F,0xDC,0x22,0x2A,0x90,0x88,0x46,0xEE,0xB8,0x14,0xDE,0x5E,0x0B,0xDB,
    0xE0,0x32,0x3A,0x0A,0x49,0x06,0x24,0x5C,0xC2,0xD3,0xAC,0x62,0x91,0x95,0xE4,0x79,
    0xE7,0xC8,0x37,0x6D,0x8D,0xD5,0x4E,0xA9,0x6C,0x56,0xF4,0xEA,0x65,0x7A,0xAE,0x08,
    0xBA,0x78,0x25,0x2E,0x1C,0xA6,0xB4,0xC6,0xE8,0xDD,0x74,0x1F,0x4B,0xBD,0x8B,0x8A,
    0x70,0x3E,0xB5,0x66,0x48,0x03,0xF6,0x0E,0x61,0x35,0x57,0xB9,0x86,0xC1,0x1D,0x9E,
    0xE1,0xF8,0x98,0x11,0x69,0xD9,0x8E,0x94,0x9B,0x1E,0x87,0xE9,0xCE,0x55,0x28,0xDF,
    0x8C,0xA1,0x89,0x0D,0xBF,0xE6,0x42,0x68,0x41,0x99,0x2D,0x0F,0xB0,0x54,0xBB,0x16,
]

# Round constants for key schedule
RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36,
        0x6C,0xD8,0xAB,0x4D,0x9A,0x2F,0x5E,0xBC,0x63,0xC6]


# ─────────────────────────────────────────────
#  KEY GENERATION
# ─────────────────────────────────────────────
def generate_key(passphrase: str, key_size: int = KEY_SIZE) -> bytes:
    """
    Derive a cryptographic key from a passphrase using SHA-256/SHA-512.
    For AES-256 we need 32 bytes; for AES-128 we need 16 bytes.
    In production: use PBKDF2 or Argon2 with a salt.
    """
    if key_size == 32:
        return hashlib.sha256(passphrase.encode()).digest()       # 256-bit
    elif key_size == 24:
        return hashlib.sha512(passphrase.encode()).digest()[:24]  # 192-bit
    else:
        return hashlib.md5(passphrase.encode()).digest()          # 128-bit


# ─────────────────────────────────────────────
#  KEY SCHEDULE (AES-128 demo)
# ─────────────────────────────────────────────
def _rot_word(word: bytes) -> bytes:
    """Left-rotate a 4-byte word by 1 byte: [a,b,c,d] → [b,c,d,a]"""
    return word[1:] + word[:1]


def _sub_word(word: bytes) -> bytes:
    """Apply AES S-box to each byte of a 4-byte word."""
    return bytes(AES_SBOX[b] for b in word)


def aes128_key_schedule(key: bytes) -> list[bytes]:
    """
    Expand a 16-byte AES-128 key into 11 round keys (176 bytes total).
    Returns list of 11 × 16-byte round keys.

    Algorithm:
      W[i] = W[i-4] XOR SubWord(RotWord(W[i-1])) XOR Rcon[i/Nk]
                         (only when i % Nk == 0)
      W[i] = W[i-4] XOR W[i-1]    (otherwise)
    where Nk = 4 (number of 32-bit words in key for AES-128)
    """
    assert len(key) == 16, "AES-128 requires a 16-byte key"
    Nk = 4    # key length in 32-bit words
    Nr = 10   # number of rounds

    # Initial 4 words from key
    W = [key[4*i:4*i+4] for i in range(Nk)]

    for i in range(Nk, 4 * (Nr + 1)):
        temp = W[i - 1]
        if i % Nk == 0:
            temp = bytes(a ^ b for a, b in zip(
                _sub_word(_rot_word(temp)),
                bytes([RCON[i // Nk - 1], 0, 0, 0])
            ))
        W.append(bytes(a ^ b for a, b in zip(W[i - Nk], temp)))

    # Group into 11 round keys of 16 bytes each
    round_keys = []
    for r in range(Nr + 1):
        rk = b"".join(W[4*r : 4*r+4])
        round_keys.append(rk)
    return round_keys


# ─────────────────────────────────────────────
#  AES CBC ENCRYPT / DECRYPT  
# ─────────────────────────────────────────────
def encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    AES-CBC encryption.
    - Generates a random 16-byte IV
    - Applies PKCS#7 padding to plaintext
    - Returns IV + ciphertext (IV prepended for decryption use)
    """
    iv = os.urandom(BLOCK_SIZE)                          # random IV
    cipher = _AES.new(key, _AES.MODE_CBC, iv)
    padded = pad(plaintext, BLOCK_SIZE)                  # PKCS#7
    ciphertext = cipher.encrypt(padded)
    return iv + ciphertext                               # prepend IV


def decrypt(data: bytes, key: bytes) -> bytes:
    """
    AES-CBC decryption.
    - Extracts IV from first 16 bytes
    - Decrypts and strips PKCS#7 padding
    """
    iv         = data[:BLOCK_SIZE]
    ciphertext = data[BLOCK_SIZE:]
    cipher     = _AES.new(key, _AES.MODE_CBC, iv)
    padded_pt  = cipher.decrypt(ciphertext)
    return unpad(padded_pt, BLOCK_SIZE)


# ─────────────────────────────────────────────
#  DEMO
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 60)
    print("  AES-256-CBC Implementation — Demo")
    print("=" * 60)

    passphrase = "MySecurePassphrase2024"
    key        = generate_key(passphrase, key_size=32)
    message    = b"Confidential: Project Alpha - launch on Friday at 0600hrs"

    print(f"\n[+] Passphrase : {passphrase}")
    print(f"[+] AES-256 Key: {key.hex()}")
    print(f"[+] Plaintext  : {message.decode()}")

    ciphertext = encrypt(message, key)
    print(f"\n[+] IV (first 16 bytes) : {ciphertext[:16].hex()}")
    print(f"[+] Ciphertext (full)   : {ciphertext.hex()}")

    recovered = decrypt(ciphertext, key)
    print(f"\n[+] Decrypted  : {recovered.decode()}")
    print(f"[+] Integrity  : {'PASS ✓' if recovered == message else 'FAIL ✗'}")

    # AES-128 Key Schedule walkthrough
    print("\n[+] AES-128 Key Schedule Demo:")
    demo_key = b"ExampleKey123456"   # 16 bytes
    rk = aes128_key_schedule(demo_key)
    for i, k in enumerate(rk):
        print(f"    Round Key {i:2d}: {k.hex()}")

    # Avalanche effect
    print("\n[+] Avalanche Effect Test (AES-256-CBC):")
    key2  = generate_key("MySecurePassphrase2024", 32)
    b1    = b"AAAAAAAAAAAAAAAA"   # 16 bytes
    b2    = b"BAAAAAAAAAAAAAAA"   # 1-bit diff
    c1    = encrypt(b1, key2)
    c2    = encrypt(b2, key2)
    # Compare ciphertext blocks (skip IV since random)
    ct1   = c1[16:]
    ct2   = c2[16:]
    diff  = bin(int.from_bytes(ct1, 'big') ^ int.from_bytes(ct2, 'big')).count('1')
    total = len(ct1) * 8
    print(f"    1-bit input diff → {diff}/{total} output bits differ ({diff/total*100:.1f}%)")
    print("=" * 60)
