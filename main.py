import sys
import os

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(__file__))

# ─────────────────────────────────────────────
# IMPORT CIPHERS
# ─────────────────────────────────────────────
from lfsr_cipher import encrypt as lfsr_enc, decrypt as lfsr_dec
from aes_cipher import encrypt as aes_enc, decrypt as aes_dec

# ─────────────────────────────────────────────
# IMPORT BENCHMARK SYSTEM
# ─────────────────────────────────────────────
from benchmark import run_all, print_table, save, plot


# ─────────────────────────────────────────────
# PART A1 — STREAM CIPHER DEMO (LFSR)
# ─────────────────────────────────────────────
def demo_stream():
    print("\n╔══════════════════════════════════════════════╗")
    print("║      PART A1: LFSR Stream Cipher Demo        ║")
    print("╚══════════════════════════════════════════════╝")

    key = b"CryptoKey2024"
    msg = b"Confidential: Project Alpha - launch on Friday"

    print(f"  Plaintext  : {msg.decode(errors='ignore')}")

    ct = lfsr_enc(msg, key)
    print(f"  Ciphertext : {ct.hex()}")

    pt = lfsr_dec(ct, key)
    print(f"  Recovered  : {pt.decode(errors='ignore')}")

    print(f"  Match      : {'✓ PASS' if pt == msg else '✗ FAIL'}")


# ─────────────────────────────────────────────
# PART A2 — BLOCK CIPHER DEMO (AES)
# ─────────────────────────────────────────────
def demo_block():
    print("\n╔══════════════════════════════════════════════╗")
    print("║        PART A2: AES Block Cipher Demo        ║")
    print("╚══════════════════════════════════════════════╝")

    from aes_cipher import generate_key

    key = generate_key("MySecurePassphrase2024", key_size=32)
    msg = b"Top secret financial data for Q4 2024."

    print(f"  Plaintext  : {msg.decode(errors='ignore')}")

    ct = aes_enc(msg, key)
    print(f"  Ciphertext : {ct.hex()}")

    pt = aes_dec(ct, key)
    print(f"  Recovered  : {pt.decode(errors='ignore')}")

    print(f"  Match      : {'✓ PASS' if pt == msg else '✗ FAIL'}")


# ─────────────────────────────────────────────
# PART B — PERFORMANCE BENCHMARK
# ─────────────────────────────────────────────
def demo_performance():
    print("\n╔══════════════════════════════════════════════╗")
    print("║        PART B1: Performance Benchmark        ║")
    print("╚══════════════════════════════════════════════╝")

    results = run_all()
    print_table(results)
    save(results)
    plot(results)


# ─────────────────────────────────────────────
# MAIN EXECUTION FLOW
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("   CRYPTOGRAPHY SYSTEM — MAIN CONTROLLER")
    print("=" * 60)

    demo_stream()
    demo_block()
    demo_performance()

    print("\n[✓] All tests complete.")
    print("[✓] Check 'results/' folder for graphs and data.")
    print("=" * 60)
