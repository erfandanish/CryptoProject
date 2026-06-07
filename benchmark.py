import os
import time
import json

from lfsr_cipher import encrypt as lfsr_encrypt, decrypt as lfsr_decrypt
from aes_cipher import encrypt as aes_encrypt, decrypt as aes_decrypt


# ─────────────────────────────────────────────
# TEST CONFIG
# ─────────────────────────────────────────────
TEST_SIZES = {
    "1 KB": 1 * 1024,
    "100 KB": 100 * 1024,
    "1 MB": 1 * 1024 * 1024,
}

KEY_LFSR = b"StreamKey2024"
from aes_cipher import generate_key

KEY_AES = generate_key("MySecurePassphrase2024", key_size=32)


# ─────────────────────────────────────────────
# DATA GENERATION
# ─────────────────────────────────────────────
def generate_test_data(size: int) -> bytes:
    pattern = bytes(range(256)) * (size // 256 + 1)
    return pattern[:size]


# ─────────────────────────────────────────────
# BENCHMARK CORE
# ─────────────────────────────────────────────
WARMUP = 1
RUNS = 3


def benchmark(name, enc_fn, dec_fn, key, data):
    # Warm-up
    for _ in range(WARMUP):
        ct = enc_fn(data, key)
        dec_fn(ct, key)

    enc_times = []
    dec_times = []

    correct = True

    for _ in range(RUNS):
        start = time.perf_counter()
        ct = enc_fn(data, key)
        enc_times.append(time.perf_counter() - start)

        start = time.perf_counter()
        pt = dec_fn(ct, key)
        dec_times.append(time.perf_counter() - start)

        if pt != data:
            correct = False

    avg_enc = sum(enc_times) / RUNS
    avg_dec = sum(dec_times) / RUNS

    size_mb = len(data) / (1024 * 1024)

    return {
        "algorithm": name,
        "size_bytes": len(data),
        "enc_time": avg_enc,
        "dec_time": avg_dec,
        "enc_throughput": size_mb / avg_enc,
        "dec_throughput": size_mb / avg_dec,
        "correct": correct
    }


# ─────────────────────────────────────────────
# RUN ALL TESTS
# ─────────────────────────────────────────────
def run_all():
    results = []

    print("\n" + "=" * 60)
    print("  SYMMETRIC CIPHER BENCHMARK")
    print("=" * 60)

    for label, size in TEST_SIZES.items():
        data = generate_test_data(size)

        print(f"\n[ File Size: {label} ]")

        # LFSR
        r1 = benchmark(
            "LFSR Stream Cipher",
            lfsr_encrypt,
            lfsr_decrypt,
            KEY_LFSR,
            data
        )
        r1["file"] = label
        results.append(r1)

        # AES
        r2 = benchmark(
            "AES Block Cipher",
            aes_encrypt,
            aes_decrypt,
            KEY_AES,
            data
        )
        r2["file"] = label
        results.append(r2)

        print(f"  LFSR | enc: {r1['enc_time']*1000:.3f} ms | dec: {r1['dec_time']*1000:.3f} ms")
        print(f"  AES  | enc: {r2['enc_time']*1000:.3f} ms | dec: {r2['dec_time']*1000:.3f} ms")

    return results


# ─────────────────────────────────────────────
# PRINT TABLE
# ─────────────────────────────────────────────
def print_table(results):
    print("\n" + "=" * 85)
    print(f"{'Algorithm':<20}{'File':<10}{'Enc(ms)':>10}{'Dec(ms)':>10}{'Enc MB/s':>12}{'Dec MB/s':>12}")
    print("-" * 85)

    for r in results:
        print(f"{r['algorithm']:<20}{r['file']:<10}"
              f"{r['enc_time']*1000:>10.3f}{r['dec_time']*1000:>10.3f}"
              f"{r['enc_throughput']:>12.2f}{r['dec_throughput']:>12.2f}")

    print("=" * 85)


# ─────────────────────────────────────────────
# SAVE RESULTS
# ─────────────────────────────────────────────
def save(results):
    os.makedirs("results", exist_ok=True)
    with open("results/data.json", "w") as f:
        json.dump(results, f, indent=2)
    print("\n[+] Saved → results/data.json")


# ─────────────────────────────────────────────
# PLOTS
# ─────────────────────────────────────────────
def plot(results):
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        print("[!] matplotlib not installed")
        return

    os.makedirs("results", exist_ok=True)

    labels = ["1 KB", "100 KB", "1 MB"]

    def get(algo, key):
        return [r[key] * 1000 if "time" in key else r[key]
                for r in results if r["algorithm"] == algo]

    # ─────────────────────────────
    # GRAPH 1: ENCRYPTION TIME
    # ─────────────────────────────
    plt.figure()

    plt.plot(labels, get("LFSR Stream Cipher", "enc_time"), marker="o", label="LFSR Encrypt")
    plt.plot(labels, get("AES Block Cipher", "enc_time"), marker="o", label="AES Encrypt")

    plt.title("Encryption Time Comparison")
    plt.ylabel("Time (ms)")
    plt.grid()
    plt.legend()
    plt.savefig("results/encryption_time.png")
    plt.close()

    # ─────────────────────────────
    # GRAPH 2: DECRYPTION TIME
    # ─────────────────────────────
    plt.figure()

    plt.plot(labels, get("LFSR Stream Cipher", "dec_time"), marker="o", label="LFSR Decrypt")
    plt.plot(labels, get("AES Block Cipher", "dec_time"), marker="o", label="AES Decrypt")

    plt.title("Decryption Time Comparison")
    plt.ylabel("Time (ms)")
    plt.grid()
    plt.legend()
    plt.savefig("results/decryption_time.png")
    plt.close()

    # ─────────────────────────────
    # GRAPH 3: THROUGHPUT
    # ─────────────────────────────
    plt.figure()

    plt.plot(labels, get("LFSR Stream Cipher", "enc_throughput"), marker="o", label="LFSR Throughput")
    plt.plot(labels, get("AES Block Cipher", "enc_throughput"), marker="o", label="AES Throughput")

    plt.title("Throughput Comparison")
    plt.ylabel("MB/s")
    plt.grid()
    plt.legend()
    plt.savefig("results/throughput.png")
    plt.close()

    print("[+] Graphs saved → results/")


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
if __name__ == "__main__":
    results = run_all()
    print_table(results)
    save(results)
    plot(results)
