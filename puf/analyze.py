import argparse
import json
import math
from pathlib import Path

BCH_255 = [(1, 247), (2, 239), (3, 231), (4, 223), (5, 215), (6, 207),
           (7, 199), (8, 191), (9, 187), (10, 179), (11, 171), (12, 163),
           (13, 155), (14, 147), (15, 139), (18, 131), (19, 123), (21, 115),
           (22, 107), (23, 99), (25, 91), (26, 87), (27, 79), (29, 71),
           (30, 63), (31, 55), (42, 47), (43, 45), (45, 37), (47, 29),
           (55, 21), (59, 13), (63, 9)]
REPETITIONS = (1, 3, 5, 7)
KEY_BITS = 256
SLACK_BITS = 64
FAILURE_TARGET = 1e-6
WIDTH = 96
DATA = Path(__file__).resolve().parent / "data"


def load_session(path):
    with open(path) as f:
        samples = json.load(f)["samples"]
    frames = [bytes.fromhex(s) for s in samples]
    valid = [f for f in frames if any(f)]
    return ["".join(f"{x:08b}" for x in f[1:13]) for f in valid], len(frames)


def load_all(folder=DATA):
    paths = sorted(Path(folder).glob("session_*.json"))
    loaded = [load_session(p) for p in paths]
    return [reads for reads, _ in loaded], [n for _, n in loaded]


def majority(reads):
    return "".join("1" if sum(r[i] == "1" for r in reads) * 2 > len(reads) else "0"
                   for i in range(len(reads[0])))


def log_binom_cdf(k, n, p):
    terms = [math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
             + i * math.log(p) + (n - i) * math.log1p(-p) for i in range(k + 1)]
    m = max(terms)
    return m + math.log(sum(math.exp(t - m) for t in terms))


def upper_bound(k, n, conf=0.95):
    target = math.log(1 - conf)
    lo, hi = k / n, 1.0
    for _ in range(100):
        mid = (lo + hi) / 2
        if mid < 1 and log_binom_cdf(k, n, mid) > target:
            lo = mid
        else:
            hi = mid
    return hi


def error_rate(sessions, positions):
    ref = majority(sessions[0])
    later = [r for s in sessions[1:] for r in s]
    errors = sum(r[i] != ref[i] for r in later for i in positions)
    total = len(later) * len(positions)
    return errors / total, upper_bound(errors, total)


def block_failure(p, t, n=255):
    return max(0.0, 1 - sum(math.comb(n, i) * p**i * (1 - p)**(n - i) for i in range(t + 1)))


def repeated(p, r):
    return sum(math.comb(r, i) * p**i * (1 - p)**(r - i) for i in range(r // 2 + 1, r + 1))


def size_extractor(ber, rho):
    best = None
    for r in REPETITIONS:
        for t, k in BCH_255:
            helper = (r - 1) * 255 + 255 - k
            residual = 255 * r * rho - helper
            if residual <= 0:
                continue
            blocks = math.ceil((KEY_BITS + 2 * SLACK_BITS) / residual)
            failure = 1 - (1 - block_failure(repeated(ber, r), t))**blocks
            raw = blocks * 255 * r
            if failure <= FAILURE_TARGET and (best is None or raw < best["raw_bits"]):
                best = {"code": (f"R{r}+" if r > 1 else "") + f"BCH(255,{k},{t}) x{blocks}",
                        "raw_bits": raw, "helper_bits": blocks * helper,
                        "failure": failure}
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=DATA)
    ap.add_argument("--out", default="puf_results.json")
    args = ap.parse_args()

    sessions, returned = load_all(args.data)
    ref = majority(sessions[0])
    everything = [r for s in sessions for r in s]
    never_flipped = sum(len({r[i] for r in everything}) == 1 for i in range(WIDTH))
    mask = [i for i in range(WIDTH) if all(r[i] == ref[i] for r in sessions[0])]
    raw, raw_up = error_rate(sessions, range(WIDTH))
    masked, masked_up = error_rate(sessions, mask)

    behaviour = {
        "responses_returned": sum(returned),
        "responses_valid": len(everything),
        "raw_width_bits": WIDTH,
        "bits_never_flipped": never_flipped,
        "uniformity": round(ref.count("1") / WIDTH, 4),
        "error_rate_raw": round(raw, 6),
        "error_rate_raw_upper_95": round(raw_up, 6),
        "error_rate_masked": round(masked, 6),
        "error_rate_masked_upper_95": round(masked_up, 6),
        "usable_width_after_masking": len(mask),
        "masked_positions": [i for i in range(WIDTH) if i not in mask],
    }
    sizing = []
    for name, ber in (("masked bound", masked_up), ("raw bound", raw_up),
                      ("5%", 0.05), ("10%", 0.10)):
        for rho in (0.75, 0.9):
            sizing.append({"error_rate": name, "rho": rho,
                           "design": size_extractor(ber, rho)})

    with open(args.out, "w") as f:
        json.dump({"behaviour": behaviour, "sizing": sizing}, f, indent=2)
    for key, value in behaviour.items():
        print(f"{key:28} {value}")
    print()
    for row in sizing:
        d = row["design"]
        text = (f"{d['code']:26} raw {d['raw_bits']:6}  helper {d['helper_bits']:6}"
                if d else "no code meets the target")
        print(f"{row['error_rate']:13} rho {row['rho']:<5} {text}")
    print(f"\nwrote {args.out}")


if __name__ == "__main__":
    main()
