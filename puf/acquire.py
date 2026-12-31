import argparse
import json
import sys
import time

try:
    import serial
except ImportError:
    serial = None


def read_once(ser, cmd, nbytes, settle):
    ser.reset_input_buffer()
    if cmd:
        ser.write(cmd)
    time.sleep(settle)
    data = ser.read(nbytes)
    return data


def collect(args):
    if serial is None:
        sys.exit("pyserial is required: pip install pyserial")
    cmd = bytes.fromhex(args.cmd) if args.cmd else b""
    samples = []
    with serial.Serial(args.port, args.baud, timeout=args.timeout) as ser:
        for i in range(args.reads):
            d = read_once(ser, cmd, args.bytes, args.settle)
            if d:
                samples.append(d.hex())
            else:
                print(f"  read {i}: nothing came back")
    if not samples:
        sys.exit("No data received. Check the port, the baud rate and the command byte.")

    lengths = sorted({len(s) // 2 for s in samples})
    distinct = sorted(set(samples))
    print(f"reads returning data : {len(samples)}/{args.reads}")
    print(f"byte lengths seen    : {lengths}")
    print(f"distinct values      : {len(distinct)}")

    common = max(set(samples), key=samples.count)
    ref = bytes.fromhex(common)
    nbits = len(ref) * 8
    flips = [0] * nbits
    usable = [s for s in samples if len(s) == len(common)]
    for s in usable:
        b = bytes.fromhex(s)
        for i in range(nbits):
            if ((b[i // 8] >> (7 - i % 8)) & 1) != ((ref[i // 8] >> (7 - i % 8)) & 1):
                flips[i] += 1
    unstable = sum(1 for f in flips if f)
    total_flips = sum(flips)
    ber = total_flips / (len(usable) * nbits) if usable else 0.0
    ones = sum(bin(x).count("1") for x in ref)

    print(f"most common value    : {common}")
    print(f"uniformity of that   : {ones}/{nbits} = {ones/nbits:.3f}")
    print(f"unstable bit positions: {unstable} of {nbits}")
    print(f"within-session BER   : {ber:.4f}")

    verdict = []
    if len(distinct) == 1:
        verdict.append("Every read was identical. Either a very stable PUF or a "
                       "fixed value. A power cycle comparison is needed to tell "
                       "them apart.")
    elif ber > 0.2:
        verdict.append("The value changes a lot between reads. This does not look "
                       "like a usable PUF response as read here.")
    else:
        verdict.append("Mostly stable with some flipping bits, which is what a "
                       "real PUF looks like.")
    for v in verdict:
        print("\n" + v)

    out = {"port": args.port, "baud": args.baud, "cmd": args.cmd,
           "reads": args.reads, "samples": samples,
           "distinct": len(distinct), "most_common": common,
           "within_session_ber": ber, "unstable_bits": unstable,
           "nbits": nbits, "verdict": verdict}
    with open(args.out, "w") as f:
        json.dump(out, f, indent=2)
    print(f"\nWrote {args.out}")


def compare(paths):
    data = []
    for p in paths:
        with open(p) as f:
            data.append(json.load(f))
    a, b = data[0], data[1]
    if a["nbits"] != b["nbits"]:
        sys.exit("The two probes have different response lengths.")
    ra, rb = bytes.fromhex(a["most_common"]), bytes.fromhex(b["most_common"])
    n = a["nbits"]
    diff = sum(1 for i in range(n)
               if ((ra[i // 8] >> (7 - i % 8)) & 1) != ((rb[i // 8] >> (7 - i % 8)) & 1))
    print(f"response A : {a['most_common']}")
    print(f"response B : {b['most_common']}")
    print(f"differing bits across the power cycle: {diff} of {n} "
          f"({diff/n:.3f})")
    if diff == 0:
        print("\nIdentical across a power cycle. Consistent with a stable PUF, "
              "but also with a hardcoded constant. Only a second board can "
              "separate those two.")
    elif diff / n < 0.15:
        print("\nMostly reproducible with a few flips, which is what a real PUF "
              "does. The flip rate is the reliability figure we care about.")
    else:
        print("\nToo much change across a power cycle for a usable identity.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port")
    ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--cmd", default="EB", help="hex command byte to request a response")
    ap.add_argument("--bytes", type=int, default=16, help="bytes to read per request")
    ap.add_argument("--reads", type=int, default=30)
    ap.add_argument("--settle", type=float, default=0.2)
    ap.add_argument("--timeout", type=float, default=1.0)
    ap.add_argument("--out", default="probe.json")
    ap.add_argument("--compare", nargs=2, help="two probe JSON files to compare")
    args = ap.parse_args()

    if args.compare:
        compare(args.compare)
    elif args.port:
        collect(args)
    else:
        ap.error("give --port to collect, or --compare with two files")


if __name__ == "__main__":
    main()
