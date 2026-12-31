import json
import statistics
import sys
import time

import pact

WARMUP = 10
RUNS = 300


def main():
    mc = pact.make_mcontrol()
    drone = pact.enrol_drone(mc)
    times = []
    for ctr in range(1, WARMUP + RUNS + 1):
        start = time.perf_counter()
        pact.handshake(drone, mc, pact.ByteMeter(), ctr)
        times.append((time.perf_counter() - start) * 1000)
    times = sorted(times[WARMUP:])
    result = {
        "runs": RUNS,
        "p10_ms": round(times[RUNS // 10], 3),
        "median_ms": round(statistics.median(times), 3),
        "min_ms": round(times[0], 3),
    }
    print(json.dumps(result, indent=2))
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w") as f:
            json.dump(result, f, indent=2)


if __name__ == "__main__":
    main()
