import json
import os
import platform
import resource
import statistics
import sys
import time
from pathlib import Path

import cryptography
import oqs

import pact

CORE = 3
ROUNDS = 5
RUNS = 300
WARMUP = 30
CPU = Path(f"/sys/devices/system/cpu/cpu{CORE}/cpufreq")
THERMAL = Path("/sys/class/thermal/thermal_zone0/temp")


class ClockMeter(pact.ByteMeter):
    def __init__(self):
        super().__init__()
        self.marks = [time.perf_counter()]

    def send(self, direction, name, blob):
        self.marks.append(time.perf_counter())
        return super().send(direction, name, blob)


def summary(values):
    v = sorted(values)
    return {"n": len(v), "min": round(v[0], 4), "p10": round(v[len(v) // 10], 4),
            "median": round(statistics.median(v), 4), "p90": round(v[int(0.9 * len(v))], 4)}


def environment(tag):
    return {"after": tag, "mhz": int((CPU / "scaling_cur_freq").read_text()) // 1000,
            "temp_c": int(THERMAL.read_text()) / 1000, "load": os.getloadavg()[0]}


def main(out):
    os.sched_setaffinity(0, {CORE})
    mc = pact.make_mcontrol()
    seed = os.urandom(32)
    drone = pact.enrol_drone(mc, seed)
    spare = pact.make_mcontrol()
    kem = oqs.KeyEncapsulation(pact.KEM_ALG)
    pk = kem.generate_keypair()
    ct, _ = kem.encap_secret(pk)
    other = oqs.KeyEncapsulation(pact.KEM_ALG)
    sk, _ = pact.x25519_keypair()
    _, peer = pact.x25519_keypair()
    ops = {"boot_key_regeneration": lambda: pact.enrol_drone(spare, seed),
           "mlkem768_keygen": other.generate_keypair,
           "mlkem768_encaps": lambda: kem.encap_secret(pk),
           "mlkem768_decaps": lambda: kem.decap_secret(ct),
           "x25519_keygen": pact.x25519_keypair,
           "x25519_exchange": lambda: pact.x25519_shared(sk, peer)}
    names = ["handshake_total", "handshake_drone", "handshake_control", *ops]
    times = {k: [] for k in names}
    rounds = {k: [] for k in names}
    env = [environment("start")]
    ctr = 0
    for _ in range(ROUNDS):
        block = {k: [] for k in names}
        for _ in range(WARMUP + RUNS):
            ctr += 1
            meter = ClockMeter()
            ok = pact.handshake(drone, mc, meter, ctr)[3]
            end = time.perf_counter()
            assert ok
            t0, m1, m2, m3 = meter.marks
            block["handshake_total"].append(end - t0)
            block["handshake_drone"].append(m1 - t0 + m3 - m2)
            block["handshake_control"].append(m2 - m1 + end - m3)
        env.append(environment("handshake"))
        for name, op in ops.items():
            for _ in range(WARMUP + RUNS):
                start = time.perf_counter()
                op()
                block[name].append(time.perf_counter() - start)
            env.append(environment(name))
        for k in names:
            ms = [x * 1000 for x in block[k][WARMUP:]]
            times[k] += ms
            rounds[k].append(round(statistics.median(ms), 4))
    model = Path("/proc/device-tree/model")
    result = {"board": model.read_text().strip("\0") if model.exists() else platform.machine(),
              "python": platform.python_version(), "liboqs": oqs.oqs_version(),
              "cryptography": cryptography.__version__, "core": CORE,
              "governor": (CPU / "scaling_governor").read_text().strip(), "unit": "ms",
              "results": {k: summary(v) for k, v in times.items()}, "round_medians": rounds,
              "peak_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
              "environment": env}
    with open(out, "w") as f:
        json.dump(result, f, indent=1)
    for k in names:
        print(f"{k:24} {result['results'][k]}  {rounds[k]}")
    print("peak rss MB", result["peak_rss_mb"], "MHz", {e["mhz"] for e in env},
          "temp C", min(e["temp_c"] for e in env), max(e["temp_c"] for e in env),
          "load", max(e["load"] for e in env))


if __name__ == "__main__":
    main(sys.argv[1])
