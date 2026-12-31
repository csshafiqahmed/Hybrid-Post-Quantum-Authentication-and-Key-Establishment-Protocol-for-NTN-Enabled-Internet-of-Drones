import os
import sys

import pact


def check(name, cond):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")
    return cond


def main() -> int:
    ok_all = True

    mc = pact.make_mcontrol()
    seed = os.urandom(32)
    d1 = pact.enrol_drone(mc, seed)
    mc2 = pact.make_mcontrol()
    d2 = pact.enrol_drone(mc2, seed)
    print("Identity")
    ok_all &= check("same PUF seed -> same ML-KEM identity key",
                    d1.pk_pq == d2.pk_pq and d1.kem_sk == d2.kem_sk)
    ok_all &= check("same PUF seed -> same X25519 identity key", d1.pk_cl == d2.pk_cl)
    ok_all &= check("same PUF seed -> same id_D", d1.id_D == d2.id_D)

    print("Handshake (1-RTT hybrid)")
    meter = pact.ByteMeter()
    sk_d2m, sk_m2d, _, ok = pact.handshake(d1, mc, meter, ctr_D=1)
    ok_all &= check("both sides derive identical directional keys", ok)
    ok_all &= check("SK_d2m != SK_m2d (directional separation)", sk_d2m != sk_m2d)
    ok_all &= check("durable counter advanced only after Msg3", mc.stored_ctr[d1.id_D] == 1)

    print("Freshness")
    replay_ok = False
    try:
        pact.handshake(d1, mc, pact.ByteMeter(), ctr_D=1)
    except pact.HandshakeError:
        replay_ok = True
    ok_all &= check("stale counter (ctr <= stored_ctr) rejected", replay_ok)
    _, _, _, ok2 = pact.handshake(d1, mc, pact.ByteMeter(), ctr_D=2)
    ok_all &= check("fresh counter accepted", ok2)

    print("On-air byte accounting (ML-KEM-768 + X25519)")
    for direction, name, n in meter.log:
        print(f"    {direction:5} {name:5} {n:6d} B")
    print(f"    uplink total   {meter.uplink:6d} B")
    print(f"    downlink total {meter.downlink:6d} B")
    print(f"    handshake total {meter.uplink + meter.downlink:6d} B")

    print()
    print("ALL CHECKS PASSED" if ok_all else "SOME CHECKS FAILED")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
