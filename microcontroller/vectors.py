import ctypes
import os
import sys

import oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import pact

lib = ctypes.CDLL(sys.argv[1])
raw = oqs.native()
IDENTITY = 2400 + 1184 + 32 + 32 + 16
SESSION = 2400 + 32 + 32 + 32


class TapeKem(oqs.KeyEncapsulation):
    def generate_keypair(self):
        if TapeKem.tape:
            return self.generate_keypair_seed(TapeKem.tape[:64])
        return super().generate_keypair()

    def encap_secret(self, pk):
        if not TapeKem.tape:
            return super().encap_secret(pk)
        ct, ss = ctypes.create_string_buffer(1088), ctypes.create_string_buffer(32)
        assert raw.OQS_KEM_ml_kem_768_encaps_derand(ct, ss, pk, TapeKem.tape[96:]) == 0
        TapeKem.tape = None
        return ct.raw, ss.raw


TapeKem.tape = None
real_oqs_kem, real_pair = oqs.KeyEncapsulation, pact.x25519_keypair


def run(ctr, tamper=None):
    pact.oqs.KeyEncapsulation = TapeKem
    pact.x25519_keypair = real_pair
    mc, seed, tape = pact.make_mcontrol(), os.urandom(32), os.urandom(128)
    py = pact.enrol_drone(mc, seed)
    ident, sess = ctypes.create_string_buffer(IDENTITY), ctypes.create_string_buffer(SESSION)
    msg1, msg3 = ctypes.create_string_buffer(2344), ctypes.create_string_buffer(48)
    keys, seen = ctypes.create_string_buffer(96), {}
    assert lib.drone_boot(ident, seed) == 0
    assert ident.raw[2400:3584] == py.pk_pq and ident.raw[-16:] == py.id_D and ident.raw[:2400] == py.kem_sk
    lib.host_tape(tape)
    assert lib.drone_start(ident, sess, mc.pk_pq, mc.pk_cl, ctypes.c_uint64(ctr), msg1) == 0

    class Meter(pact.ByteMeter):
        def send(self, direction, name, blob):
            seen[name] = blob
            if name == "Msg1":
                assert blob == msg1.raw
                pact.x25519_keypair = real_pair
                return msg1.raw
            if name == "Msg2":
                if tamper is not None:
                    bad = bytearray(blob)
                    bad[tamper] ^= 1
                    seen["bad"] = lib.drone_finish(ident, sess, mc.pk_pq, mc.pk_cl, bytes(bad), msg3, keys)
                else:
                    assert lib.drone_finish(ident, sess, mc.pk_pq, mc.pk_cl, blob, msg3, keys) == 0
                return blob
            if tamper is None:
                assert blob == msg3.raw
                return msg3.raw
            return blob

    TapeKem.tape = tape
    first = X25519PrivateKey.from_private_bytes(tape[64:96])
    pact.x25519_keypair = lambda: (first, first.public_key().public_bytes_raw())
    d2m, m2d, tkt, ok = pact.handshake(py, mc, Meter(), ctr)
    assert ok
    if tamper is not None:
        return seen["bad"]
    assert keys.raw == d2m + m2d + tkt
    return {"seed": seed, "tape": tape, "mc_pq": mc.pk_pq, "mc_cl": mc.pk_cl, "msg2": seen["Msg2"],
            "want_msg1": msg1.raw, "want_msg3": msg3.raw, "want_keys": keys.raw}


for n in (0, 1, 15, 16, 24, 32, 160, 1088):
    for m in (0, 11, 32):
        key, ad, pt = os.urandom(32), os.urandom(m), os.urandom(n)
        out, back = ctypes.create_string_buffer(n + 16), ctypes.create_string_buffer(max(n, 1))
        lib.gcm_seal(key, ad, ctypes.c_size_t(m), pt, ctypes.c_size_t(n), out)
        assert out.raw == AESGCM(key).encrypt(bytes(12), pt, ad)
        assert lib.gcm_open(key, ad, ctypes.c_size_t(m), out.raw, ctypes.c_size_t(n), back) == 0
        assert back.raw[:n] == pt
for i in range(200):
    v = run(i + 1)
for pos in (0, 1087, 1088, 1119, 1120, 2207, 2223, 2224, 2399):
    assert run(5, pos) == -1
vs = [run(7) for _ in range(10)]
with open(sys.argv[2], "w") as f:
    f.write("#include <stdint.h>\n#define VEC_CTR 7\n#define VECTORS 10\nstatic const struct {\n")
    for k, b in vs[0].items():
        f.write(f"    uint8_t {k}[{len(b)}];\n")
    f.write("} vec[VECTORS] = {\n")
    for v in vs:
        f.write("{" + ",".join("{" + ",".join(map(str, b)) + "}" for b in v.values()) + "},\n")
    f.write("};\n")
print("200 handshakes identical, 9 tampered Msg2 rejected, 24 GCM cases match")
