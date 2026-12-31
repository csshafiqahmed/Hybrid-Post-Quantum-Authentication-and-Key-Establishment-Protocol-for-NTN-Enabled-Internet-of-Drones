from __future__ import annotations

import os
from dataclasses import dataclass, field
from hmac import compare_digest

import oqs
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA3_256, Hash
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand, HKDF

KEM_ALG = "ML-KEM-768"
LBL = b"PACT/v3"


class HandshakeError(Exception):
    pass


def sha3(*parts: bytes) -> bytes:
    h = Hash(SHA3_256())
    for p in parts:
        h.update(len(p).to_bytes(4, "big"))
        h.update(p)
    return h.finalize()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    h = HMAC(salt, SHA3_256())
    h.update(ikm)
    return h.finalize()


def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDFExpand(algorithm=SHA3_256(), length=length, info=info).derive(prk)


def mac(key: bytes, msg: bytes) -> bytes:
    h = HMAC(key, SHA3_256())
    h.update(msg)
    return h.finalize()


def x25519_keypair() -> tuple[X25519PrivateKey, bytes]:
    sk = X25519PrivateKey.generate()
    pk = sk.public_key().public_bytes_raw()
    return sk, pk


def x25519_shared(sk: X25519PrivateKey, peer_pk: bytes) -> bytes:
    ss = sk.exchange(X25519PublicKey.from_public_bytes(peer_pk))
    if ss == bytes(len(ss)):
        raise ValueError("all-zero X25519 shared secret rejected")
    return ss


def x25519_from_seed(seed32: bytes) -> tuple[X25519PrivateKey, bytes]:
    sk = X25519PrivateKey.from_private_bytes(seed32)
    return sk, sk.public_key().public_bytes_raw()


class ByteMeter:
    def __init__(self) -> None:
        self.uplink = 0
        self.downlink = 0
        self.log: list[tuple[str, str, int]] = []

    def send(self, direction: str, name: str, blob: bytes) -> bytes:
        n = len(blob)
        if direction == "D->M":
            self.uplink += n
        else:
            self.downlink += n
        self.log.append((direction, name, n))
        return blob


@dataclass
class DroneIdentity:
    seed: bytes
    kem_sk: bytes
    pk_pq: bytes
    x_sk: X25519PrivateKey
    pk_cl: bytes
    id_D: bytes


@dataclass
class MControl:
    kem: "oqs.KeyEncapsulation"
    pk_pq: bytes
    x_sk: X25519PrivateKey
    pk_cl: bytes
    id_M: bytes
    registry: dict = field(default_factory=dict)
    stored_ctr: dict = field(default_factory=dict)


def enrol_drone(mc: MControl, seed: bytes | None = None) -> DroneIdentity:
    if seed is None:
        seed = os.urandom(32)

    kem_seed = hkdf_expand(seed, LBL + b"/id/mlkem", 64)
    with oqs.KeyEncapsulation(KEM_ALG) as k:
        pk_pq = k.generate_keypair_seed(kem_seed)
        kem_sk = k.export_secret_key()

    x_seed = hkdf_expand(seed, LBL + b"/id/x25519", 32)
    x_sk, pk_cl = x25519_from_seed(x_seed)
    id_D = sha3(LBL + b"/idlabel", pk_pq, pk_cl)[:16]

    mc.registry[id_D] = (pk_pq, pk_cl)
    mc.stored_ctr[id_D] = 0
    return DroneIdentity(seed, kem_sk, pk_pq, x_sk, pk_cl, id_D)


def make_mcontrol() -> MControl:
    kem = oqs.KeyEncapsulation(KEM_ALG)
    pk_pq = kem.generate_keypair()
    x_sk, pk_cl = x25519_keypair()
    id_M = sha3(LBL + b"/mlabel", pk_pq, pk_cl)[:16]
    return MControl(kem, pk_pq, x_sk, pk_cl, id_M)


def handshake(drone: DroneIdentity, mc: MControl, meter: ByteMeter, ctr_D: int):
    ekem_d = oqs.KeyEncapsulation(KEM_ALG)
    epk_D_pq = ekem_d.generate_keypair()
    ex_D_sk, epk_D_cl = x25519_keypair()

    with oqs.KeyEncapsulation(KEM_ALG) as enc:
        ct1, ss1_pq = enc.encap_secret(mc.pk_pq)
    ss1_cl = x25519_shared(ex_D_sk, mc.pk_cl)

    ES = kdf_chain(LBL + b"/es", ss1_pq, ss1_cl)
    T1 = sha3(LBL + b"/t1", epk_D_pq, epk_D_cl, ct1, mc.id_M)
    k1 = hkdf_expand(ES, LBL + b"/k1" + T1, 32)
    P1 = AESGCM(k1).encrypt(bytes(12), drone.id_D + ctr_D.to_bytes(8, "big"), T1)
    msg1 = meter.send("D->M", "Msg1", epk_D_pq + epk_D_cl + ct1 + P1)

    off = 0
    m_epk_D_pq = msg1[off:off + len(epk_D_pq)]; off += len(epk_D_pq)
    m_epk_D_cl = msg1[off:off + 32]; off += 32
    m_ct1 = msg1[off:off + len(ct1)]; off += len(ct1)
    m_P1 = msg1[off:]

    m_ss1_pq = mc.kem.decap_secret(m_ct1)
    m_ss1_cl = x25519_shared(mc.x_sk, m_epk_D_cl)
    m_ES = kdf_chain(LBL + b"/es", m_ss1_pq, m_ss1_cl)
    m_T1 = sha3(LBL + b"/t1", m_epk_D_pq, m_epk_D_cl, m_ct1, mc.id_M)
    m_k1 = hkdf_expand(m_ES, LBL + b"/k1" + m_T1, 32)
    pt1 = AESGCM(m_k1).decrypt(bytes(12), m_P1, m_T1)
    m_id_D, m_ctr = pt1[:16], int.from_bytes(pt1[16:24], "big")

    if m_ctr <= mc.stored_ctr[m_id_D]:
        raise HandshakeError("stale counter")
    reg_pk_pq, reg_pk_cl = mc.registry[m_id_D]

    ex_M_sk, epk_M_cl = x25519_keypair()
    with oqs.KeyEncapsulation(KEM_ALG) as enc:
        ct2, ss2_pq = enc.encap_secret(m_epk_D_pq)
    ss2_cl = x25519_shared(ex_M_sk, m_epk_D_cl)
    with oqs.KeyEncapsulation(KEM_ALG) as enc:
        ct3, ss3_pq = enc.encap_secret(reg_pk_pq)
    ss3_cl = x25519_shared(ex_M_sk, reg_pk_cl)

    k_wrap = hkdf_expand(kdf_chain(LBL + b"/wrap", ss2_pq, ss2_cl), b"w", 32)
    W3 = AESGCM(k_wrap).encrypt(bytes(12), ct3, LBL + b"/w3")

    m_T2 = sha3(m_T1, ct2, epk_M_cl, W3)
    m_MS = kdf_chain(m_ES, ss2_pq, ss2_cl, ss3_pq, ss3_cl)
    m_BIND = m_id_D + reg_pk_pq + reg_pk_cl + mc.id_M + mc.pk_pq + mc.pk_cl
    m_SK_m2d = hkdf_expand(m_MS, LBL + b"/sk_m2d" + m_T2 + m_BIND, 32)
    m_SK_d2m = hkdf_expand(m_MS, LBL + b"/sk_d2m" + m_T2 + m_BIND, 32)

    m_hs_m2d = hkdf_expand(m_MS, LBL + b"/hs_m2d" + m_T2 + m_BIND, 32)
    m_hs_d2m = hkdf_expand(m_MS, LBL + b"/hs_d2m" + m_T2 + m_BIND, 32)
    m_kconf = hkdf_expand(m_MS, LBL + b"/conf" + m_T2 + m_BIND, 32)
    m_tkseed = hkdf_expand(m_MS, LBL + b"/tkt" + m_T2, 32)
    confM = mac(m_kconf, b"M" + m_T2)
    tickets = ticket_slots(m_tkseed, batch_index=0, n=8)
    P2 = AESGCM(m_hs_m2d).encrypt(bytes(12), confM + b"".join(tickets), m_T2)
    msg2 = meter.send("M->D", "Msg2", ct2 + epk_M_cl + W3 + P2)

    off = 0
    d_ct2 = msg2[off:off + len(ct2)]; off += len(ct2)
    d_epk_M_cl = msg2[off:off + 32]; off += 32
    d_W3 = msg2[off:off + len(W3)]; off += len(W3)
    d_P2 = msg2[off:]

    d_ss2_pq = ekem_d.decap_secret(d_ct2)
    d_ss2_cl = x25519_shared(ex_D_sk, d_epk_M_cl)
    d_k_wrap = hkdf_expand(kdf_chain(LBL + b"/wrap", d_ss2_pq, d_ss2_cl), b"w", 32)
    d_ct3 = AESGCM(d_k_wrap).decrypt(bytes(12), d_W3, LBL + b"/w3")
    with oqs.KeyEncapsulation(KEM_ALG, drone.kem_sk) as dec:
        d_ss3_pq = dec.decap_secret(d_ct3)

    d_ss3_cl = x25519_shared(drone.x_sk, d_epk_M_cl)

    d_T2 = sha3(T1, d_ct2, d_epk_M_cl, d_W3)
    d_MS = kdf_chain(ES, d_ss2_pq, d_ss2_cl, d_ss3_pq, d_ss3_cl)
    d_BIND = drone.id_D + drone.pk_pq + drone.pk_cl + mc.id_M + mc.pk_pq + mc.pk_cl
    d_SK_m2d = hkdf_expand(d_MS, LBL + b"/sk_m2d" + d_T2 + d_BIND, 32)
    d_SK_d2m = hkdf_expand(d_MS, LBL + b"/sk_d2m" + d_T2 + d_BIND, 32)
    d_hs_m2d = hkdf_expand(d_MS, LBL + b"/hs_m2d" + d_T2 + d_BIND, 32)
    d_hs_d2m = hkdf_expand(d_MS, LBL + b"/hs_d2m" + d_T2 + d_BIND, 32)
    d_kconf = hkdf_expand(d_MS, LBL + b"/conf" + d_T2 + d_BIND, 32)
    pt2 = AESGCM(d_hs_m2d).decrypt(bytes(12), d_P2, d_T2)
    d_confM = pt2[:32]
    if not compare_digest(d_confM, mac(d_kconf, b"M" + d_T2)):
        raise HandshakeError("confM verification failed")

    confD = mac(d_kconf, b"D" + d_T2)
    msg3 = meter.send("D->M", "Msg3", AESGCM(d_hs_d2m).encrypt(bytes(12), confD, LBL + b"/fin"))

    m_confD = AESGCM(m_hs_d2m).decrypt(bytes(12), msg3, LBL + b"/fin")
    if not compare_digest(m_confD, mac(m_kconf, b"D" + m_T2)):
        raise HandshakeError("confD verification failed")
    if m_ctr <= mc.stored_ctr[m_id_D]:
        raise HandshakeError("stale counter")
    mc.stored_ctr[m_id_D] = m_ctr

    ok = (d_SK_d2m == m_SK_d2m) and (d_SK_m2d == m_SK_m2d)
    ekem_d.free()
    tk_seed_out = hkdf_expand(d_MS, LBL + b"/tkt" + d_T2, 32)
    return d_SK_d2m, d_SK_m2d, tk_seed_out, ok


def kdf_chain(salt: bytes, *secrets: bytes) -> bytes:
    for s in secrets:
        salt = hkdf_extract(salt, s)
    return salt


def ticket_slots(tk_seed: bytes, batch_index: int, n: int) -> list[bytes]:
    out = []
    for i in range(n):
        leaf = hkdf_expand(tk_seed, b"leaf" + batch_index.to_bytes(2, "big") + i.to_bytes(2, "big"), 32)
        out.append(leaf[:16])
    return out
