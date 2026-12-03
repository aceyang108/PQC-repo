import struct
import oqs
import hashlib
import hmac
from ecdsa import NIST256p
from ecdsa.util import randrange
from cryptography.hazmat.primitives import serialization
from ctypes import create_string_buffer
import ecdsa.ellipticcurve as ellipticcurve

import pki
from CA.registry import load_registry

def authenticate_enrollment(obu_id: bytes, obu_R_U_bytes: bytes, obu_pqc_pub: bytes, tag: bytes, registry=None):
    """驗證註冊請求的 ID 與 HMAC，通過回傳角色"""
    registry = load_registry() if registry is None else registry
    entry = registry.get(obu_id.rstrip(b'\x00').decode('utf-8', errors='replace'))
    if entry is None:
        return None
    expected = pki.enroll_mac(bytes.fromhex(entry["enroll_key"]), obu_id, obu_R_U_bytes, obu_pqc_pub)
    if not hmac.compare_digest(expected, tag):
        return None
    return int(entry["role"])

def ca_process_enrollment(obu_id: bytes, obu_R_U_bytes: bytes, obu_pqc_pub: bytes, role: int):
    """簽發 ECQV 憑證與 CA 後量子簽章"""
    curve = NIST256p
    n = curve.order
    G = curve.generator

    R_U = ellipticcurve.PointJacobi.from_bytes(curve.curve, obu_R_U_bytes)
    k_CA = randrange(n)
    P_U = R_U + (k_CA * G)
    P_U_bytes = P_U.to_bytes("compressed")

    # 計算糾纏值 e 與重構因子 r
    pqc_pub_hash = hashlib.sha256(obu_pqc_pub).digest()
    e = pki.ecqv_e(obu_id, role, P_U_bytes, pqc_pub_hash)
    with open("CA/keys/ca_ecc_priv.key", "rb") as f:
        ca_ecc_priv_obj = serialization.load_der_private_key(f.read(), password=None)

    ca_ecc_priv_int = ca_ecc_priv_obj.private_numbers().private_value
    r = (e * k_CA + ca_ecc_priv_int) % n

    # 用 CA PQC 根私鑰簽後量子憑證
    with oqs.Signature(pki.pqc_alg()) as signer:
        with open("CA/keys/ca_pqc_priv.key", "rb") as f:
            ca_pqc_priv = f.read()
        signer.secret_key = create_string_buffer(ca_pqc_priv, len(ca_pqc_priv))
        ca_pqc_sig = signer.sign(pki.ca_pqc_cert_tbs(obu_id, role, P_U_bytes, pqc_pub_hash))

    r_bytes = r.to_bytes(32, byteorder='big')
    packed_data = struct.pack(f"!33s 32s B H {len(ca_pqc_sig)}s", P_U_bytes, r_bytes, role, len(ca_pqc_sig), ca_pqc_sig)
    return packed_data

def issue_rsu_certificate(rsu_id: int, rsu_pub_bytes: bytes) -> bytes:
    """用 CA ECC 根金鑰簽發 RSU 憑證"""
    from ecdsa import SigningKey
    with open("CA/keys/ca_ecc_priv.key", "rb") as f:
        ca_ecc_priv_obj = serialization.load_der_private_key(f.read(), password=None)
    ca_sk = SigningKey.from_secret_exponent(ca_ecc_priv_obj.private_numbers().private_value, curve=NIST256p)
    return ca_sk.sign(pki.rsu_cert_tbs(rsu_id, rsu_pub_bytes), hashfunc=hashlib.sha256)
