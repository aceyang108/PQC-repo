"""CA / OBU / RSU 共用的欄位格式與簽章工具"""
import base64, hashlib, hmac, json, os, struct

from ecdsa import NIST256p, VerifyingKey

DEFAULT_PQC_ALG = "ML-DSA-44"
SUPPORTED_PQC_ALGS = ("ML-DSA-44", "Falcon-512", "Falcon-padded-512")

def pqc_alg() -> str:
    """回傳目前使用的 PQC 簽章演算法"""
    alg = os.getenv("PQC_SIG_ALG", DEFAULT_PQC_ALG)
    if alg not in SUPPORTED_PQC_ALGS:
        raise ValueError(f"不支援的 PQC_SIG_ALG={alg}，可用：{', '.join(SUPPORTED_PQC_ALGS)}")
    return alg

# SAE J2735 車輛角色代碼
ROLE_BASIC_VEHICLE = 0
ROLE_EMERGENCY = 6
ROLE_POLICE = 12
ROLE_FIRE = 13
ROLE_AMBULANCE = 14
EMERGENCY_ROLES = {ROLE_EMERGENCY, ROLE_POLICE, ROLE_FIRE, ROLE_AMBULANCE}

def ecqv_entangled_data(obu_id_raw: bytes, role: int, P_U_bytes: bytes, pqc_pub_hash: bytes) -> bytes:
    return obu_id_raw + struct.pack('!B', role) + P_U_bytes + pqc_pub_hash

def ecqv_e(obu_id_raw: bytes, role: int, P_U_bytes: bytes, pqc_pub_hash: bytes) -> int:
    data = ecqv_entangled_data(obu_id_raw, role, P_U_bytes, pqc_pub_hash)
    return int(hashlib.sha256(data).hexdigest(), 16) % NIST256p.order

def ca_pqc_cert_tbs(obu_id_raw: bytes, role: int, P_U_bytes: bytes, pqc_pub_hash: bytes) -> bytes:
    return b"PQC-EV-CERT-v1" + ecqv_entangled_data(obu_id_raw, role, P_U_bytes, pqc_pub_hash)

def obu_ecc_tbs(payload_bytes: bytes, pqc_sig_hash: bytes) -> bytes:
    return payload_bytes + pqc_sig_hash

def enroll_mac(enroll_key: bytes, obu_id_raw: bytes, R_U_bytes: bytes, obu_pqc_pub: bytes) -> bytes:
    return hmac.new(enroll_key, obu_id_raw + R_U_bytes + obu_pqc_pub, hashlib.sha256).digest()

def rsu_cert_tbs(rsu_id: int, rsu_pub_bytes: bytes) -> bytes:
    return b"RSU-CERT-v1" + struct.pack('!H', rsu_id) + rsu_pub_bytes

def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode('ascii')

def _canonical(ssm: dict) -> bytes:
    return json.dumps({k: v for k, v in ssm.items() if k != "sig"}, sort_keys=True, separators=(',', ':')).encode()

def sign_ssm(ssm: dict, rsu_sk, rsu_cert: dict) -> dict:
    """幫 SSM 加上 RSU 憑證與簽章"""
    ssm = dict(ssm, rsu_cert=rsu_cert)
    ssm["sig"] = _b64(rsu_sk.sign(_canonical(ssm), hashfunc=hashlib.sha256))
    return ssm

def verify_ssm(ssm: dict, ca_ecc_vk) -> bool:
    """驗證 SSM 的 RSU 憑證、簽章與路口編號"""
    try:
        cert = ssm["rsu_cert"]
        rsu_id = int(cert["rsu_id"])
        rsu_pub = base64.b64decode(cert["pub"])
        ca_ecc_vk.verify(base64.b64decode(cert["ca_sig"]), rsu_cert_tbs(rsu_id, rsu_pub), hashfunc=hashlib.sha256)
        rsu_vk = VerifyingKey.from_string(rsu_pub, curve=NIST256p)
        rsu_vk.verify(base64.b64decode(ssm["sig"]), _canonical(ssm), hashfunc=hashlib.sha256)
        return all(entry.get("id", {}).get("id") == rsu_id for entry in ssm.get("status", []))
    except Exception:
        return False
