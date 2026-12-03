import struct, oqs, json, time, hashlib, os
from collections import OrderedDict
from ecdsa import NIST256p, VerifyingKey
import ecdsa.ellipticcurve as ellipticcurve
from cryptography.hazmat.primitives import serialization
import pki


# 各路口分開的 LRU 記憶體快取
MAX_CACHE_SIZE = 500
INTERSECTION_KEY_CACHE = {}
INTERSECTION_PQC_CACHE = {}

def get_key_cache(rsu_id=1):
    if rsu_id not in INTERSECTION_KEY_CACHE:
        INTERSECTION_KEY_CACHE[rsu_id] = OrderedDict()
    return INTERSECTION_KEY_CACHE[rsu_id]

def get_pqc_cache(rsu_id=1):
    if rsu_id not in INTERSECTION_PQC_CACHE:
        INTERSECTION_PQC_CACHE[rsu_id] = OrderedDict()
    return INTERSECTION_PQC_CACHE[rsu_id]

# 預設路口 1
MEMORY_KEY_CACHE = get_key_cache(1)
PQC_PUB_CACHE = get_pqc_cache(1)

def query_key_cache(cache_key, rsu_id=1):
    cache = get_key_cache(rsu_id)
    if cache_key not in cache:
        return None
    entry = cache[cache_key]
    if isinstance(entry, dict) and "expire_at" in entry:
        if entry["expire_at"] is not None and time.time() > entry["expire_at"]:
            del cache[cache_key]
            return None
        cache.move_to_end(cache_key)
        return entry["vk"]
    cache.move_to_end(cache_key)
    return entry

def query_pqc_pub_cache(obu_id_raw, rsu_id=1):
    cache = get_pqc_cache(rsu_id)
    if obu_id_raw not in cache:
        return None
    entry = cache[obu_id_raw]
    if isinstance(entry, dict) and "expire_at" in entry:
        if entry["expire_at"] is not None and time.time() > entry["expire_at"]:
            del cache[obu_id_raw]
            return None
        cache.move_to_end(obu_id_raw)
        return entry["pub"]
    cache.move_to_end(obu_id_raw)
    return entry

def update_key_cache(cache_key, vk, rsu_id=1, expire_at=None):
    cache = get_key_cache(rsu_id)
    cache[cache_key] = {"vk": vk, "expire_at": expire_at} if expire_at else vk
    cache.move_to_end(cache_key)
    if len(cache) > MAX_CACHE_SIZE:
        cache.popitem(last=False)

def update_pqc_pub_cache(obu_id_raw, pqc_pub, rsu_id=1, expire_at=None):
    cache = get_pqc_cache(rsu_id)
    cache[obu_id_raw] = {"pub": pqc_pub, "expire_at": expire_at} if expire_at else pqc_pub
    cache.move_to_end(obu_id_raw)
    if len(cache) > MAX_CACHE_SIZE:
        cache.popitem(last=False)

def ecqv_cache_key(obu_id_raw: bytes, role: int, P_U_bytes: bytes, pqc_pub_hash: bytes):
    return (obu_id_raw, role, P_U_bytes, pqc_pub_hash)

def inject_prewarm_cache(target_rsu_id: int, obu_id_raw: bytes, P_U_bytes: bytes, vk, pqc_pub: bytes,
                         expire_at: float = None, role: int = None):
    """將預熱金鑰寫入下游路口快取"""
    if role is None:
        raise ValueError("inject_prewarm_cache 需要憑證角色 role")
    cache_key = ecqv_cache_key(obu_id_raw, role, P_U_bytes, hashlib.sha256(pqc_pub).digest())
    update_key_cache(cache_key, vk, rsu_id=target_rsu_id, expire_at=expire_at)
    update_pqc_pub_cache(obu_id_raw, pqc_pub, rsu_id=target_rsu_id, expire_at=expire_at)

def purge_obu_cache(obu_id, rsu_id=1):
    """清除指定車輛在該路口的快取"""
    if isinstance(obu_id, str):
        obu_id_raw = obu_id.encode('utf-8').ljust(8, b'\x00')[:8]
    else:
        obu_id_raw = bytes(obu_id)

    get_pqc_cache(rsu_id).pop(obu_id_raw, None)
    key_cache = get_key_cache(rsu_id)
    for cache_key in [k for k in key_cache if k[0] == obu_id_raw]:
        del key_cache[cache_key]

def clear_all_caches(rsu_id=None):
    if rsu_id is None:
        INTERSECTION_KEY_CACHE.clear()
        INTERSECTION_PQC_CACHE.clear()
    else:
        if rsu_id in INTERSECTION_KEY_CACHE:
            INTERSECTION_KEY_CACHE[rsu_id].clear()
        if rsu_id in INTERSECTION_PQC_CACHE:
            INTERSECTION_PQC_CACHE[rsu_id].clear()

LAST_VERIFIED_AUTH = {}
LAST_PARSE_STATUS = "OK"

XOR_MODE_FLAG = 0x80

def parse_header(header_bytes):
    """解析 4B header: seq(1B) | total(1B, bit7=XOR) | msg_id(2B)"""
    try:
        seq_num, total_wire, msg_id = struct.unpack('!BBH', header_bytes)
    except struct.error as e:
        print(f"Header 解析失敗：{e}")
        return None, None, None, False
    is_xor = bool(total_wire & XOR_MODE_FLAG)
    total_frags = total_wire & 0x7F
    return seq_num, total_frags, msg_id, is_xor

def reconstruct_obu_pubkey(obu_id_bytes: bytes, P_U_bytes: bytes, pqc_pub_hash: bytes, role: int):
    """用 ECQV 公式 Q_U = e * P_U + Q_CA 重構公鑰"""
    curve = NIST256p
    n = curve.order

    with open("RSU/keys/ca_ecc_pub.key", "rb") as f:
        ca_ecc_pub_obj = serialization.load_der_public_key(f.read())
    ca_numbers = ca_ecc_pub_obj.public_numbers()
    Q_CA = ellipticcurve.PointJacobi(curve.curve, ca_numbers.x, ca_numbers.y, 1)

    e = pki.ecqv_e(obu_id_bytes, role, P_U_bytes, pqc_pub_hash)

    P_U = ellipticcurve.PointJacobi.from_bytes(curve.curve, P_U_bytes)
    Q_U = (e * P_U) + Q_CA

    return VerifyingKey.from_public_point(Q_U, curve=NIST256p)

ECQV_FIELDS_LEN = 8 + 1 + 33 + 32 + 32

_CA_PQC_PUB = None

def _ca_pqc_pub():
    global _CA_PQC_PUB
    if _CA_PQC_PUB is None:
        with open("RSU/keys/ca_pqc_pub.key", "rb") as f:
            _CA_PQC_PUB = f.read()
    return _CA_PQC_PUB

def _read_ecqv_fields(buf, start):
    obu_id_raw = buf[start : start + 8]
    role = buf[start + 8]
    P_U_bytes = buf[start + 9 : start + 42]
    pqc_pub_hash = buf[start + 42 : start + 74]
    pqc_sig_hash = buf[start + 74 : start + 106]
    return obu_id_raw, role, P_U_bytes, pqc_pub_hash, pqc_sig_hash, start + ECQV_FIELDS_LEN

def role_authorized(cert_role: int, payload: dict) -> bool:
    """檢查憑證角色是否為緊急車輛且與 SRM 一致"""
    claimed = payload.get("requestor", {}).get("type", {}).get("role")
    return cert_role in pki.EMERGENCY_ROLES and claimed == cert_role

def srm_targets_rsu(payload: dict, rsu_id: int) -> bool:
    """檢查 SRM 目標路口是否為本路口"""
    reqs = payload.get("requests") or [{}]
    return reqs[0].get("request", {}).get("id", {}).get("id") == rsu_id

def _get_vk(obu_id_raw, role, P_U_bytes, pqc_pub_hash, rsu_id):
    cache_key = ecqv_cache_key(obu_id_raw, role, P_U_bytes, pqc_pub_hash)
    vk = query_key_cache(cache_key, rsu_id=rsu_id)
    if vk is None:
        vk = reconstruct_obu_pubkey(obu_id_raw, P_U_bytes, pqc_pub_hash, role)
    return vk, cache_key

def verify_f1_ecc(f1_chunk, rsu_id=1):
    """解析 F1 並驗證 ECC 簽章與時間戳"""
    try:
        # 取出後續分片雜湊承諾
        start = 0
        num_hashes = int(struct.unpack('!B', f1_chunk[:1])[0])
        start += 1
        expected_hashes = {}
        for idx in range(num_hashes):
            seq = idx + 2
            expected_hashes[seq] = f1_chunk[start : start + 32]
            start += 32

        end = start + 2
        msg_len = int(struct.unpack('!H', f1_chunk[start:end])[0])
        start = end
        end += msg_len
        payload_bytes = f1_chunk[start:end]

        start = end
        end += 1
        ecc_sig_len = int(struct.unpack('!B', f1_chunk[start:end])[0])
        start = end
        end += ecc_sig_len
        ecc_sig = f1_chunk[start:end]

        obu_id_raw, role, P_U_bytes, pqc_pub_hash, pqc_sig_hash, end = _read_ecqv_fields(f1_chunk, end)
        if len(pqc_sig_hash) != 32:
            return False, None, None, None, None
        obu_id_str = obu_id_raw.decode('utf-8').rstrip('\x00')

        vk, cache_key = _get_vk(obu_id_raw, role, P_U_bytes, pqc_pub_hash, rsu_id)

        if not vk.verify(ecc_sig, pki.obu_ecc_tbs(payload_bytes, pqc_sig_hash), hashfunc=hashlib.sha256):
            return False, obu_id_str, None, None, None

        update_key_cache(cache_key, vk, rsu_id=rsu_id)

        f1_data = json.loads(payload_bytes.decode('utf-8'))
        if not role_authorized(role, f1_data):
            print(f"車輛 {obu_id_str} 憑證角色 {role} 無緊急優先權或與 SRM 宣稱角色不符，拒絕閃黃燈")
            return False, obu_id_str, None, None, None
        if not srm_targets_rsu(f1_data, rsu_id):
            print(f"車輛 {obu_id_str} 的 SRM 目標路口不是本路口 {rsu_id}，疑似轉送攻擊，拒絕閃黃燈")
            return False, obu_id_str, None, None, None

        # 超過 150ms 拒絕
        f1_latency = time.time() - f1_data.get("full_timestamp", 0)
        if f1_latency > 0.15:
            print(f"F1 訊息已過期 (延遲 {f1_latency*1000:.1f}ms > 150ms)，疑似重放攻擊")
            return False, obu_id_str, None, None, None

        raw_f1_data = f1_chunk[1 + num_hashes * 32 :]
        return True, obu_id_str, payload_bytes, expected_hashes, raw_f1_data

    except Exception as e:
        print(f"F1 ECC 簽章驗證失敗：{e}")
        return False, None, None, None, None

def parse_packet(packet, rsu_id=1):
    """解析完整重組封包並驗證 ECC 與 PQC 簽章"""
    global LAST_VERIFIED_AUTH, LAST_PARSE_STATUS
    LAST_PARSE_STATUS = "PENDING"
    try:
        end = 2
        msg_len = int(struct.unpack('!H', packet[:end])[0])
        start = end
        end += msg_len
        payload_bytes = packet[start:end]

        start = end
        end += 1
        obu_ecc_sig_len = int(struct.unpack('!B', packet[start:end])[0])
        start = end
        end += obu_ecc_sig_len
        obu_ecc_sig = packet[start:end]

        obu_id_raw, role, P_U_bytes, pqc_pub_hash, pqc_sig_hash, end = _read_ecqv_fields(packet, end)
        obu_id_str = obu_id_raw.decode('utf-8').rstrip('\x00')

        start = end
        end += 2
        pqc_pub_len = int(struct.unpack('!H', packet[start:end])[0])
        is_short_mode = (pqc_pub_len == 0)
        obu_pqc_pub = ca_pqc_cert = None
        if not is_short_mode:
            start = end
            end += pqc_pub_len
            obu_pqc_pub = packet[start:end]
            ca_cert_len = int(struct.unpack('!H', packet[end:end + 2])[0])
            ca_pqc_cert = packet[end + 2 : end + 2 + ca_cert_len]
            end += 2 + ca_cert_len

        start = end
        end += 2
        obu_pqc_sig_len = int(struct.unpack('!H', packet[start:end])[0])
        start = end
        end += obu_pqc_sig_len
        obu_pqc_sig = packet[start:end]

        # 驗證 ECC 簽章、角色跟目標路口
        vk, cache_key = _get_vk(obu_id_raw, role, P_U_bytes, pqc_pub_hash, rsu_id)
        if not vk.verify(obu_ecc_sig, pki.obu_ecc_tbs(payload_bytes, pqc_sig_hash), hashfunc=hashlib.sha256):
            LAST_PARSE_STATUS = "ECC_SIG_FAIL"
            print(f"OBU ECC 簽章驗證失敗(車輛: {obu_id_str})")
            return None
        payload = json.loads(payload_bytes.decode('utf-8'))
        if not role_authorized(role, payload):
            LAST_PARSE_STATUS = "ROLE_DENIED"
            print(f"車輛 {obu_id_str} 憑證角色 {role} 無緊急優先權或與 SRM 不符")
            return None
        if not srm_targets_rsu(payload, rsu_id):
            LAST_PARSE_STATUS = "WRONG_INTERSECTION"
            print(f"車輛 {obu_id_str} 的 SRM 目標路口不是本路口 {rsu_id} (F-8)")
            return None

        # 確認 PQC 簽章雜湊與 F1 裡的一致
        if hashlib.sha256(obu_pqc_sig).digest() != pqc_sig_hash:
            LAST_PARSE_STATUS = "PQC_SIG_HASH_MISMATCH"
            print(f"PQC 簽章與 ECC 簽章承諾的 H(sig_PQC) 不符，疑似傳輸途中遭竄改 (車輛: {obu_id_str})")
            return None

        if is_short_mode:
            obu_pqc_pub = query_pqc_pub_cache(obu_id_raw, rsu_id=rsu_id)
            if obu_pqc_pub is None or hashlib.sha256(obu_pqc_pub).digest() != pqc_pub_hash:
                LAST_PARSE_STATUS = "NEED_CERT"
                print(f"收到 Short 封包但路口 {rsu_id} 記憶體查無相符的快取公鑰 (車輛: {obu_id_str})，需退回 Full 模式補憑證")
                return None
        else:
            if hashlib.sha256(obu_pqc_pub).digest() != pqc_pub_hash:
                LAST_PARSE_STATUS = "PQC_PUB_HASH_MISMATCH"
                print(f"PQC 公鑰雜湊不符，疑似偽造公鑰攻擊！(車輛: {obu_id_str})")
                return None

            # 驗證 CA 後量子憑證
            with oqs.Signature(pki.pqc_alg()) as verifier:
                tbs = pki.ca_pqc_cert_tbs(obu_id_raw, role, P_U_bytes, pqc_pub_hash)
                if not verifier.verify(tbs, ca_pqc_cert, _ca_pqc_pub()):
                    LAST_PARSE_STATUS = "CA_CERT_FAIL"
                    print(f"CA 後量子憑證驗證失敗 (車輛: {obu_id_str})")
                    return None

        # 驗證 PQC 簽章
        with oqs.Signature(pki.pqc_alg()) as verifier:
            if not verifier.verify(payload_bytes, obu_pqc_sig, obu_pqc_pub):
                if is_short_mode:
                    LAST_PARSE_STATUS = "SHORT_SIG_FAIL"
                    print(f"OBU Short 模式後量子簽章驗證失敗 (可能是快取過期/不同步)！(車輛: {obu_id_str})")
                else:
                    LAST_PARSE_STATUS = "FULL_SIG_FAIL"
                    print(f"OBU Full 模式後量子簽章驗證失敗！(車輛: {obu_id_str})")
                return None

        update_key_cache(cache_key, vk, rsu_id=rsu_id)
        if not is_short_mode:
            update_pqc_pub_cache(obu_id_raw, obu_pqc_pub, rsu_id=rsu_id)

        LAST_VERIFIED_AUTH = {
            "obu_id_raw": obu_id_raw, "obu_id_str": obu_id_str, "role": role,
            "P_U_bytes": P_U_bytes, "vk": vk, "pqc_pub": obu_pqc_pub
        }
        LAST_PARSE_STATUS = "OK"

        print(f"ECQV + {pki.pqc_alg()} 驗證全部通過")
        return payload

    except Exception as e:
        LAST_PARSE_STATUS = "PARSE_ERROR"
        print(f"封包解析失敗：{e}")
        return None
