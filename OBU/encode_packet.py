import struct, oqs, json, hashlib
from ecdsa import SigningKey, NIST256p
from OBU.gen_payload import generate_srm_payload
from ctypes import create_string_buffer
import pki

def load_cert(obu_id):
    """讀取 OBU 憑證檔，回傳 (P_U, role, pqc_pub, ca_pqc_cert)"""
    with open(f"OBU/cert/{obu_id}_cert.bin", "rb") as f:
        cert_data = f.read()
    P_U_bytes = cert_data[:33]
    role = cert_data[33]
    pqc_pub_len = struct.unpack('!H', cert_data[34:36])[0]
    obu_pqc_pub = cert_data[36 : 36 + pqc_pub_len]
    end = 36 + pqc_pub_len
    ca_cert_len = struct.unpack('!H', cert_data[end:end + 2])[0]
    ca_pqc_cert = cert_data[end + 2 : end + 2 + ca_cert_len]
    return P_U_bytes, role, obu_pqc_pub, ca_pqc_cert

def gen_packet(obu_id, intersection_id=1, known_RSU=False):
    payload = generate_srm_payload(obu_id, intersection_id=intersection_id)
    message = json.dumps(payload, separators=(',', ':')).encode('utf-8')

    # PQC 簽章
    with open(f"OBU/keys/{obu_id}_pqc_priv.key", "rb") as f:
        pqc_priv = f.read()
    with oqs.Signature(pki.pqc_alg()) as signer:
        signer.secret_key = create_string_buffer(pqc_priv, len(pqc_priv))
        pqc_sig = signer.sign(message)

    # ECC 簽章 (涵蓋 payload + H(pqc_sig))
    pqc_sig_hash = hashlib.sha256(pqc_sig).digest()
    with open(f"OBU/keys/{obu_id}_ecc_priv.key", "rb") as f:
        ecc_sk = SigningKey.from_der(f.read())
    ecc_sig = ecc_sk.sign(pki.obu_ecc_tbs(message, pqc_sig_hash), hashfunc=hashlib.sha256)

    P_U_bytes, role, obu_pqc_pub, ca_pqc_cert = load_cert(obu_id)
    pqc_pub_hash = hashlib.sha256(obu_pqc_pub).digest()

    # 組裝封包
    obu_id_raw = struct.pack('!8s', obu_id.encode('utf-8'))
    header_part = struct.pack('!H', len(message)) + message
    ecc_part = struct.pack('!B', len(ecc_sig)) + ecc_sig
    ecqv_id_part = obu_id_raw + struct.pack('!B', role) + P_U_bytes + pqc_pub_hash + pqc_sig_hash

    if known_RSU:
        pqc_pub_part = struct.pack('!H', 0)
        mode_str = "Short 模式"
    else:
        pqc_pub_part = (struct.pack('!H', len(obu_pqc_pub)) + obu_pqc_pub
                        + struct.pack('!H', len(ca_pqc_cert)) + ca_pqc_cert)
        mode_str = "Full 模式"

    pqc_sig_part = struct.pack('!H', len(pqc_sig)) + pqc_sig
    packet = header_part + ecc_part + ecqv_id_part + pqc_pub_part + pqc_sig_part

    print(f"生成 ECQV 混合簽章封包 [{mode_str}]: \nPayload長度 = {len(message)} bytes\nECC簽章長度 = {len(ecc_sig)} bytes\nP_U重構點 = {len(P_U_bytes)} bytes\nPQC公鑰長度 = {0 if known_RSU else len(obu_pqc_pub)} bytes\nCA憑證長度 = {0 if known_RSU else len(ca_pqc_cert)} bytes\nPQC簽章長度 = {len(pqc_sig)} bytes\n總封包長度 = {len(packet)} bytes\n")
    return packet
