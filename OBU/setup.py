import oqs, struct, os, argparse, json, hashlib
import pki
from ecdsa import SigningKey, NIST256p
from ecdsa.util import randrange
from cryptography.hazmat.primitives import serialization
from socket import *

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    if os.path.exists(".env"):
        with open(".env", "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

CA_IP = os.getenv("CA_IP", "127.0.0.1")
CA_PORT = int(os.getenv("CA_PORT", 57217))
BUF_SIZE = 4096 

def recv_all(sock, count):
    """循環讀取至指定 count bytes"""
    buffer = b''
    while len(buffer) < count:
        to_read = min(count - len(buffer), BUF_SIZE)
        chunk = sock.recv(to_read)
        if not chunk:
            return None
        buffer += chunk
    return buffer

def generate_enrollment_request():
    """產生 OBU 的一次性隨機數 k_U 與請求點 R_U (33 bytes)"""
    curve = NIST256p
    G = curve.generator
    n = curve.order
    k_U = randrange(n)
    R_U = k_U * G
    R_U_bytes = R_U.to_bytes("compressed")
    return k_U, R_U_bytes

def obu_derive_key(obu_id_bytes: bytes, P_U_bytes: bytes, obu_pqc_pub: bytes, r: int, k_U: int, role: int):
    """由 ECQV 糾纏值推導私鑰 d_U"""
    curve = NIST256p
    n = curve.order
    pqc_pub_hash = hashlib.sha256(obu_pqc_pub).digest()
    e = pki.ecqv_e(obu_id_bytes, role, P_U_bytes, pqc_pub_hash)
    d_U = (e * k_U + r) % n
    return d_U

def request_cert(ca_ip, ca_port, obu_id_bytes, R_U_bytes, obu_pqc_pub, enroll_key):
    """透過 TCP 0x57 向 CA 申請憑證"""
    try:
        clientSocket = socket(AF_INET, SOCK_STREAM)
        clientSocket.settimeout(5)
        clientSocket.connect((ca_ip, ca_port))

        req_header = struct.pack('!B8sH', 0x57, obu_id_bytes, len(obu_pqc_pub))
        tag = pki.enroll_mac(enroll_key, obu_id_bytes, R_U_bytes, obu_pqc_pub)
        message = req_header + R_U_bytes + obu_pqc_pub + tag

        clientSocket.sendall(message)

        recv_header = recv_all(clientSocket, 4)
        if not recv_header:
            clientSocket.close()
            return None
        resp_len = struct.unpack('!I', recv_header)[0]
        response = recv_all(clientSocket, resp_len)
        clientSocket.close()
        return response
    except Exception as e:
        print(f"TCP 連線 CA 失敗：{e}")
        return None

def setup(obu_id="AMB-217", request=None):
    """向 CA 註冊並存下金鑰與憑證"""
    os.makedirs("OBU/keys", exist_ok=True)
    os.makedirs("OBU/cert", exist_ok=True)
    os.makedirs("OBU/json", exist_ok=True)

    obu_id_bytes = struct.pack('!8s', obu_id.encode('utf-8'))

    # 讀取預先配發的註冊金鑰
    try:
        with open(f"OBU/keys/{obu_id}_enroll.key", "rb") as f:
            enroll_key = f.read()
    except FileNotFoundError:
        print(f"[{obu_id}] 找不到註冊金鑰 OBU/keys/{obu_id}_enroll.key，請先執行 python3 -m CA.registry {obu_id} --role 14")
        return False

    with open("OBU/json/saved_RSU.json", "w") as f:
        json.dump({}, f, indent=4)

    print(f"[{obu_id}] 正在產生 ECQV 請求點 R_U (33 bytes)...")
    k_U, R_U_bytes = generate_enrollment_request()

    print(f"[{obu_id}] 正在生成 {pki.pqc_alg()} 後量子金鑰對...")
    obu_pqc = oqs.Signature(pki.pqc_alg())
    obu_pqc_pub = obu_pqc.generate_keypair()
    obu_pqc_priv = obu_pqc.export_secret_key()

    print(f"[{obu_id}] 正在向 CA ({CA_IP}:{CA_PORT}) 請求 ECQV 憑證...")
    if request is None:
        response = request_cert(CA_IP, CA_PORT, obu_id_bytes, R_U_bytes, obu_pqc_pub, enroll_key)
    else:
        response = request(obu_id_bytes, R_U_bytes, obu_pqc_pub, enroll_key)

    if response is None:
        print("憑證請求失敗！請確認 CA 伺服器是否已啟動 (python3 -m CA.listen)")
        return False
    if len(response) == 0:
        print(f"[{obu_id}] CA 拒絕註冊：未登記於 CA 名冊或註冊金鑰錯誤")
        return False

    # 解析 CA 回應
    P_U_bytes = response[:33]
    r_bytes = response[33:65]
    r_int = int.from_bytes(r_bytes, byteorder='big')
    role = response[65]
    ca_cert_len = struct.unpack('!H', response[66:68])[0]
    ca_pqc_cert = response[68:68 + ca_cert_len]
    ca_ecc_pub_len = response[68 + ca_cert_len]
    ca_ecc_pub = response[69 + ca_cert_len : 69 + ca_cert_len + ca_ecc_pub_len]
    with open("OBU/keys/ca_ecc_pub.key", "wb") as f:
        f.write(ca_ecc_pub)

    # 推導私鑰並存檔
    d_U = obu_derive_key(obu_id_bytes, P_U_bytes, obu_pqc_pub, r_int, k_U, role)
    obu_ecc_sk = SigningKey.from_secret_exponent(d_U, curve=NIST256p)

    with open(f"OBU/keys/{obu_id}_ecc_priv.key", "wb") as f:
        f.write(obu_ecc_sk.to_der())
    with open(f"OBU/keys/{obu_id}_pqc_pub.key", "wb") as f:
        f.write(obu_pqc_pub)
    with open(f"OBU/keys/{obu_id}_pqc_priv.key", "wb") as f:
        f.write(obu_pqc_priv)

    ecqv_cert = (struct.pack('!33sBH', P_U_bytes, role, len(obu_pqc_pub)) + obu_pqc_pub
                 + struct.pack('!H', len(ca_pqc_cert)) + ca_pqc_cert)
    with open(f"OBU/cert/{obu_id}_cert.bin", "wb") as f:
        f.write(ecqv_cert)

    print(f"[{obu_id}] ECQV + CA 後量子憑證註冊成功 (role={role})！私鑰與憑證已儲存完畢。")
    return True

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("obu_id", nargs="?", default="AMB-217", help="緊急車輛的編號 (預設 AMB-217)")
    args = parser.parse_args()

    if setup(args.obu_id):
        print(f"{args.obu_id} 初始化完成！")
    else:
        print(f"{args.obu_id} 初始化失敗！")