import struct, os
from socket import *
from CA.sign import issue_obu_certificate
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

CA_PORT = int(os.getenv("CA_PORT", 57217))
BUF_SIZE = 4096 

def get_local_ip():
    s = socket(AF_INET, SOCK_DGRAM)
    try:
        # 取得對外網卡的區網 IP
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = '127.0.0.1'
    finally:
        s.close()
    return ip

def recv_all(sock, count):
    """讀滿 count bytes"""
    buffer = b''
    while(len(buffer) < count):
        to_read = min(count-len(buffer), BUF_SIZE)
        chunk = sock.recv(to_read)
        if not chunk:
            return None
        buffer += chunk
    return buffer

def handle_enrollment(obu_id_raw, obu_R_U_bytes, obu_pqc_pub, tag, registry=None):
    """驗證申請者並核發 ECQV 憑證與 CA 公鑰"""
    from CA.enroll import authenticate_enrollment, ca_process_enrollment
    role = authenticate_enrollment(obu_id_raw, obu_R_U_bytes, obu_pqc_pub, tag or b'', registry=registry)
    if role is None:
        return None
    with open('CA/keys/ca_ecc_pub.key', 'rb') as f:
        ca_ecc_pub = f.read()
    cert_data = ca_process_enrollment(obu_id_raw, obu_R_U_bytes, obu_pqc_pub, role)
    return cert_data + struct.pack('!B', len(ca_ecc_pub)) + ca_ecc_pub

def main():
    serverSocket = socket(AF_INET, SOCK_STREAM)
    serverSocket.setsockopt(SOL_SOCKET, SO_REUSEADDR, 1)
    serverSocket.bind(('0.0.0.0', CA_PORT))

    serverSocket.listen(5)
    print(f"The server is ready to receive, IP: {get_local_ip()}")

    while True:
        connectionSocket, addr = serverSocket.accept()
        print(f"Connection from {addr} has been established.")

        id_code = struct.unpack('!B', recv_all(connectionSocket, 1))[0]
        if id_code == 0x57: # OBU 註冊
            req_header = recv_all(connectionSocket, 10)
            obu_id_raw, obu_pqc_pub_len = struct.unpack('!8sH', req_header)
            obu_id_str = obu_id_raw.rstrip(b'\x00').decode('utf-8')
            print(f"已接收到 OBU {obu_id_str} 的 ECQV 註冊請求")

            obu_R_U_bytes = recv_all(connectionSocket, 33)
            obu_pqc_pub = recv_all(connectionSocket, obu_pqc_pub_len)
            tag = recv_all(connectionSocket, 32)

            cert_data = handle_enrollment(obu_id_raw, obu_R_U_bytes, obu_pqc_pub, tag)
            if cert_data is None:
                print(f"[拒絕] {obu_id_str} 未登記於 CA 名冊或註冊驗證碼錯誤，不發憑證")
                cert_data = b''

            reply_header = struct.pack('!I', len(cert_data))
            reply = cert_data
        elif id_code == 0x67: # RSU 取公鑰
            print(f"已接收到 RSU 的請求")
            with open('CA/keys/ca_ecc_pub.key', 'rb') as f:
                ca_ecc_pub = f.read()
            with open('CA/keys/ca_pqc_pub.key', 'rb') as f:
                ca_pqc_pub = f.read()

            reply_header = struct.pack('!BH', len(ca_ecc_pub), len(ca_pqc_pub))
            reply = ca_ecc_pub + ca_pqc_pub
        else:
            print("Not OBU nor RSU, skipped.")
            connectionSocket.close()
            continue

        connectionSocket.sendall(reply_header + reply)
        print("Message sent")
        connectionSocket.close()

    serverSocket.close()

if __name__ == "__main__":
    main()