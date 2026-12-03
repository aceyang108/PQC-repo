"""在指定目錄離線產生 CA / RSU / OBU 金鑰與憑證"""
import argparse, contextlib, io, os, sys

import pki

def provision(workdir, obu_ids=("AMB-217",), role=pki.ROLE_AMBULANCE, quiet=True):
    """在 workdir 建立金鑰環境"""
    os.makedirs(workdir, exist_ok=True)
    prev = os.getcwd()
    os.chdir(workdir)
    try:
        out = io.StringIO() if quiet else sys.stdout
        with contextlib.redirect_stdout(out):
            from CA.gen_keys import write_ca_root_keys
            from CA.registry import register_vehicle
            from CA.listen import handle_enrollment
            from RSU.setup import fetch_ca_keys, provision_rsu_keys
            from OBU.setup import setup

            write_ca_root_keys()
            assert fetch_ca_keys(ca_ip="127.0.0.1", ca_port=1), "RSU 取得 CA 公鑰失敗"
            assert provision_rsu_keys(), "RSU SSM 金鑰配發失敗"

            def request(obu_id_bytes, R_U_bytes, obu_pqc_pub, enroll_key):
                resp = handle_enrollment(obu_id_bytes, R_U_bytes, obu_pqc_pub,
                                         pki.enroll_mac(enroll_key, obu_id_bytes, R_U_bytes, obu_pqc_pub))
                return resp if resp is not None else b''

            os.makedirs("OBU/keys", exist_ok=True)
            for obu_id in obu_ids:
                key = register_vehicle(obu_id, role)
                with open(f"OBU/keys/{obu_id}_enroll.key", "wb") as f:
                    f.write(key)
                assert setup(obu_id, request=request), f"{obu_id} 註冊失敗"
    finally:
        os.chdir(prev)
    return pki.pqc_alg()

def main():
    ap = argparse.ArgumentParser(description="在獨立目錄離線佈建 CA / RSU / OBU 金鑰 (演算法依 PQC_SIG_ALG)")
    ap.add_argument("--dir", required=True, help="工作目錄 (會在其中建立 CA/、RSU/、OBU/)")
    ap.add_argument("--obu", nargs="+", default=["AMB-217"], help="要註冊的車輛 ID")
    args = ap.parse_args()
    alg = provision(args.dir, args.obu, quiet=False)
    print(f"已在 {args.dir} 完成 {alg} 佈建")


if __name__ == "__main__":
    main()
