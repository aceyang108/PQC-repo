"""CA 車輛名冊管理與註冊金鑰配發"""
import argparse, json, os, secrets

import pki

REGISTRY_PATH = "CA/registry.json"

def load_registry(path=REGISTRY_PATH) -> dict:
    """讀取名冊，檔案不存在就回空 dict"""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}

def register_vehicle(obu_id: str, role: int, path=REGISTRY_PATH) -> bytes:
    """登記車輛並產生註冊金鑰"""
    registry = load_registry(path)
    enroll_key = secrets.token_bytes(32)
    registry[obu_id] = {"role": role, "enroll_key": enroll_key.hex()}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(registry, f, indent=4)
    return enroll_key

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="在 CA 名冊登記車輛並配發註冊金鑰")
    ap.add_argument("obu_id")
    ap.add_argument("--role", type=int, default=pki.ROLE_AMBULANCE,
                    help="SAE J2735 BasicVehicleRole (0=一般車, 6=緊急, 12=警車, 13=消防, 14=救護車；預設 14)")
    args = ap.parse_args()

    key = register_vehicle(args.obu_id, args.role)
    os.makedirs("OBU/keys", exist_ok=True)
    with open(f"OBU/keys/{args.obu_id}_enroll.key", "wb") as f:
        f.write(key)
    print(f"已登記 {args.obu_id} (role={args.role})，註冊金鑰已配發至 OBU/keys/{args.obu_id}_enroll.key")
