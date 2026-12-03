import argparse
from pathlib import Path

def clean(targets: list):
    for t in targets:
        target_dir = Path(f"./{t}")
        extensions_to_delete = {".bin", ".key"}

        if target_dir.exists() and target_dir.is_dir():
            for file_path in target_dir.rglob("*"):
                if file_path.is_file() and file_path.suffix.lower() in extensions_to_delete:
                    try:
                        file_path.unlink()
                        print(f"已成功刪除: {file_path.name}")
                    except Exception as e:
                        print(f"刪除 {file_path.name} 時發生錯誤: {e}")
        else:
            print("找不到指定的資料夾。")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("target", type=str, help="清除目標")
    args = parser.parse_args()
    
    target = args.target.upper()

    if target == "ALL":
        clean(["OBU", "RSU", "CA"])
    elif target in ["OBU", "RSU", "CA"]:
        clean([target])
    else:
        print("請指定清除目標")