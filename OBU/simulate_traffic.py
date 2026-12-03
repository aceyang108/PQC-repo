import subprocess
import time
import sys
import random

def run_obu_simulation(num_cars):
    processes = []
    
    print(f"開始模擬 {num_cars} 台緊急車輛同時發送 BSM 封包...")
    print("--------------------------------------------------")

    # 啟動多個 OBU
    for i in range(1, num_cars + 1):
        obu_id = f"AMB-{i:03d}"
        freq = random.randrange(1, 20) / 10
        
        print(f"[系統] 正在喚醒車輛 {obu_id} 並發送封包（頻率: {freq}）...")
        
        p = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "OBU.main",
                obu_id,
                "--freq", str(freq)
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        processes.append((obu_id, p))

    print("--------------------------------------------------")
    print(f"所有 {num_cars} 台車已出發，等待 RSU 回應...")

    success_count = 0
    for obu_id, p in processes:
        try:
            stdout, stderr = p.communicate(timeout=10)
            
            if p.returncode == 0:
                success_count += 1
            else:
                print(f"[失敗] {obu_id} 執行失敗：\n{stderr}")
                
        except subprocess.TimeoutExpired:
            print(f"[超時] {obu_id} 回應逾時")
            p.kill()

    print("--------------------------------------------------")
    print(f"測試結束，成功車輛：{success_count}/{num_cars}")

if __name__ == "__main__":
    NUMBER_OF_CARS = 5
    
    start_time = time.time()
    run_obu_simulation(NUMBER_OF_CARS)
    print(f"總耗時：{time.time() - start_time:.2f} 秒")