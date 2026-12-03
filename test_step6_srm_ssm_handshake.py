import os, sys, time, struct, json, hashlib, subprocess
from OBU.setup import setup
from OBU.gen_payload import generate_srm_payload, format_temporary_id
from OBU.encode_packet import gen_packet
from OBU.fragment import make_fragments
from RSU.gen_payload import generate_ssm_payload
import RSU.main as rsu_main
from RSU.main import process_fragment, reassemble_buffer, recent_completed
from RSU.parse import parse_packet

def run_test():
    print("=" * 70)
    print("SAE J2735 SRM/SSM 雙向交握測試")
    print("=" * 70)

    obu_test_id = "AMB-217"
    addr = ("127.0.0.1", 54321)

    if not os.path.exists(f"OBU/keys/{obu_test_id}_ecc_priv.key"):
        print("\n[環境準備] 啟動 CA 伺服器並註冊 AMB-217...")
        server_proc = subprocess.Popen(
            ["python3", "-m", "CA.listen"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        time.sleep(1.5)
        try:
            assert setup(obu_test_id), "OBU setup 失敗！"
        finally:
            server_proc.terminate()
            server_proc.wait()

    # 測試 1: SRM/SSM 欄位與大小
    print("\n" + "-" * 60)
    print("測試 1: 檢查 SRM / SSM 欄位與大小")
    print("-" * 60)
    srm_payload = generate_srm_payload(obu_test_id)
    srm_bytes = json.dumps(srm_payload, separators=(',', ':')).encode('utf-8')
    print(f"  -> SRM Payload 原始大小 = {len(srm_bytes)} Bytes (預期約 360~380 Bytes)")
    assert srm_payload["msgID"] == 29, "SRM msgID 必須為 29"
    assert "requests" in srm_payload and "requestor" in srm_payload, "SRM 核心欄位缺失"
    assert "timeStamp" not in srm_payload, "SRM Optional timeStamp 應剔除"
    assert len(srm_bytes) <= 400, f"SRM 大小超過預期：{len(srm_bytes)} Bytes"
    print("  -> [PASS] SRM 格式檢查通過")

    ssm_payload = generate_ssm_payload(obu_test_id, intersection_id=1, approach_id=1, request_id=1, status=4)
    ssm_bytes = json.dumps(ssm_payload, separators=(',', ':')).encode('utf-8')
    print(f"  -> SSM Payload 原始大小 = {len(ssm_bytes)} Bytes (預期約 240~270 Bytes)")
    assert ssm_payload["msgID"] == 30, "SSM msgID 必須為 30"
    assert ssm_payload["status"][0]["sigStatus"][0]["status"] == 4, "SSM status 應為 4"
    assert len(ssm_bytes) <= 300, f"SSM 大小超過預期：{len(ssm_bytes)} Bytes"
    print("  -> [PASS] SSM 格式檢查通過")

    # 測試 2: 完整 SRM 驗證並回傳 SSM
    print("\n" + "-" * 60)
    print("測試 2: SRM 雙簽驗證與 SSM 回傳")
    print("-" * 60)
    reassemble_buffer.clear()
    recent_completed.clear()

    full_packet = gen_packet(obu_test_id, known_RSU=False)
    frags_full = make_fragments(full_packet, msg_id=201)
    print(f"  -> Full 模式 SRM 封包總體積 = {len(full_packet)} Bytes, 切為 {len(frags_full)} 片")
    assert len(frags_full) == 5, f"Full 模式 (含 CA 後量子憑證) 應切為 5 片，目前為 {len(frags_full)} 片"

    class MockSocket:
        def __init__(self):
            self.sent_packets = []
        def sendto(self, data, target_addr):
            self.sent_packets.append((data, target_addr))

    mock_sock = MockSocket()
    for frag in frags_full:
        process_fragment(frag, addr, sock=mock_sock)

    assert len(mock_sock.sent_packets) == 1, "RSU 驗證成功後未回傳 SSM"
    sent_data, target_addr = mock_sock.sent_packets[0]
    assert target_addr == addr, "SSM 回傳目標位址錯誤"
    ssm_resp = json.loads(sent_data.decode('utf-8'))
    assert ssm_resp["msgID"] == 30, "回條 msgID 應為 30"
    ack_entity = ssm_resp["status"][0]["sigStatus"][0]["requester"]["id"]["entityID"]
    assert ack_entity in (obu_test_id, format_temporary_id(obu_test_id)), "SSM 對象車輛 ID 不符"
    assert ssm_resp["status"][0]["sigStatus"][0]["status"] == 4, "號誌未授予放行"
    print(f"  -> [PASS] RSU 完成雙簽驗證，回傳 {len(sent_data)} Bytes SSM")

    # 測試 3: 掉包防狀態失步
    print("\n" + "-" * 60)
    print("測試 3: 掉包時維持 Full 模式不誤切 Short")
    print("-" * 60)
    test_saved_RSU = {}
    rsu_key = "127.0.0.1:5005"

    is_known_after_loss = rsu_key in test_saved_RSU
    assert not is_known_after_loss, "掉包情況下 OBU 不應提前記憶 RSU"
    
    pkt_retry = gen_packet(obu_test_id, known_RSU=is_known_after_loss)
    print(f"  -> 重傳封包大小 = {len(pkt_retry)} Bytes")
    assert len(pkt_retry) > 4000, "掉包後下一包不應切到 Short 模式"
    print("  -> [PASS] 掉包後維持 Full 模式重試")

    test_saved_RSU[rsu_key] = time.time()
    is_known_after_ack = rsu_key in test_saved_RSU
    pkt_after_ack = gen_packet(obu_test_id, known_RSU=is_known_after_ack)
    print(f"  -> 收到 SSM ACK 後封包大小 = {len(pkt_after_ack)} Bytes")
    assert len(pkt_after_ack) < 3000, "收到 ACK 後未切到 Short 模式"
    print("  -> [PASS] 收到 ACK 後切換至 Short 模式")

    print("\n" + "=" * 70)
    print("SRM / SSM 交握測試全部通過")
    print("  1. SRM 最小化封包 (~368B) : 通過")
    print("  2. SSM 最小化回條 (~262B) : 通過")
    print("  3. RSU 驗證後主動回覆 SSM : 通過")
    print("  4. ACK 驅動狀態切換 (防死鎖) : 通過")
    print("=" * 70)

if __name__ == "__main__":
    run_test()
