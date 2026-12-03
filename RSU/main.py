import socket, time, os
import json
import RSU.parse as parse
import pki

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

# 參數設定
RSU_ID = int(os.getenv("RSU_ID", 1))
RSU_IP = os.getenv("RSU_LISTEN_IP", "0.0.0.0")
RSU_PORT = int(os.getenv("RSU_PORT", 5005))
BUFFER_SIZE = 4096
PRUNING_TIMEOUT = 0.08 # 80ms 逾時
SOCKET_TIMEOUT = 0.01
PRUNE_INTERVAL = 0.005 # 每 5ms 最多清一次

# 下游路口拓樸表
DOWNSTREAM_TOPOLOGY = {
    1: {"eastbound": [2, 3], "northbound": [4], "default": [2, 3]},
    2: {"eastbound": [3], "default": [3]},
    3: {"eastbound": [4], "default": [4]},
    4: {"default": []}
}

# 路口間距 (公尺)，用來估預熱快取 TTL
DOWNSTREAM_DISTANCE_M = {(1, 2): 300.0, (1, 3): 600.0, (2, 3): 300.0, (3, 4): 300.0}
DEFAULT_SEGMENT_M = 300.0
PREWARM_GRACE_S = 30.0
PREWARM_SLOWDOWN = 2.0
PREWARM_LEGACY_TTL = False # 舊公式開關
LAST_PREWARM_TTL = {}

def prewarm_ttl(current_id: int, target_id: int, speed_mps: float) -> float:
    """估算預熱快取 TTL (秒)"""
    if PREWARM_LEGACY_TTL:
        eta = 300.0 / speed_mps if speed_mps > 2.0 else 18.0
        return eta + 30.0
    dist = DOWNSTREAM_DISTANCE_M.get((current_id, target_id), DEFAULT_SEGMENT_M)
    speed = speed_mps if speed_mps > 2.0 else 300.0 / 18.0 # 沒速度就先用 60 km/h
    return dist / speed * PREWARM_SLOWDOWN + PREWARM_GRACE_S

def get_downstream_rsus(current_id: int, srm_data: dict = None) -> list:
    """查下游路口清單"""
    topo = DOWNSTREAM_TOPOLOGY.get(current_id, {})
    if isinstance(topo, list):
        return list(topo)
    return list(topo.get("default", []))

def trigger_inter_rsu_prewarm(current_rsu_id: int, obu_id_raw: bytes, P_U_bytes: bytes,
                              vk_ecc, obu_pqc_pub: bytes, srm_data: dict = None,
                              rsu_cluster: dict = None, role: int = None) -> list:
    """把驗證完的金鑰推給下游 RSU 預熱"""
    downstream_ids = get_downstream_rsus(current_rsu_id, srm_data)
    if not downstream_ids:
        return []

    speed_mps = 0.0
    if srm_data:
        pos = srm_data.get("requestor", {}).get("position", {})
        speed_mps = pos.get("speed", {}).get("speed", 0) * 0.02

    prewarmed_list = []
    LAST_PREWARM_TTL.clear()
    for target_id in downstream_ids:
        ttl = prewarm_ttl(current_rsu_id, target_id, speed_mps)
        expire_at = time.time() + ttl
        LAST_PREWARM_TTL[target_id] = ttl
        if rsu_cluster and target_id in rsu_cluster:
            target_rsu = rsu_cluster[target_id]
            target_rsu.inject_prewarm(obu_id_raw, P_U_bytes, vk_ecc, obu_pqc_pub, expire_at, role=role)
        else:
            parse.inject_prewarm_cache(target_id, obu_id_raw, P_U_bytes, vk_ecc, obu_pqc_pub, expire_at, role=role)
        prewarmed_list.append(target_id)
        print(f"  [有線骨幹預同步] 已將已驗證金鑰 (Q_U, PK_PQC) 推送至下游路口 {target_id} (TTL: {ttl:.0f}s)")

    return prewarmed_list

# 安全防護相關設定
BLACKLIST_DURATION = 30.0
IP_WINDOW = 1.0
IP_MAX_PACKETS = 50
IP_MAX_TRACKED = 1000

OBU_F1_WINDOW = 1.0
OBU_F1_MAX_RATE = 10
OBU_F1_MAX_TRACKED = 500

XOR_MAX_PARITY_CANDIDATES = 3 # 每個 XOR 會話最多留 3 個 FP 候選

MAX_SESSIONS = 100
EVICT_UNAUTHENTICATED_FIRST = True # 滿了先踢沒驗過 F1 的
PRE_F1_SLOT_CANDIDATES = 3
RATE_LIMIT_F1_ONLY = True # IP 限流只套在 F1

# 重組緩衝區，key = (msg_id, addr)
reassemble_buffer = {}
recent_completed = {}

# 記錄剛放行過的 (obu_id, full_timestamp) 防重放
recent_granted = {}
GRANT_DEDUP_WINDOW = 2.0

id_active_session = {}
id_session_meta = {}

from collections import OrderedDict
ip_rate_log = OrderedDict()
obu_f1_rate_log = OrderedDict()

# 黑名單: blacklist[obu_id] = ban_until
blacklist = {}

def trigger_hard_blacklist(obu_id: str, reason: str, now: float = None):
    """將車輛加入暫時黑名單"""
    if now is None:
        now = time.time()
    ban_until = now + BLACKLIST_DURATION
    blacklist[obu_id] = ban_until
    print(f"\n[黑名單] 車輛 ID={obu_id} 原因: {reason}")
    print(f"  封鎖 {BLACKLIST_DURATION:.0f}s，至 {time.strftime('%H:%M:%S', time.localtime(ban_until))}\n")

def check_ip_rate_limit(ip_str: str, now: float) -> bool:
    """來源 IP 軟限流 (LRU 上限 1000)"""
    if ip_str in ip_rate_log:
        ip_rate_log.move_to_end(ip_str)
        log = ip_rate_log[ip_str]
    else:
        if len(ip_rate_log) >= IP_MAX_TRACKED:
            ip_rate_log.popitem(last=False)
        log = []
        ip_rate_log[ip_str] = log

    log[:] = [t for t in log if now - t < IP_WINDOW]
    if len(log) >= IP_MAX_PACKETS:
        return False
    log.append(now)
    return True

def check_obu_f1_rate_limit(obu_id: str, now: float) -> bool:
    """已認證 OBU 的 F1 限流 (10 Hz)"""
    if obu_id in obu_f1_rate_log:
        obu_f1_rate_log.move_to_end(obu_id)
        log = obu_f1_rate_log[obu_id]
    else:
        if len(obu_f1_rate_log) >= OBU_F1_MAX_TRACKED:
            obu_f1_rate_log.popitem(last=False)
        log = []
        obu_f1_rate_log[obu_id] = log

    log[:] = [t for t in log if now - t < OBU_F1_WINDOW]
    if len(log) >= OBU_F1_MAX_RATE:
        return False
    log.append(now)
    return True

# 定期清掉逾時的 session 與過期紀錄
def prune_expired_sessions():
    now = time.time()
    for key, done_time in list(recent_completed.items()):
        if now - done_time > 2.0:
            del recent_completed[key]

    for key, granted_at in list(recent_granted.items()):
        if now - granted_at > GRANT_DEDUP_WINDOW:
            del recent_granted[key]

    for identifier in list(blacklist.keys()):
        if now >= blacklist[identifier]:
            del blacklist[identifier]
            print(f"[安全防護] 車輛 {identifier} 密碼學黑名單 TTL 已到期，自動解除封鎖")

    pruned_keys = []
    for key, session in list(reassemble_buffer.items()):
        if session["start_time"] is not None:
            elapsed = now - session["start_time"]
            if elapsed > PRUNING_TIMEOUT:
                pruned_keys.append((key, elapsed))
        elif now - session["created_at"] > 1.0:
            pruned_keys.append((key, 1.0))

    for key, elapsed in pruned_keys:
        msg_id, addr = key
        session = reassemble_buffer[key]
        obu_id = session.get("obu_id")
        print(f"\n[超時清理] 訊息 ID={msg_id} [來自 {addr}] 逾時 ({elapsed*1000:.1f}ms > {PRUNING_TIMEOUT*1000:.0f}ms) 碎片不齊")
        print(f"清空快取，號誌維持正常週期")
        del reassemble_buffer[key]

        if obu_id:
            if id_active_session.get(obu_id) == key:
                del id_active_session[obu_id]
            if obu_id in id_session_meta and id_session_meta[obu_id].get("msg_id") == msg_id:
                del id_session_meta[obu_id]

        # 逾時只清掉緩衝，不封鎖
        if obu_id:
            print(f"  [已認證掉包] 車輛 ID={obu_id} 之 F1 已通過 ECC 認證，後續分片未達屬於自然通道衰落，不計懲罰封鎖。\n")
        else:
            print(f"  [未認證超時] 匿名來源 {addr} 超時（F1 未通過驗證），清除碎片暫存。\n")

# 下行 SSM 簽章用
_rsu_signers = {}

def _rsu_signer(rsu_id):
    if rsu_id not in _rsu_signers:
        from ecdsa import SigningKey
        with open(f"RSU/keys/rsu_{rsu_id}_ecc_priv.key", "rb") as f:
            sk = SigningKey.from_der(f.read())
        with open(f"RSU/keys/rsu_{rsu_id}_cert.json", "r", encoding="utf-8") as f:
            cert = json.load(f)
        _rsu_signers[rsu_id] = (sk, cert)
    return _rsu_signers[rsu_id]

def send_signed_ssm(sock, ssm_payload, addr, rsu_id):
    sk, cert = _rsu_signer(rsu_id)
    ssm_bytes = json.dumps(pki.sign_ssm(ssm_payload, sk, cert), separators=(',', ':')).encode('utf-8')
    sock.sendto(ssm_bytes, addr)
    return ssm_bytes

def _finalize_session(session_key, session, packet, addr, sock, rsu_id=None):
    """重組完成後驗簽並回傳 SSM"""
    current_rsu = rsu_id if rsu_id is not None else RSU_ID
    del reassemble_buffer[session_key]
    recent_completed[session_key] = time.time()
    obu_id_done = session.get("obu_id")
    if obu_id_done:
        if id_active_session.get(obu_id_done) == session_key:
            del id_active_session[obu_id_done]
        if obu_id_done in id_session_meta:
            del id_session_meta[obu_id_done]

    payload = parse.parse_packet(packet, rsu_id=current_rsu)
    if payload:
        total_latency = time.time() - payload['full_timestamp']
        if total_latency > 0.15:
            print(f"\n[逾期] 封包總延遲 ({total_latency*1000:.1f}ms > 150ms)，疑似重放攻擊！")
            print(f"拒絕放行，號誌維持正常週期\n")
            return

        # 同一個 SRM 只放行一次
        grant_key = (parse.LAST_VERIFIED_AUTH.get("obu_id_str"), payload['full_timestamp'])
        if grant_key in recent_granted:
            print(f"\n[安全防護 重放] 車輛 {grant_key[0]} 的 SRM (ts={grant_key[1]:.3f}) 已放行過，拒絕重複放行\n")
            return
        recent_granted[grant_key] = time.time()

        print(f"\n[來自 {addr}] 驗證成功，切換緊急綠燈")
        print(f"[Pre-warming] 向鄰近號誌發送預熱訊號")
        print(f"端到端總耗時：{total_latency:.4f} 秒")
        print(f"\n完整訊息：")
        if payload.get("msgID") == 29:
            req_pkg = payload.get("requests", [{}])[0].get("request", {})
            requestor = payload.get("requestor", {})
            req_id = requestor.get("id", {}).get("entityID")
            role = requestor.get("type", {}).get("role")
            pos = requestor.get("position", {})
            inter_id = req_pkg.get('id', {}).get('id', current_rsu)
            approach_id = req_pkg.get('inBoundLane', {}).get('approach', 1)
            req_num = req_pkg.get('requestID', 1)

            print(f"  [SAE J2735 SRM 優先號誌請求]")
            print(f"  車輛識別: {req_id} (角色代碼: {role}=Ambulance, 優先等級: {requestor.get('type', {}).get('request')})")
            print(f"  目標路口: {inter_id}, 請求進口道 Approach: {approach_id}")
            print(f"  座標: (Lat {pos.get('position', {}).get('lat')/1e7:.6f}, Lon {pos.get('position', {}).get('long')/1e7:.6f}), 速度: {pos.get('speed', {}).get('speed', 0)*0.02*3.6:.1f} km/h")

            # 同步金鑰給下游 RSU
            last_auth = parse.LAST_VERIFIED_AUTH
            prewarmed_rsus = []
            if last_auth and last_auth.get("vk") and last_auth.get("pqc_pub"):
                prewarmed_rsus = trigger_inter_rsu_prewarm(
                    current_rsu_id=inter_id,
                    obu_id_raw=last_auth["obu_id_raw"],
                    P_U_bytes=last_auth["P_U_bytes"],
                    vk_ecc=last_auth["vk"],
                    obu_pqc_pub=last_auth["pqc_pub"],
                    srm_data=payload,
                    role=last_auth["role"]
                )

            if sock is not None:
                from RSU.gen_payload import generate_ssm_payload
                ssm_payload = generate_ssm_payload(
                    obu_id=req_id,
                    intersection_id=inter_id,
                    approach_id=approach_id,
                    request_id=req_num,
                    status=4,
                    sequence_number=payload.get("sequenceNumber", 1),
                    prewarmed_rsus=prewarmed_rsus,
                    prewarm_ttl_s=[round(LAST_PREWARM_TTL.get(r, 0.0), 1) for r in prewarmed_rsus] or None
                )
                ssm_bytes = send_signed_ssm(sock, ssm_payload, addr, current_rsu)
                print(f"  -> 已向車輛 {req_id} 回傳已簽章 SAE J2735 SSM 放行回條 (ACK, {len(ssm_bytes)} bytes)")
                if prewarmed_rsus:
                    print(f"  -> SSM 夾帶預熱授權下游路口清單: {prewarmed_rsus}")
        else:
            for key, value in payload.items():
                if key == 'coreData':
                    print(f"{key}: ", end="{\n")
                    for sub_key, sub_value in value.items():
                        print(f"  {sub_key}: {sub_value}")
                    print("}")
                else:
                    print(f"{key}: {value}")
        print()
    else:
        print(f"\n驗證失敗，拒絕通行")
        print(f"號誌維持正常週期\n")
        # Short 模式快取未命中或驗簽失敗就回 status=6 降級
        if parse.LAST_PARSE_STATUS in ("NEED_CERT", "SHORT_SIG_FAIL") and sock is not None:
            from RSU.gen_payload import generate_ssm_payload
            current_obu = session.get("obu_id", "AMB-217")
            if parse.LAST_PARSE_STATUS == "SHORT_SIG_FAIL":
                parse.purge_obu_cache(current_obu, rsu_id=current_rsu)
                print(f"  -> [Short 模式簽章比對未過] 視為快取失效/金鑰不同步，已清除快取，不予封鎖。")

            nack_payload = generate_ssm_payload(
                obu_id=current_obu,
                intersection_id=current_rsu,
                status=6
            )
            send_signed_ssm(sock, nack_payload, addr, current_rsu)
            print(f"  -> 已向車輛發送 Fast-NACK (status=6，要求降級退回 Full 模式重試)\n")
        elif parse.LAST_PARSE_STATUS == "FULL_SIG_FAIL":
            # Full 模式下 ML-DSA 驗簽失敗才進黑名單
            violator = session.get("obu_id") or str(addr)
            trigger_hard_blacklist(violator, "Full 模式 PQC 簽章驗證失敗")
        else:
            print(f"  -> 未知驗證失敗狀態 ({parse.LAST_PARSE_STATUS})，丟棄處理且不予封鎖。")


def _try_xor_recovery(session_key, session, addr, sock, rsu_id=None):
    """分片齊全直接重組，缺一片重量片且有 FP 就用 XOR 還原"""
    current_rsu = rsu_id if rsu_id is not None else RSU_ID
    total_frags = session["total_frags"]
    fragments = session["fragments"]
    parity_list = session["xor_parity_candidates"]
    f1_raw = fragments[0]

    if f1_raw is None:
        return

    n_heavy = total_frags - 1
    received_heavy = {
        i: fragments[i + 1]
        for i in range(n_heavy)
        if fragments[i + 1] is not None
    }
    n_recv_heavy = len(received_heavy)

    # 全部收齊直接拼
    if n_recv_heavy == n_heavy:
        elapsed = (time.time() - session["start_time"]) * 1000 if session["start_time"] else 0
        print(f"[XOR] 來自 {addr} 資料分片全齊 (F1..F{total_frags})，直接重組 ({elapsed:.1f}ms)")
        heavy_raw = b''.join(received_heavy[i] for i in range(n_heavy))
        packet = f1_raw + heavy_raw
        _finalize_session(session_key, session, packet, addr, sock, rsu_id=current_rsu)
        return

    # 缺一片重量片時嘗試用 FP 還原
    if n_recv_heavy == n_heavy - 1 and parity_list:
        from fec import recover_xor_heavy
        import hashlib
        missing_idx = next(i for i in range(n_heavy) if i not in received_heavy)
        missing_seq = missing_idx + 2
        exp_hashes = session.get("expected_hashes") or {}
        exp_h = exp_hashes.get(missing_seq)

        # 逐個試 FP 候選，還原後雜湊不合就只踢掉那個候選
        for parity in list(parity_list):
            packet = recover_xor_heavy(received_heavy, parity, n_heavy, f1_raw)
            if packet is None:
                print(f"[XOR] FP 候選修復計算失敗（長度不符），淘汰此候選")
                parity_list.remove(parity)
                continue

            if exp_h is not None:
                offset = len(f1_raw)
                for i in range(missing_idx):
                    offset += len(received_heavy[i])
                missing_frag_len = len(packet) - offset - sum(len(received_heavy[j]) for j in range(missing_idx + 1, n_heavy))
                recovered_chunk = packet[offset : offset + missing_frag_len]
                if hashlib.sha256(recovered_chunk).digest() != exp_h:
                    print(f"[XOR 污染攔截] 還原之 F{missing_seq} 雜湊與 F1 承諾不符！淘汰此偽造 FP，會話保留繼續等待 (不懲罰車輛)")
                    parity_list.remove(parity)
                    continue

            elapsed = (time.time() - session["start_time"]) * 1000 if session["start_time"] else 0
            print(f"[XOR 修復成功] 來自 {addr}，F{missing_seq}/{total_frags} 已還原且雜湊承諾吻合 ({elapsed:.1f}ms)，進行密碼驗證")
            _finalize_session(session_key, session, packet, addr, sock, rsu_id=current_rsu)
            return


def _evict_one_session():
    """暫存池滿時淘汰一個會話"""
    if EVICT_UNAUTHENTICATED_FIRST:
        victim = next((k for k, s in reassemble_buffer.items() if s.get("obu_id") is None),
                      next(iter(reassemble_buffer)))
    else:
        victim = min(reassemble_buffer, key=lambda k: reassemble_buffer[k]["created_at"])
    obu_id = reassemble_buffer[victim].get("obu_id")
    del reassemble_buffer[victim]
    if obu_id and id_active_session.get(obu_id) == victim:
        del id_active_session[obu_id]
        id_session_meta.pop(obu_id, None)


def _stash_pre_f1(session, seq_num, chunk_bytes):
    """F1 還沒到時先暫存後續分片候選"""
    cands = session["pre_f1"].setdefault(seq_num, [])
    if chunk_bytes not in cands:
        cands.append(chunk_bytes)
        if len(cands) > PRE_F1_SLOT_CANDIDATES:
            cands.pop(1 if PRE_F1_SLOT_CANDIDATES > 1 else 0)
    if seq_num <= len(session["fragments"]):
        session["fragments"][seq_num - 1] = chunk_bytes


# 處理收到的分片
def process_fragment(data, addr, sock=None, rsu_id=None):
    current_rsu = rsu_id if rsu_id is not None else RSU_ID
    now = time.time()

    header_bytes = data[:4]
    chunk_bytes = data[4:]
    seq_num, total_frags, msg_id, is_xor = parse.parse_header(header_bytes)
    if seq_num is None:
        print(f"[來自 {addr}] 收到無效的 header")
        return
    if total_frags == 0:
        return

    session_key = (msg_id, addr)

    # IP 限流
    ip_str = addr[0]
    if seq_num == 1 or not RATE_LIMIT_F1_ONLY:
        if not check_ip_rate_limit(ip_str, now):
            return

    if session_key in recent_completed:
        return

    if session_key not in reassemble_buffer:
        if len(reassemble_buffer) >= MAX_SESSIONS:
            _evict_one_session()

        reassemble_buffer[session_key] = {
            "state": "WAITING_F1", "mode": "xor" if is_xor else None,
            "start_time": None, "total_frags": total_frags,
            "fragments": [None] * total_frags,
            "expected_hashes": None, "xor_parity_candidates": [],
            "created_at": now, "obu_id": None, "f1_timestamp": 0.0,
            "pre_f1": {},
        }
    session = reassemble_buffer[session_key]
    if is_xor:
        session["mode"] = "xor"

    # seq_num == 0 代表 XOR 修復片 FP
    if seq_num == 0:
        candidates = session["xor_parity_candidates"]
        if chunk_bytes not in candidates and len(candidates) < XOR_MAX_PARITY_CANDIDATES:
            candidates.append(chunk_bytes)
            if session["start_time"] is None:
                session["start_time"] = time.time()
                session["state"] = "REASSEMBLING"
            print(f"[XOR] 來自 {addr} 收到修復分片 FP ({len(chunk_bytes)}B)")
            _try_xor_recovery(session_key, session, addr, sock, rsu_id=current_rsu)
        return

    # 收到首分片 F1
    if seq_num == 1:
        if session["fragments"][0] is None:
            f1_valid, obu_id_str, payload_bytes, exp_hashes, raw_f1 = parse.verify_f1_ecc(chunk_bytes, rsu_id=current_rsu)
            if f1_valid:
                f1_ts = 0.0
                try:
                    f1_ts = json.loads(payload_bytes.decode('utf-8')).get("full_timestamp", now)
                except Exception:
                    f1_ts = now

                if (obu_id_str, f1_ts) in recent_granted:
                    print(f"[安全防護 重放] 車輛 {obu_id_str} 的 SRM (ts={f1_ts:.3f}) 已放行過，忽略重放的 F1")
                    del reassemble_buffer[session_key]
                    return

                if obu_id_str in blacklist:
                    ban_until = blacklist[obu_id_str]
                    if now < ban_until:
                        remaining = ban_until - now
                        print(f"[拒絕] 車輛 {obu_id_str} 仍在黑名單中，剩餘 {remaining:.1f}s")
                        del reassemble_buffer[session_key]
                        return
                    else:
                        del blacklist[obu_id_str]

                if not check_obu_f1_rate_limit(obu_id_str, now):
                    del reassemble_buffer[session_key]
                    return

                # 每台車只留一個活躍會話，新的取代舊的
                existing_key = id_active_session.get(obu_id_str)
                if existing_key is not None and existing_key != session_key:
                    old_meta = id_session_meta.get(obu_id_str, {})
                    old_ts = old_meta.get("f1_timestamp", 0.0)

                    if f1_ts <= old_ts:
                        print(f"[安全防護 去重] 車輛 {obu_id_str} 收到重複或舊 F1 (ts={f1_ts:.3f} <= {old_ts:.3f})，忽略重複會話")
                        del reassemble_buffer[session_key]
                        return
                    else:
                        print(f"[安全防護 取代] 車輛 {obu_id_str} 傳來更新之 F1 (ts={f1_ts:.3f} > {old_ts:.3f})，主動取代舊會話")
                        if existing_key in reassemble_buffer:
                            del reassemble_buffer[existing_key]

                # 以通過認證的 F1 的分片數為準
                if session["total_frags"] != total_frags or len(session["fragments"]) != total_frags:
                    session["total_frags"] = total_frags
                    session["fragments"] = [None] * total_frags
                session["mode"] = "xor" if is_xor else None
                session["start_time"] = now
                session["state"] = "REASSEMBLING"
                session["expected_hashes"] = exp_hashes
                session["fragments"][0] = raw_f1
                session["obu_id"] = obu_id_str
                session["f1_timestamp"] = f1_ts
                id_active_session[obu_id_str] = session_key
                id_session_meta[obu_id_str] = {"msg_id": msg_id, "f1_timestamp": f1_ts}
                print(f"[來自 {addr}] 車輛 {obu_id_str} F1 ECC 驗證通過，進入預備放行 (閃黃燈)，啟動 {PRUNING_TIMEOUT*1000:.0f}ms 計時器")

                # 回頭檢查 F1 之前就先到的分片
                import hashlib
                pre_f1 = session.pop("pre_f1", {})
                for s_idx in range(1, total_frags):
                    want = exp_hashes.get(s_idx + 1)
                    cands = list(pre_f1.get(s_idx + 1, []))
                    if session["fragments"][s_idx] is not None and session["fragments"][s_idx] not in cands:
                        cands.append(session["fragments"][s_idx])
                    match = next((c for c in cands if want is not None and hashlib.sha256(c).digest() == want), None)
                    if cands and match is None:
                        print(f"[防 DoS 注入攔截] 暫存之分片 {s_idx+1} 雜湊不符！丟棄偽造分片！")
                    session["fragments"][s_idx] = match
                session["pre_f1"] = {}

                if session["mode"] == "xor":
                    _try_xor_recovery(session_key, session, addr, sock, rsu_id=current_rsu)
                elif all(fragment is not None for fragment in session["fragments"]):
                    elapsed_reassembly = (time.time() - session["start_time"]) * 1000 if session["start_time"] else 0
                    print(f"[來自 {addr}] F1 最後到達，已收齊 ID為 {msg_id} 的所有分片 ({elapsed_reassembly:.2f}ms)")
                    packet = b''.join(session["fragments"])
                    _finalize_session(session_key, session, packet, addr, sock, rsu_id=current_rsu)
            else:
                print(f"[來自 {addr}] F1 ECC 驗證失敗，拒絕閃黃燈，清除無效暫存 (不封鎖聲稱之 ID: {obu_id_str})")
                del reassemble_buffer[session_key]
                return
        else:
            return

    # 收到後續分片 F2, F3...
    else:
        if seq_num < 1 or seq_num > total_frags:
            return

        if session["expected_hashes"] is None:
            _stash_pre_f1(session, seq_num, chunk_bytes)
            if session["start_time"] is None:
                session["start_time"] = time.time()
            print(f"[來自 {addr}] 收到ID為 {msg_id} 的分片 ({seq_num}/{total_frags})，F1 未到，暫存待驗。")
            return

        if total_frags != session["total_frags"]:
            return

        # Early-Drop 雜湊比對
        if session["expected_hashes"] is not None:
            import hashlib
            expected_h = session["expected_hashes"].get(seq_num)
            if expected_h is not None:
                calc_h = hashlib.sha256(chunk_bytes).digest()
                if calc_h != expected_h:
                    print(f"\n[防 DoS 注入攔截] 偽造分片 ({seq_num}/{total_frags})！雜湊不符，立即丟棄！")
                    return

        session["fragments"][seq_num - 1] = chunk_bytes
        if session["start_time"] is None:
            session["start_time"] = time.time()
            session["state"] = "REASSEMBLING"

        print(f"[來自 {addr}] 收到ID為 {msg_id} 的分片 ({seq_num}/{total_frags})。")

        if session["mode"] == "xor":
            _try_xor_recovery(session_key, session, addr, sock, rsu_id=current_rsu)
        else:
            if all(fragment is not None for fragment in session["fragments"]):
                elapsed_reassembly = (time.time() - session["start_time"]) * 1000 if session["start_time"] else 0
                print(f"[來自 {addr}] 已收齊 ID為 {msg_id} 的所有分片 ({elapsed_reassembly:.2f}ms)")
                packet = b''.join(session["fragments"])
                _finalize_session(session_key, session, packet, addr, sock, rsu_id=current_rsu)

def receive_data(sock):
    sock.settimeout(SOCKET_TIMEOUT)
    last_prune = 0.0
    try:
        while True:
            try:
                data, addr = sock.recvfrom(BUFFER_SIZE)
                process_fragment(data, addr, sock=sock)
            except socket.timeout:
                pass
            except Exception as e:
                print(f"[錯誤] 處理封包時發生例外，已丟棄該封包：{type(e).__name__}: {e}")
            if time.time() - last_prune >= PRUNE_INTERVAL:
                prune_expired_sessions()
                last_prune = time.time()

    except KeyboardInterrupt:
        print("\nRSU 已手動關閉")
    finally:
        sock.close()

if __name__ == "__main__":
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((RSU_IP, RSU_PORT))
    print(f"RSU啟動，正在監聽 {RSU_PORT}")
    receive_data(sock)