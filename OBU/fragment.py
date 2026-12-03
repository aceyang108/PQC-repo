import struct, time, hashlib, math

# 每片 UDP payload 上限 (含 4B header)
MAX_UDP = 1400
APP_HDR = 4
MAX_CHUNK = MAX_UDP - APP_HDR

def _min_fragments(total_len: int) -> int:
    """算在 MAX_UDP 下最少需要切幾片"""
    HASH_COMMIT_OVERHEAD = 32
    F1_BASE_OVERHEAD = 1
    F1_MAX_SINGLE = MAX_CHUNK - F1_BASE_OVERHEAD

    if total_len <= F1_MAX_SINGLE:
        return 1

    effective_per_extra_frag = MAX_CHUNK - HASH_COMMIT_OVERHEAD
    return 1 + math.ceil((total_len - F1_MAX_SINGLE) / effective_per_extra_frag)

def make_fragments(packet: bytes, msg_id: int = 1):
    """將封包切成不超過 MAX_UDP 的分片，並在 F1 開頭塞入後續分片的雜湊承諾"""
    total_len = len(packet)
    total_frags = _min_fragments(total_len)

    hash_commit_size = 1 + (total_frags - 1) * 32
    f1_max_content = MAX_CHUNK - hash_commit_size

    f1_content_len = min(f1_max_content, total_len)
    raw_chunks = [packet[:f1_content_len]]

    if total_frags > 1:
        remaining = packet[f1_content_len:]
        other_count = total_frags - 1
        chunk_size = math.ceil(len(remaining) / other_count)
        chunk_size = min(chunk_size, MAX_CHUNK)
        for i in range(other_count):
            start = i * chunk_size
            end = min(start + chunk_size, len(remaining))
            if start < len(remaining):
                raw_chunks.append(remaining[start:end])

    # 後續分片 SHA-256 雜湊承諾
    tail_hashes = struct.pack('!B', total_frags - 1)
    for chunk in raw_chunks[1:]:
        tail_hashes += hashlib.sha256(chunk).digest()

    f1_with_commitment = tail_hashes + raw_chunks[0]

    packets = []
    for i in range(total_frags):
        seq_num = i + 1
        chunk = f1_with_commitment if seq_num == 1 else raw_chunks[i]
        app_header = struct.pack('!BBH', seq_num, total_frags, msg_id)
        udp_pkt = app_header + chunk

        assert len(udp_pkt) <= MAX_UDP, (
            f"[fragment.py] 分片 {seq_num}/{total_frags} 超過 MTU "
            f"({len(udp_pkt)}B > {MAX_UDP}B) "
            f"total_len={total_len}, hash_commit={hash_commit_size}"
        )
        packets.append(udp_pkt)

    return packets


def send_fragment(sock, msg_id, packet, dst: tuple, duplicate_f1: bool = True):
    """切片送出；duplicate_f1=True 時尾巴多送一次 F1"""
    packets = make_fragments(packet, msg_id)
    total_frags = len(packets)

    for i, udp_packet in enumerate(packets):
        seq_num = i + 1
        sock.sendto(udp_packet, dst)
        print(f"  發送碎片 {seq_num}/{total_frags}，大小: {len(udp_packet)}B / {MAX_UDP}B 上限")

    if duplicate_f1 and total_frags > 0:
        sock.sendto(packets[0], dst)
        print(f"  發送碎片 1/{total_frags} [備用 F1]，大小: {len(packets[0])}B")

    print()