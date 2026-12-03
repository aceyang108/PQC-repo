import struct, math, hashlib

# XOR 模式常數
XOR_MODE_FLAG = 0x80
PARITY_SEQ = 0
F1_MAX_XOR_UDP = 720 # F1 UDP 長度上限

try:
    from OBU.fragment import MAX_UDP, APP_HDR, MAX_CHUNK
except ImportError:
    MAX_UDP = 1400
    APP_HDR = 4
    MAX_CHUNK = MAX_UDP - APP_HDR

def _pad(block: bytes, length: int) -> bytes:
    return block + b'\x00' * (length - len(block))

def get_auth_len(packet: bytes) -> int:
    """算 F1 輕量認證區段長度"""
    if len(packet) < 2:
        return len(packet)
    msg_len = struct.unpack('!H', packet[:2])[0]
    ecc_offset = 2 + msg_len
    if len(packet) < ecc_offset + 1:
        return len(packet)
    ecc_sig_len = struct.unpack('!B', packet[ecc_offset : ecc_offset + 1])[0]
    auth_len = 2 + msg_len + 1 + ecc_sig_len + 8 + 1 + 33 + 32 + 32
    return min(auth_len, len(packet))

def _xor_layout(packet_or_len):
    """計算 XOR 分片佈局，回傳 (f1_raw_size, n_heavy, heavy_block_len)"""
    if isinstance(packet_or_len, (bytes, bytearray)):
        total_len = len(packet_or_len)
        f1_raw_size = get_auth_len(packet_or_len)
    else:
        total_len = int(packet_or_len)
        f1_raw_size = min(540, total_len)

    heavy_total = total_len - f1_raw_size
    if heavy_total <= 0:
        return f1_raw_size, 0, 0

    for n_heavy in range(2, 16):
        heavy_block = math.ceil(heavy_total / n_heavy)
        if heavy_block <= MAX_CHUNK:
            return f1_raw_size, n_heavy, heavy_block
    raise ValueError(f"[fec] 無法在 XOR 模式下佈局 {total_len}B 封包")


def make_fragments_xor(packet: bytes, msg_id: int):
    """將封包切為 F1 + 重量分片 F2..FN，並計算修復片 FP = XOR(F2..FN)"""
    total_len = len(packet)
    f1_raw_size, n_heavy, heavy_block_len = _xor_layout(packet)
    n_data = 1 + n_heavy
    total_wire = (n_data & 0x7F) | XOR_MODE_FLAG

    f1_raw = packet[:f1_raw_size]
    heavy = packet[f1_raw_size:]

    heavy_frags = []
    for i in range(n_heavy):
        s = i * heavy_block_len
        e = min(s + heavy_block_len, len(heavy))
        heavy_frags.append(heavy[s:e] if s < len(heavy) else b'')

    # F1 雜湊承諾
    hashes = struct.pack('!B', n_heavy)
    for chunk in heavy_frags:
        hashes += hashlib.sha256(chunk).digest()
    f1_with_commitment = hashes + f1_raw

    data_packets = []

    f1_pkt = struct.pack('!BBH', 1, total_wire, msg_id) + f1_with_commitment
    assert len(f1_pkt) <= MAX_UDP, (f"[fec] F1 超過 MTU ({len(f1_pkt)}B > {MAX_UDP}B)")
    assert len(f1_pkt) <= F1_MAX_XOR_UDP, (f"[fec] F1 超過輕量上限 ({len(f1_pkt)}B > {F1_MAX_XOR_UDP}B)")
    data_packets.append(f1_pkt)

    for i, chunk in enumerate(heavy_frags):
        seq = i + 2
        pkt = struct.pack('!BBH', seq, total_wire, msg_id) + chunk
        assert len(pkt) <= MAX_UDP, (f"[fec] F{seq} 超過 MTU ({len(pkt)}B > {MAX_UDP}B)")
        data_packets.append(pkt)

    # 計算 FP
    parity_packet = None
    if n_heavy > 0 and len(heavy) > 0:
        parity = bytearray(heavy_block_len)
        for chunk in heavy_frags:
            padded = _pad(chunk, heavy_block_len)
            for j, b in enumerate(padded):
                parity[j] ^= b

        fp_payload = struct.pack('!II', len(heavy), heavy_block_len) + bytes(parity)
        fp_pkt = struct.pack('!BBH', PARITY_SEQ, total_wire, msg_id) + fp_payload
        assert len(fp_pkt) <= MAX_UDP, (f"[fec] FP 超過 MTU ({len(fp_pkt)}B > {MAX_UDP}B)")
        parity_packet = fp_pkt

    return data_packets, parity_packet

def send_fragment_xor(sock, msg_id: int, packet: bytes, dst: tuple):
    """以 XOR 模式切片並送出分片與 FP"""
    data_pkts, fp_pkt = make_fragments_xor(packet, msg_id)
    n = len(data_pkts)

    for i, pkt in enumerate(data_pkts):
        label = "F1(輕量)" if i == 0 else f"F{i+1}(重量)"
        sock.sendto(pkt, dst)
        print(f"  [XOR] {label}  {len(pkt)}B / {MAX_UDP}B")

    if fp_pkt is not None:
        sock.sendto(fp_pkt, dst)
        print(f"  [XOR] FP(修復)  {len(fp_pkt)}B / {MAX_UDP}B")
    print()


def recover_xor_heavy(received_heavy: dict, parity_payload: bytes,
                      n_heavy: int, f1_raw: bytes) -> bytes:
    """用 FP 還原遺失的那片重量分片並組回原封包"""
    if len(received_heavy) != n_heavy - 1:
        return None
    if len(parity_payload) < 8:
        return None

    heavy_total = struct.unpack('!I', parity_payload[0:4])[0]
    block_len = struct.unpack('!I', parity_payload[4:8])[0]
    xor_data = bytearray(parity_payload[8: 8 + block_len])

    if len(xor_data) < block_len:
        return None

    for blk in received_heavy.values():
        padded = _pad(blk, block_len)
        for j in range(block_len):
            xor_data[j] ^= padded[j]

    missing_idx = next(i for i in range(n_heavy) if i not in received_heavy)

    all_blocks = dict(received_heavy)
    all_blocks[missing_idx] = bytes(xor_data)

    heavy_raw = b''.join(all_blocks[i] for i in range(n_heavy))[:heavy_total]

    return f1_raw + heavy_raw
