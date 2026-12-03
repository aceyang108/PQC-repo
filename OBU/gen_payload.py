import time, random, json, hashlib

def format_temporary_id(obu_id):
    """轉成 4 字元的 J2735 TemporaryID"""
    if isinstance(obu_id, bytes):
        if len(obu_id) == 4:
            return obu_id.decode('latin-1')
        obu_id = obu_id.decode('utf-8', errors='ignore')

    s = str(obu_id)
    if len(s) == 4:
        return s

    alnum = ''.join(c for c in s if c.isalnum())
    if len(alnum) >= 4:
        return alnum[:4]
    elif len(alnum) > 0:
        return alnum.ljust(4, '0')
    else:
        return hashlib.sha256(s.encode('utf-8')).hexdigest()[:4]

def generate_srm_payload(obu_id, intersection_id=1, approach_id=1, speed_kmh=60.0, heading_deg=90.0, lat=22.628012, lon=120.295217, sim_time=None):
    """產生 SAE J2735 SRM 請求 payload"""
    now = sim_time if sim_time is not None else time.time()
    dsecond = int((now % 60) * 1000)

    lat_int = int(lat * 1e7)
    lon_int = int(lon * 1e7)

    speed_mps = speed_kmh / 3.6
    speed_raw = min(8190, int(speed_mps / 0.02))

    heading_raw = int((heading_deg % 360) / 0.0125)

    srm_data = {
        "msgID": 29,
        "second": dsecond,
        "sequenceNumber": random.randint(0, 127),
        "requests": [
            {
                "request": {
                    "id": {"id": intersection_id},
                    "requestID": 1,
                    "requestType": 1,
                    "inBoundLane": {"approach": approach_id}
                }
            }
        ],
        "requestor": {
            "id": {"entityID": format_temporary_id(obu_id)},
            "type": {"role": 14, "request": 14},
            "position": {
                "position": {"lat": lat_int, "long": lon_int},
                "speed": {"speed": speed_raw, "transmisson": 2},
                "heading": heading_raw
            }
        },
        "full_timestamp": now
    }
    return srm_data

def extract_pure_j2735_message(payload_data):
    return {k: v for k, v in payload_data.items() if k not in ("msgID", "full_timestamp")}

def to_message_frame(payload_data):
    msg_id = payload_data.get("msgID", 29)
    pure_val = extract_pure_j2735_message(payload_data)
    return {"messageId": msg_id, "value": pure_val}

def generate_bsm_payload(obu_id):
    """產生舊版 BSM payload"""
    lat = round(random.uniform(22.60, 22.70), 7)
    lon = round(random.uniform(120.20, 120.30), 7)
    dsecond = int((time.time() % 60) * 1000)

    bsm_data = {
        "msgID": 20,
        "stationID": obu_id,
        "bsecMark": dsecond,
        "full_timestamp": time.time(),
        "coreData": {
            "msgCnt": random.randint(0, 127),
            "lat": lat,
            "long": lon,
            "elev": 15.5,
            "accuracy": {"semiMajor": 2, "semiMinor": 2},
            "transmission": "forward",
            "speed": round(random.uniform(0, 80), 2),
            "heading": random.randint(0, 360),
            "brakes": {"wheelBrakes": "0000", "abs": "unavailable"}
        }
    }
    return bsm_data