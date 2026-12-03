import time, random, json
from OBU.gen_payload import format_temporary_id

def generate_ssm_payload(obu_id, intersection_id=1, approach_id=1, request_id=1, status=4, sim_time=None, sequence_number=1, prewarmed_rsus=None,
                         prewarm_ttl_s=None):
    """產生 SAE J2735 SSM 回條 (status: 4=granted, 5=rejected, 6=need_cert)"""
    now = sim_time if sim_time is not None else time.time()
    dsecond = int((now % 60) * 1000)

    ssm_data = {
        "msgID": 30,
        "second": dsecond,
        "sequenceNumber": random.randint(0, 127),
        "status": [
            {
                "sequenceNumber": 1,
                "id": {"id": intersection_id},
                "sigStatus": [
                    {
                        "requester": {
                            "id": {"entityID": format_temporary_id(obu_id)},
                            "request": request_id,
                            "sequenceNumber": sequence_number,
                            "role": 14
                        },
                        "inboundOn": {"approach": approach_id},
                        "status": status
                    }
                ]
            }
        ],
        "full_timestamp": now
    }
    if prewarmed_rsus:
        ssm_data["prewarmed_rsus"] = prewarmed_rsus
        if prewarm_ttl_s:
            ssm_data["prewarm_ttl_s"] = prewarm_ttl_s
    return ssm_data

def extract_pure_j2735_message(payload_data):
    return {k: v for k, v in payload_data.items() if k not in ("msgID", "full_timestamp", "prewarmed_rsus", "prewarm_ttl_s")}

def to_message_frame(payload_data):
    msg_id = payload_data.get("msgID", 30)
    pure_val = extract_pure_j2735_message(payload_data)
    return {"messageId": msg_id, "value": pure_val}
