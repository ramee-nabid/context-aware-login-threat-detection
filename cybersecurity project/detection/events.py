
def make_event(
    username,
    success,
    ip_address,
    device_id,
    timestamp
):

    return {
        "username": username or "unknown",
        "timestamp": timestamp,
        "ip_address": ip_address or "unknown",
        "device_id": device_id or "unknown",
        "success": bool(success)
    }

