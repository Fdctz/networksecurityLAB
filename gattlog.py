import struct
from scapy.layers.bluetooth import ATT_Hdr
from scapy.layers.bluetooth4LE import BTLE, BTLE_ADV_IND, BTLE_CONNECT_REQ
from scapy.utils import rdpcap

TARGET_UUID_LE = bytes.fromhex("6e400001b5a3f393e0a9e50e24dc4179")[::-1]


def extract(packets):
    adv_addr = None
    conn_aa = None
    log_handle = None
    chunks = {}

    for pkt in packets:
        if BTLE not in pkt:
            continue

        if BTLE_ADV_IND in pkt:
            adv_raw = bytes(pkt[BTLE_ADV_IND])
            if b"ENV-MeetingRoom" in adv_raw:
                adv_addr = str(pkt[BTLE_ADV_IND].AdvA).lower()

        elif adv_addr is not None and BTLE_CONNECT_REQ in pkt:
            req = pkt[BTLE_CONNECT_REQ]
            if str(req.AdvA).lower() == adv_addr:
                if req.AA is not None:
                    conn_aa = req.AA
                else:
                    conn_aa = pkt[BTLE].access_addr

        elif conn_aa is not None and pkt[BTLE].access_addr == conn_aa and ATT_Hdr in pkt:
            raw = bytes(pkt[ATT_Hdr])
            if len(raw) == 0:
                continue

            op = raw[0]

            if op == 0x09 and len(raw) >= 2:
                step = raw[1]
                i = 2
                while i + step <= len(raw):
                    entry = raw[i : i + step]
                    if step >= 21 and entry[5:21] == TARGET_UUID_LE:
                        log_handle = struct.unpack("<H", entry[3:5])[0]
                    i = i + step

            elif op == 0x1B and len(raw) >= 5:
                handle = struct.unpack("<H", raw[1:3])[0]
                if log_handle is None or handle == log_handle:
                    seq = struct.unpack("<H", raw[3:5])[0]
                    data = raw[5:]
                    chunks[seq] = data

    ordered_keys = sorted(chunks.keys())
    result = b""
    for k in ordered_keys:
        result = result + chunks[k]

    return result.decode("utf-8", errors="replace")


def readcap(filename):
    packets = rdpcap(filename)
    return extract(packets)


if __name__ == "__main__":
    output = readcap("/Users/federicocotza/Downloads/capture-5-3.pcap")
    print(output)