import socket
import struct
import zlib

key_prefix = bytes.fromhex("4ccaca85f9fb61")

suffix_le = bytes.fromhex("90e99d6e")
suffix_be = bytes.fromhex("5d5e2aa3")

frames = [
    bytes.fromhex("4dd4cad775f129545a9967"),
    bytes.fromhex("4cd4cad775f129e051eec1"),
    bytes.fromhex("4eebca0d3b6f8a4059ad30"),
    bytes.fromhex("4cebca0d3b6f8a694832a7"),
]

host = "0.0.0.0"
port = 9101
cmd_handle = "0x0037"
unlock_opcode = 0x01
counter = 100


def xor(a, b):
    out = bytearray()
    for i in range(len(b)):
        out.append(a[i] ^ b[i])
    return bytes(out)


def find_key():
    for mode, suf in [("LE", suffix_le), ("BE", suffix_be)]:
        k = key_prefix + suf
        ok = True
        for f in frames:
            plain = xor(f, k)
            body = plain[:7]
            crc_bytes = plain[7:11]
            calc_crc = zlib.crc32(body) & 0xFFFFFFFF
            if mode == "LE":
                pkt_crc = struct.unpack("<I", crc_bytes)[0]
            else:
                pkt_crc = struct.unpack(">I", crc_bytes)[0]
            if calc_crc != pkt_crc:
                ok = False
        if ok:
            return k, mode
    return None, None


def make_frame(challenge, cnt, k, mode):
    cnt_bytes = struct.pack("<H", cnt)
    body = bytes([unlock_opcode]) + cnt_bytes + challenge
    crc = zlib.crc32(body) & 0xFFFFFFFF
    if mode == "LE":
        crc_bytes = struct.pack("<I", crc)
    else:
        crc_bytes = struct.pack(">I", crc)
    plain = body + crc_bytes
    return xor(plain, k)


key, crc_mode = find_key()

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((host, port))
s.listen(5)
print("Listening on port:", port)

while True:
    conn, addr = s.accept()
    data = conn.recv(1024).decode("utf-8", errors="ignore").strip()
    if data != "":
        print("Recived:", data)
        parts = data.split()
        if len(parts) >= 3 and parts[0] == "NOTIFY":
            challenge = bytes.fromhex(parts[2])
            counter = counter + 1
            frame = make_frame(challenge, counter, key, crc_mode)
            msg = "WRITE " + cmd_handle + " " + frame.hex() + "\n"
            conn.sendall(msg.encode("utf-8"))
            print("Sent:", msg.strip())
            conn.recv(1024)
    conn.close()