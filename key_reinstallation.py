from scapy.all import Dot11, Dot11QoS, rdpcap

pcap_path = "/Users/federicocotza/Downloads/capture-5-2.pcap"
form_path = "/Users/federicocotza/Downloads/expense-form.txt"

def get_ccmp_body(raw):
    if len(raw) < 10 or not (raw[3] & 0x20):
        return None
    return raw[8:]

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

packets = rdpcap(pcap_path)
with open(form_path, "rb") as f:
    form_data = f.read()

# save only the protected frames that i need (206 e 455 have the same TA e PN)
frames = {}
for i, pkt in enumerate(packets, 1):
    if pkt.haslayer(Dot11):
        dot11 = pkt[Dot11]
        if dot11.FCfield & 0x40:
            payload = bytes(pkt[Dot11QoS].payload) if pkt.haslayer(Dot11QoS) else bytes(dot11.payload)
            body = get_ccmp_body(payload) or get_ccmp_body(payload[:-4])
            if body:
                frames[i] = body

c206 = frames[206]
c455 = frames[455]

# c1 ^ c2 delete the keystream reused
diff = xor(c206, c455)

off_pkt = 165
off_form = 117
n = 80

known = form_data[off_form : off_form + n]
recovered = xor(diff[off_pkt : off_pkt + n], known)

print(recovered.decode("latin-1", errors="replace"))