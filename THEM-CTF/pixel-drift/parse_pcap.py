import struct, collections

def read_pcapng(path):
    """Minimal pcapng parser -> list of (ts, raw_packet_bytes)."""
    data = open(path,'rb').read()
    pkts = []
    off = 0
    linktype = 1  # ethernet default
    n = len(data)
    while off + 8 <= n:
        block_type = struct.unpack_from('<I', data, off)[0]
        block_len  = struct.unpack_from('<I', data, off+4)[0]
        if block_len < 12 or off+block_len > n:
            # maybe big-endian SHB
            break
        body = data[off+8: off+block_len-4]
        if block_type == 0x0A0D0D0A:
            pass  # SHB
        elif block_type == 0x00000001:  # Interface Description Block
            linktype = struct.unpack_from('<H', body, 0)[0]
        elif block_type in (0x00000006, 0x00000003):  # EPB or simple
            if block_type == 0x00000006:
                # interface id, ts_high, ts_low, caplen, origlen
                iface, tsh, tsl, caplen, origlen = struct.unpack_from('<IIIII', body, 0)
                pdata = body[20:20+caplen]
                ts = (tsh<<32 | tsl)
            else:
                origlen = struct.unpack_from('<I', body, 0)[0]
                pdata = body[4:4+origlen]
                ts = 0
            pkts.append((ts, linktype, pdata))
        off += block_len
    return pkts

def parse_udp(linktype, raw):
    """Return (src_ip, sport, dst_ip, dport, payload) or None."""
    # linktype 1 = Ethernet
    if linktype == 1:
        if len(raw) < 14: return None
        eth_type = struct.unpack_from('>H', raw, 12)[0]
        l3 = raw[14:]
        if eth_type != 0x0800: return None
    else:
        l3 = raw
    if len(l3) < 20: return None
    ver_ihl = l3[0]
    if (ver_ihl>>4)!=4: return None
    ihl = (ver_ihl&0xf)*4
    proto = l3[9]
    if proto != 17: return None  # UDP
    src = '.'.join(str(b) for b in l3[12:16])
    dst = '.'.join(str(b) for b in l3[16:20])
    l4 = l3[ihl:]
    if len(l4) < 8: return None
    sport, dport, ulen = struct.unpack_from('>HHH', l4, 0)
    payload = l4[8:]
    return (src, sport, dst, dport, payload)

pkts = read_pcapng('output.pcapng')
print("total blocks parsed as packets:", len(pkts))

flows = collections.Counter()
samp_opcodes = collections.Counter()
nonsamp = []
sizes = collections.Counter()
udps=[]
for ts, lt, raw in pkts:
    u = parse_udp(lt, raw)
    if not u: 
        continue
    src,sp,dst,dp,pl = u
    udps.append((ts,src,sp,dst,dp,pl))
    flows[(src,sp,dst,dp)] += 1
    sizes[len(pl)] += 1
    if pl[:4]==b'SAMP':
        # opcode is at offset 10 (after SAMP + 4 ip + 2 port)
        op = pl[10:11]
        samp_opcodes[op]+=1
    else:
        nonsamp.append((ts,src,sp,dst,dp,pl))

print("UDP packets:", len(udps))
print("\n=== Flows ===")
for f,c in flows.most_common():
    print(f, c)
print("\n=== Payload size distribution (top 20) ===")
for s,c in sizes.most_common(20):
    print(f"len={s}: {c}")
print("\n=== SAMP opcodes ===")
for op,c in samp_opcodes.most_common():
    print(repr(op), c)
print("\n=== Non-SAMP UDP packets:", len(nonsamp))
for ts,src,sp,dst,dp,pl in nonsamp[:10]:
    print(f"  {src}:{sp}->{dst}:{dp} len={len(pl)} head={pl[:32].hex()}")
