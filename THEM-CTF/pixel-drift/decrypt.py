import struct
from parse_pcap import read_pcapng, parse_udp

DEC_TABLE = [int(x) for x in open('decrypt_table.txt').read().split(',')]
PORT_XOR = (7777 ^ 0xCC) & 0xFF   # = 0xAD

def samp_decrypt(src):
    """Legacy SA-MP decrypt. src includes checksum at [0]. Returns (plaintext, ok)."""
    if len(src) < 1: return b'', False
    checksum = 0
    out = bytearray(len(src)-1)
    for i in range(1, len(src)):
        cur = src[i]
        if (i & 1) == 0:        # even index -> xor port
            cur ^= PORT_XOR
        cur = DEC_TABLE[cur]
        checksum ^= cur & 0xAA
        out[i-1] = cur
    ok = (src[0] == checksum)
    return bytes(out), ok

def load_udps():
    pkts = read_pcapng('output.pcapng')
    udps=[]
    for ts, lt, raw in pkts:
        u = parse_udp(lt, raw)
        if not u: continue
        udps.append((ts,)+u)
    return udps

if __name__=='__main__':
    udps=load_udps()
    GAME=[u for u in udps if (u[2]==54277 or u[4]==54277) and u[5][:4]!=b'SAMP']
    CS=[u for u in GAME if u[2]==54277]  # client->server
    SC=[u for u in GAME if u[4]==54277]  # server->client
    print(f"client->server: {len(CS)}, server->client: {len(SC)}")
    ok_count=0; fail=0
    for u in CS:
        pl=u[5]
        dec,ok=samp_decrypt(pl)
        if ok: ok_count+=1
        else: fail+=1
    print(f"C->S decrypt checksum OK: {ok_count}, FAIL: {fail}")
    # show a few decrypted len=73 / 78 payloads
    print("\n=== Decrypted samples (C->S) ===")
    shown={}
    for u in CS:
        pl=u[5]; L=len(pl)
        dec,ok=samp_decrypt(pl)
        if L in (73,78,77) and shown.get(L,0)<2:
            shown[L]=shown.get(L,0)+1
            print(f"len={L} ok={ok} | {dec.hex()}")

def analyze_sc():
    udps=load_udps()
    GAME=[u for u in udps if (u[2]==54277 or u[4]==54277) and u[5][:4]!=b'SAMP']
    SC=[u for u in GAME if u[4]==54277]
    print(f"\nServer->client: {len(SC)}")
    ok=fail=0
    import collections
    szc=collections.Counter()
    for u in SC:
        dec,k=samp_decrypt(u[5])
        if k: ok+=1
        else: fail+=1
        szc[len(u[5])]+=1
    print(f"S->C legacy decrypt checksum OK: {ok}, FAIL: {fail}")
    print("S->C size dist:", szc.most_common(12))
    print("\n=== Decrypted large S->C samples ===")
    shown=0
    for u in SC:
        if len(u[5])>=400:
            dec,k=samp_decrypt(u[5])
            print(f"wirelen={len(u[5])} ok={k}")
            print("  hex:", dec[:80].hex())
            print("  asc:", bytes(c if 32<=c<127 else 46 for c in dec[:80]).decode())
            shown+=1
            if shown>=5: break
