import struct, collections
from decrypt import load_udps, samp_decrypt
from raknet import parse_datagram, BitStream, BITS_TO_BYTES
ID_RPC=0x14

def decode_rpc(data):
    bs=BitStream(data); bs.readOffset=8
    rid=bs.ReadBits(8)
    if rid is None: return None
    rid=rid[0]
    nb=bs.ReadCompressed(32,True)
    if nb is None: return None
    raw=bs.ReadBits(nb,False)
    return rid,nb,raw

def get_sc_rpcs_timed():
    udps=load_udps()
    GAME=[u for u in udps if (u[2]==54277 or u[4]==54277) and u[5][:4]!=b'SAMP']
    SC=[u for u in GAME if u[4]==54277]
    out=[]
    order=0
    for u in SC:
        ts=u[0]
        h,a,msgs=parse_datagram(u[5])
        for m in msgs:
            if isinstance(m.reliability,tuple): continue
            if m.data and m.data[0]==ID_RPC:
                r=decode_rpc(m.data)
                if r:
                    out.append((order, ts, m.messageNumber, r[0], r[1], r[2]))
                    order+=1
    return out

if __name__=='__main__':
    rpcs=get_sc_rpcs_timed()
    creates=[r for r in rpcs if r[3]==44]
    moves=[r for r in rpcs if r[3]==99]
    print(f"creates(44)={len(creates)} moves(99)={len(moves)}")
    # per object id counts
    cre_ids=[struct.unpack_from('<H',r[5],0)[0] for r in creates]
    mov_ids=[struct.unpack_from('<H',r[5],0)[0] for r in moves]
    cc=collections.Counter(cre_ids); mc=collections.Counter(mov_ids)
    print("create count per id: distinct ids",len(cc),"max repeats",max(cc.values()),"ids with >1:",sum(1 for v in cc.values() if v>1))
    print("move count per id: distinct ids",len(mc),"max repeats",max(mc.values()),"ids with >1:",sum(1 for v in mc.values() if v>1))
    # full CreateObject parse: uint16 id,int32 model,vec3 pos,vec3 rot,float dd,uint8 nocamcol
    print("\n=== CreateObject full fields (first 6) ===")
    for r in creates[:6]:
        raw=r[5]
        oid,model=struct.unpack_from('<Hi',raw,0)
        px,py,pz,rx,ry,rz,dd=struct.unpack_from('<fffffff',raw,6)
        print(f"id={oid} model={model} pos=({px:.2f},{py:.2f},{pz:.2f}) rot=({rx:.2f},{ry:.2f},{rz:.2f}) dd={dd:.2f} rawlen={len(raw)}")
    # time span
    print("\ntime span (capture units):", rpcs[0][1], "->", rpcs[-1][1])
    # order of creates vs moves: are all creates first then moves? or interleaved?
    seq=''.join('C' if r[3]==44 else ('M' if r[3]==99 else '.') for r in rpcs)
    print("\nRPC type sequence (first 120):", seq[:120])
    print("transitions C->M and M->C:", seq.count('CM'), seq.count('MC'))
