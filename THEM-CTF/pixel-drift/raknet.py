# Faithful port of RakNet (open.mp/SA-MP legacy) BitStream reader + reliability layer parse.
def BITS_TO_BYTES(b): return (b+7)>>3

class BitStream:
    def __init__(self, data):
        self.data = bytes(data)
        self.readOffset = 0
        self.numberOfBitsUsed = len(self.data)*8
    def GetNumberOfUnreadBits(self):
        return self.numberOfBitsUsed - self.readOffset
    def ReadBits(self, numberOfBitsToRead, alignBitsToRight=True):
        if numberOfBitsToRead<=0: return None
        if self.GetNumberOfUnreadBits() < numberOfBitsToRead: return None
        out = bytearray(BITS_TO_BYTES(numberOfBitsToRead))
        offset=0
        readOffset=self.readOffset
        data=self.data
        nbits=numberOfBitsToRead
        readOffsetMod8 = readOffset & 7
        while nbits>0:
            v = (data[readOffset>>3] << readOffsetMod8) & 0xFF
            out[offset] |= v
            if readOffsetMod8>0 and nbits > 8-readOffsetMod8:
                out[offset] |= (data[(readOffset>>3)+1] >> (8-readOffsetMod8)) & 0xFF
            nbits -= 8
            if nbits<0:
                if alignBitsToRight:
                    out[offset] = (out[offset] >> (-nbits)) & 0xFF
                readOffset += 8+nbits
            else:
                readOffset += 8
            offset+=1
        self.readOffset = readOffset
        return bytes(out)
    def ReadBit(self):
        b=self.ReadBits(1)
        if b is None: return None
        return (b[0]&1)
    def ReadUInt(self, nbytes):
        b=self.ReadBits(nbytes*8)
        if b is None: return None
        return int.from_bytes(b[:nbytes],'little')
    def ReadCompressed(self, sizeBits, unsignedData=True):
        # port of BitStream::ReadCompressed
        size=sizeBits
        currentByte=(size>>3)-1
        out=bytearray(size>>3)
        byteMatch = 0 if unsignedData else 0xFF
        halfByteMatch = 0 if unsignedData else 0xF0
        while currentByte>0:
            b=self.ReadBit()
            if b is None: return None
            if b:
                out[currentByte]=byteMatch
                currentByte-=1
            else:
                r=self.ReadBits((currentByte+1)<<3)
                if r is None: return None
                for k in range((currentByte+1)):
                    out[k]=r[k]
                return int.from_bytes(out,'little')
        if self.readOffset+1 > self.numberOfBitsUsed: return None
        b=self.ReadBit()
        if b is None: return None
        if b:
            r=self.ReadBits(4)
            if r is None: return None
            out[currentByte]=(r[0] | halfByteMatch)&0xFF
        else:
            r=self.ReadBits(8)
            if r is None: return None
            out[currentByte]=r[0]
        return int.from_bytes(out,'little')
    def AlignReadToByteBoundary(self):
        if self.readOffset:
            self.readOffset += 8 - (((self.readOffset-1)&7)+1)
    def ReadAlignedBytes(self, n):
        self.AlignReadToByteBoundary()
        if self.GetNumberOfUnreadBits() < n*8: return None
        start=self.readOffset>>3
        out=self.data[start:start+n]
        self.readOffset += n*8
        return out

# Reliability enum (LEGACY +6)
UNRELIABLE=6; UNRELIABLE_SEQUENCED=7; RELIABLE=8; RELIABLE_ORDERED=9; RELIABLE_SEQUENCED=10

class Msg:
    __slots__=('messageNumber','reliability','orderingChannel','orderingIndex','data')

def parse_rangelist(bs):
    # DS_RangeList::Deserialize - read count (compressed u16), then ranges
    count = bs.ReadCompressed(16, True)
    if count is None: return None
    ranges=[]
    for i in range(count):
        maxEqualToMin = bs.ReadBit()
        if maxEqualToMin is None: return None
        minIndex = bs.ReadUInt(4)  # range_type = MessageNumberType? Actually unsigned int in DS_RangeList for samp? assume 4
        if minIndex is None: return None
        if maxEqualToMin:
            maxIndex=minIndex
        else:
            maxIndex=bs.ReadUInt(4)
            if maxIndex is None: return None
        ranges.append((minIndex,maxIndex))
    return ranges

def parse_datagram(payload):
    """payload = decrypted bytes (without checksum byte). Returns (hasAcks, acks, [Msg...])"""
    bs=BitStream(payload)
    hasAcks=bs.ReadBit()
    acks=None
    if hasAcks:
        acks=parse_rangelist(bs)
    msgs=[]
    while True:
        if bs.GetNumberOfUnreadBits() < 16:
            break
        m=Msg()
        m.messageNumber=bs.ReadUInt(2)
        rel=bs.ReadBits(4)
        if rel is None: break
        m.reliability=rel[0]
        m.orderingChannel=0; m.orderingIndex=0
        if m.reliability in (UNRELIABLE_SEQUENCED, RELIABLE_SEQUENCED, RELIABLE_ORDERED):
            oc=bs.ReadBits(5)
            if oc is None: break
            m.orderingChannel=oc[0]
            m.orderingIndex=bs.ReadUInt(2)
        isSplit=bs.ReadBit()
        if isSplit is None: break
        if isSplit:
            # split packet handling (we just note it)
            splitId=bs.ReadUInt(2)
            splitIndex=bs.ReadCompressed(32,True)
            splitCount=bs.ReadCompressed(32,True)
            length=bs.ReadCompressed(16,True)
            if length is None: break
            data=bs.ReadAlignedBytes(BITS_TO_BYTES(length))
            m.data=data
            m.reliability=('SPLIT',m.reliability,splitId,splitIndex,splitCount)
            msgs.append(m)
            continue
        length=bs.ReadCompressed(16,True)
        if length is None or length==0: break
        nbytes=BITS_TO_BYTES(length)
        if nbytes >= 4096: break
        data=bs.ReadAlignedBytes(nbytes)
        if data is None: break
        m.data=data
        msgs.append(m)
    return hasAcks, acks, msgs
