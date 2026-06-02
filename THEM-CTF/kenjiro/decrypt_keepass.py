#!/usr/bin/env python3
# Recover the KeePass *entry* password from an UNLOCKED-KeePass memory image.
# No master password / no CVE needed: when KeePass is unlocked it keeps the
# decrypted database (gzip-compressed) AND the inner-stream key both in RAM.
#   deps: pip install pycryptodome
import zlib, re, hashlib, base64
from Crypto.Cipher import Salsa20

IMG = "sphinx.mem"
data = open(IMG, "rb").read()

# 1) find the gzip blob that inflates to the KeePass inner XML
xml = None
for m in re.finditer(b"\x1f\x8b\x08", data):                       # gzip magic
    try:
        out = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data[m.start():m.start()+300000])
    except Exception:
        continue
    if b"<KeePassFile" in out or b"not the flag" in out:
        xml = out.decode("utf-8", "replace")
        print(f"[+] KeePass XML inflated from gzip @ offset {m.start()}")
        break
assert xml, "KeePass XML not found in memory"

# 2) pull the ProtectedStreamKey out of the KDBX header (also resident in RAM)
h = data.find(bytes.fromhex("03d9a29a67fb4bb5"))                   # KDBX 3.1 signature
p, psk = h + 12, None                                              # skip 8-byte sig + 4-byte version
while True:                                                        # walk header TLV fields
    fid = data[p]; ln = int.from_bytes(data[p+1:p+3], "little"); val = data[p+3:p+3+ln]; p += 3 + ln
    if fid == 8:  psk = val                                        # field 8  = ProtectedStreamKey
    if fid == 10: assert int.from_bytes(val, "little") == 2        # field 10 = 2 -> Salsa20
    if fid == 0:  break                                            # field 0  = end of header
print(f"[+] ProtectedStreamKey = {psk.hex()}")

# 3) Salsa20-decrypt every Protected="True" value, in document order (one continuous keystream)
key    = hashlib.sha256(psk).digest()
nonce  = bytes.fromhex("E830094B97205D2A")                        # KeePass's fixed Salsa20 IV
cipher = Salsa20.new(key=key, nonce=nonce)
print("[+] decrypted protected values:")
for b64 in re.findall(r'<Value Protected="True">([^<]+)</Value>', xml):
    print("   ->", cipher.decrypt(base64.b64decode(b64)).decode("utf-8", "replace"))
# expected: sup3r_sup3r_secret_0214 , 12345 , Password
# (the 12345 / Password sample defaults confirm key + nonce + order are correct)
