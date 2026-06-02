import re, zlib

data = open("sphinx.mem", "rb").read()

for m in re.finditer(b"\x1f\x8b\x08", data):
    try:
        out = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data[m.start():m.start()+500000])
    except:
        continue
    if b"<KeePassFile" in out:
        print("found at offset", m.start())
        open("db.xml", "wb").write(out)
        break
