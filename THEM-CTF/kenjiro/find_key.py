data = open("sphinx.mem", "rb").read()

h = data.find(bytes.fromhex("03d9a29a67fb4bb5"))
p = h + 12

while True:
    fid = data[p]
    ln = int.from_bytes(data[p+1:p+3], "little")
    val = data[p+3:p+3+ln]
    p += 3 + ln
    if fid == 8:
        print("ProtectedStreamKey:", val.hex())
    if fid == 0:
        break
