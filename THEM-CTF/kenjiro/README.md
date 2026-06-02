# Kenjiro's notes

**Author:** UGOTTHEBIGL
**Challenge author:** L4ȥ3x
**CTF:** THEM?! CTF 2026
**Category:** Forensics
**Description:** *"can you find the online notes !?"*
**Flag:** `THEM?!CTF{vol3_w1th_k33pass_cv3}`

**Challenge file:** `sphinx.mem` (~1 GB) — distributed by the CTF, not redistributed here.
SHA-256: `613a3d80a848f3649c1a07d1039d806ab249e8a662315421ec74db31d11d56fc`

---

The challenge gives you a single file, `sphinx.mem`, a ~1 GB Windows memory image (a VMware snapshot
of a running VM). The only hint is the prompt, *"can you find the online notes !?"*, so the goal is
to dig through RAM and figure out where the user kept their notes. It's a memory forensics
challenge, so the work is done with Volatility 3 (vol3) plus a bit of manual carving.

> The challenge author, L4ȥ3x, asked me to write this one up for the server. The intended solution relies on
> a KeePass CVE that doesn't actually work on the released capture (covered below), so this documents
> the path that does.

## Triage

First I listed the processes:

```
vol -q -f sphinx.mem windows.pslist
```

Mostly normal Windows stuff, but KeePass is open, along with Edge/PowerShell/OneDrive. KeePass is
the obvious lead so I went after that.

Its database file shows up in `filescan` with a deliberately weird name, worth noting for later:

```
vol -q -f sphinx.mem windows.filescan | grep -i kdbx
# ...\Users\student\Documents\important\vQM3mhQH.kdbx
```

## The intended bug (doesn't work here)

KeePass 2.x has CVE-2023-32784. When you type the master password it leaves bits of it behind in
memory, one per keystroke, like `●a` then `●●s` then `●●●s`, so you can scan the dump and rebuild it
(the first char never leaks so you bruteforce that one). That's the intended path.

It doesn't work on this dump though. Those fragments are temporary and the GC cleared them before
the snapshot was taken. I grepped the whole image and there isn't a single `●●` left, so the PoC
just returns garbage.

## What actually works

KeePass was unlocked when the snapshot was taken, so the database was already decrypted and sitting
in memory. That means you don't need the master password, you can just take the decrypted DB.

The catch is KeePass keeps that decrypted DB gzip compressed in memory, so a strings/grep search
won't find it. A gzip stream starts with `1f 8b 08`, so you scan the dump for that, try to
decompress each hit, and keep the one that turns out to be the KeePass DB:

```python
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
```

That writes `db.xml`, the full decrypted database.

Side note since the author asked: you can pull the kdbx with vol3's `dumpfiles`, but that gives the
encrypted file (you'd still need the master password), and it's paged out here so it just comes back
as zeros. The script works on the raw bytes and grabs the decrypted version instead.

## Passwords are still encrypted inside the decrypted DB

A decrypted DB doesn't mean plaintext passwords. KeePass has two layers:

- The master password locks the whole file (already gone, since it was unlocked).
- On top of that it keeps each password encrypted in memory with Salsa20 (called in-memory
  protection).

So in `db.xml` the titles/urls/usernames are readable, but the passwords look like:

```
<Value>not the flag </Value>
<Value Protected="True">/CUj6Mo7swYvz4n9X3OhGac/Ag8v+s0=</Value>
```

That's the entry named "not the flag", still encrypted.

## Getting the key

The Salsa20 key (ProtectedStreamKey) is stored in the kdbx header, which is also in the dump. The
header is straightforward: after the magic bytes `03 d9 a2 9a 67 fb 4b b5` it's a list of fields
laid out as `[id][length][data]`. Field 8 is the key:

```python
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
```

Gives `2ccd1480...cf840676`.

## Decrypt

With the encrypted password and the key, SHA256 the key to get the Salsa20 key and decrypt:

```python
import hashlib, base64
from Crypto.Cipher import Salsa20

psk   = bytes.fromhex("2ccd14807140ac6840ab2337a0781a38d7db63a6cca54611ed35f99ecf840676")
key   = hashlib.sha256(psk).digest()
nonce = bytes.fromhex("E830094B97205D2A")

c = Salsa20.new(key=key, nonce=nonce)
print(c.decrypt(base64.b64decode("/CUj6Mo7swYvz4n9X3OhGac/Ag8v+s0=")))
```

Output:

```
sup3r_sup3r_secret_0214
```

The two default KeePass sample entries decrypt to `12345` and `Password` (the known defaults),
which confirms the key and order are right.

## The online notes

The password is named "not the flag", so back to the prompt, "online notes". The kdbx file from the
start had a random 8-char name, `vQM3mhQH`, which matches the format of a Pastebin id, and the notes
theme lines up. So:

```
pastebin.com/vQM3mhQH
```

It's a password-locked paste. Unlock it with `sup3r_sup3r_secret_0214` and the paste is the flag:

```
THEM?!CTF{vol3_w1th_k33pass_cv3}
```

## tldr

- KeePass is open, and its DB file (`vQM3mhQH.kdbx`) has a deliberately weird name.
- The intended CVE-2023-32784 is a dead end here (the password fragments were GC'd).
- KeePass was unlocked though, so the decrypted DB is in memory gzip compressed. Sweep for
  `1f 8b 08` and inflate it.
- The passwords inside are still Salsa20 encrypted, but the key is in the kdbx header in the same dump.
- Grab the key, decrypt, get `sup3r_sup3r_secret_0214`.
- The kdbx filename is the Pastebin id. Unlock the paste with that password to get the flag.

## Files

The scripts from the writeup, ready to run (drop `sphinx.mem` in the same folder, `pip install pycryptodome`):

- [`find_decrypted_db.py`](find_decrypted_db.py) — sweep memory for the gzip'd decrypted DB, write `db.xml`
- [`find_key.py`](find_key.py) — pull the Salsa20 `ProtectedStreamKey` from the KDBX header
- [`decrypt_keepass.py`](decrypt_keepass.py) — all of the above + the Salsa20 decrypt → the password
