# Bite

**Author:** UGOTTHEBIGL
**CTF:** THEM?! CTF 2026
**Category:** Forensics (Disk Image)
**Description:** *"Adooh cryptolocker nyerang laptop gwehj. Sekarang file di desktop ke encrypted semua. Before you get the flag, I want to apologize :("*
**Flag:** `THEM?!CTF{momen_ketika_bikin_challenge_4jam_sebelum_mulai_._mana_lama_banget_lagi_boot_windowsnya}`

**Challenge file:** `bite.ad1` (~788 MB) — distributed by the CTF, not redistributed here.
SHA-256: `20898845d8f51c0a7ece54c9f70fe97c477d297068f5aef067ba405a834c806a`

---

The challenge gives you `bite.ad1`, an 826 MB AccessData logical image, plus a netcat service at `45.130.164.173:30001` that quizzes you with ~35 forensics questions and only hands over the flag if you answer them all. So this is really a chain of mini-challenges: parse the AD1, recover artifacts, reverse the dropper + the Go ransomware it carries, decrypt one of the encrypted files on the desktop.

## Parsing the AD1

No FTK on hand and the public `pyad1` was sandboxed off, so I wrote my own parser. AD1 v4 layout:

- 512-byte segmented-file margin (`ADSEGMENTEDFILE`).
- `ADLOGICALIMAGE` header with chunk size, image-header length, image path.
- Per item: `5 × int64` (next-group, next-in-group, end-of-data, start-of-data, decompressed size) + `2 × uint32` (type, name length) + name + parent index + chunk-offset table + zlib chunks.
- Metadata is a linked list of `(next, category, key, value)` after each item's data.

Walked the tree and dumped everything: **5,280 files, 1,100 dirs, 1.78 GB** under `Users\felisa\` and `Windows\`. The AD1 stores an MD5 and SHA1 per file in its own metadata, so I matched the first few extractions against those to confirm the parser was byte-perfect.

A couple of gotchas the AD1 format throws:

- Item `type` is 0 / 1 (file), 5 (dir), or 2 (NTFS short-name alias or directory-index stub, sometimes 0-byte duplicates of a real file). A type-5 node also carries small NTFS index data you have to skip.
- NTFS named streams (`$DSC`) appear as children of a file, so the same path is both a file and a directory. I flattened those onto the parent (`sysmain.sdb.$DSC`).
- Chromium cache dirs (`index-dir`) appear as both a dir-item and a file-alias, the opposite way. Easiest fix is to decide directory-ness by "does this path have any children in the AD1 tree," not by item type alone.

## The phishing email

felisa's Thunderbird profile is under `AppData\Roaming\Thunderbird\Profiles\8kasam08.default-release\`. POP3 account talks to `192.168.18.2:1110` (Mailpit). Inbox has 98 messages, almost all newsletter decoys. The lure stands out:

```
From:    GameMaster Pro <support@gamemaster.pro>
Subject: Your FREE Aimbot License Key Inside!
Body:    "Your Bite Aimbot v2 license is ready.
          Download here: https://mega.nz/folder/N3lBVQQT#AeiSi9X_pkYU29Xxz4tAzg
          License key: SNK-EB1T3-ALPHA-2026"
```

Edge's History DB is marked corrupt by sqlite3, but `.recover` rebuilds it. Download id 8 in the `downloads` table:

```
target_path = C:\Users\felisa\Downloads\bite.zip
tab_url     = https://mega.nz/folder/N3lBVQQT#AeiSi9X_pkYU29Xxz4tAzg
start_time  = 2026-05-29 12:40:02 UTC
end_time    = 2026-05-29 12:40:05 UTC
```

## Stage 1: the dropper

`bite.exe` (not in the AD1 — has to be pulled separately) is a 2.2 MB MinGW C PE. `.text` is only 816 bytes and `.rdata` is 112. Three strings in `.rdata`:

```
%s\svchost.exe
e456bac6661a5c29
GCC: (GNU) 15-win32
```

The 16-char hex is an RC4 key. Imports are the standard resource chain: `FindResourceA`, `LoadResource`, `LockResource`, `SizeofResource`. Parsing the resource directory gives one entry: type `RCDATA`, ID `100`, 2,212,352 bytes of high-entropy data.

```python
import struct, zlib
data = open("bite.exe","rb").read()
# resource ID 100 lives at file offset 0x1258, size 2212352
blob = data[0x1258:0x1258+2212352]

S = list(range(256)); j = 0
key = b"e456bac6661a5c29"
for i in range(256):
    j = (j + S[i] + key[i % len(key)]) & 0xff
    S[i], S[j] = S[j], S[i]

i = j = 0; out = bytearray()
for b in blob:
    i = (i+1) & 0xff; j = (j+S[i]) & 0xff
    S[i], S[j] = S[j], S[i]
    out.append(b ^ S[(S[i]+S[j]) & 0xff])

open("stage2.bin","wb").write(out)
```

Decrypted blob starts `4d 5a 90 00 ...` — valid x64 PE. SHA-256 `05bea37c91062cefcd3f845b54d971090cf3eb89ce6a9e07cb5095a9e4700220`. The dropper writes this to `%TEMP%\svchost.exe` and runs it.

## Stage 2: the Go ransomware

Stage 2 is a Go 1.26 binary. Strings give a lot away:

- `crypto/cipher.NewCBCEncrypter`, `crypto/aes.NewCipher`, `crypto/sha256.Sum256` → AES-CBC, SHA-256.
- `main.deriveKey`, `main.deriveIV`, `main.encryptFile`, `main.pkcs7Pad`, `main.bomb`, `main.getMachineGuid` → all the structure I needed.
- `thisissafepasswordbronocapongod` — 31 chars, sandwiched between `SOFTWARE\Microsoft\Cryptography` and `YOUR FILES HAVE BEEN ENCRYPTED` in `.rdata`.
- `.snake` extension and `README_DECRYPT.txt` are in the strings table too.

The password's first guess was `thisissafepassword`, since that's a complete phrase. Wrong; the full 31-char run is the actual value.

### Finding the key/IV derivation

Q22 (key) and Q23 (IV) are both 32 hex chars, so AES-128 (16 bytes each). I tried the obvious `sha256(password)[:16]` and `[16:]` first, both rejected. So the KDF takes more than just the password.

Disassembled with Capstone. Go's pclntab labels are misleading here — the compiler merges multiple small functions under a single symbol, so the address that loads the password (`lea rbx, [rip + 0x4bf46]` resolving to the `.rdata` offset of the password string) lives inside what pclntab calls `crypto/internal/fips140/sha256.(*Digest).AppendBinary` but is actually the inlined `main.deriveKey`/`main.deriveIV` blob.

The function:

1. Calls `getMachineGuid()` to read `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (`2ec8f83b-8ec8-453b-8c2f-5a6a1773fe8b` here).
2. Calls `runtime.concatstring2(password, MachineGuid)`, then SHA-256 → stack buffer.
3. Calls `runtime.concatstring2(MachineGuid, password)`, then SHA-256 → heap (`newobject`) buffer.

Two hashes, opposite concat order, one for key and one for IV. By Go convention `deriveKey(password, salt) = sha256(password + salt)`:

```python
import hashlib
pw = b"thisissafepasswordbronocapongod"
mg = b"2ec8f83b-8ec8-453b-8c2f-5a6a1773fe8b"
key = hashlib.sha256(pw + mg).digest()[:16]  # a2801dc6ee7154284c308f52f8cadb7e
iv  = hashlib.sha256(mg + pw).digest()[:16]  # bc10b391f3054bb1481bd9647bf4b453
```

Both accepted on the first guess.

## Decrypting the desktop

Four files on felisa's Desktop were encrypted in-place with `.snake` appended. Notes.txt and Passwords.txt decrypt to plausible-but-fake credentials, screenshot.png is RGB noise. The interesting one is `Project Alpha.docx.snake` — Q34 asks for "Author, Date, Version of the decrypted docx".

```python
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
data = open("Project Alpha.docx.snake","rb").read()
plain = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(data), 16)
open("project_alpha.docx","wb").write(plain)
```

`docProps/core.xml` has the standard metadata (creator `Felisa`, created 2013-12-23, revision 1) but the question wants what the document body shows:

```
Author: Felisa
Date: 2026-05-28
Version: 6.7
```

So `Felisa_2026-05-28_6.7`. The body also contains two strings that look like flag pieces:

```
[HIDDEN: _docum3nt_4nd_m3t4]
[CTF: _t4g_pr0p3rt13s}]
```

These are a red herring. The leet decodes to `document_and_meta_tag_properties`, which matches the area the question is steering you to look in, but the flag is somewhere else.

## The flag

Last question is `What is the filename of the encrypted file on the Desktop?` → `Project Alpha.docx.snake`. Server replies:

```
Flag: THEM?!CTF{momen_ketika_bikin_challenge_4jam_sebelum_mulai_._mana_lama_banget_lagi_boot_windowsnya}
```

Indonesian for *"the moment when you make a challenge 4 hours before start ._. and Windows boot takes so long."* The description's "Before you get the flag, I want to apologize :(" wasn't a hint, it was literal. The author's apology *is* the flag.

I spent a while convinced this was a decoy and tried a leet-conversion of the apology, a re-assembly of the docx fragments, and a few hash variants. None of them are it — the server-returned string is the actual flag.

## tldr

- Wrote a custom AD1 parser (no FTK, no `pyad1`), extracted 5,280 files (1.78 GB).
- Recovered the GameMaster Pro phishing email from Thunderbird's mbox, found the MEGA URL.
- Used `sqlite3 .recover` on Edge's "corrupt" History to confirm `bite.zip` was downloaded from MEGA.
- bite.exe is a tiny MinGW dropper with RC4 key `e456bac6661a5c29` in `.rdata`. RC4-decrypts resource `RCDATA/100` to a Go ransomware.
- Reversed the Go binary's KDF: `key = sha256(pw + MachineGuid)[:16]`, `iv = sha256(MachineGuid + pw)[:16]`, password `thisissafepasswordbronocapongod`.
- AES-128-CBC + PKCS7 decrypts `Project Alpha.docx.snake`. Doc body has `Author: Felisa, Date: 2026-05-28, Version: 6.7`.
- Answered 35 questions over nc; flag is the author's own Indonesian apology, given verbatim by the server.

## Files

- [`ad1_extract.py`](ad1_extract.py) — AD1 v4 parser/extractor, validates against the embedded MD5s
- [`submit.py`](submit.py) — talks to the nc service, replays all 35 verified answers

The RC4 unpack and the AES key/IV derivation are short enough that they're inlined in the writeup
above — copy-pasteable as-is.
