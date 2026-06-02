# Pixel Drift

**Author:** UGOTTHEBIGL
**CTF:** THEM?! CTF 2026
**Category:** Misc (Network)
**Description:** *"This challenge will take a long time, so I suggest you try another challenge :)"*
**Flag:** `THEM?!CTF{SH3_IS_S0_PERF3FCT_BL4H_BLAH_BL4H}`

**Challenge file:** `output.pcapng` (~532 KB) — distributed by the CTF, not redistributed here.
SHA-256: `afcfdf75be2bcdc6ffbf2be331dbc30e4c432f2c6ed0704d91aeb03137968475`

---

You get a single `output.pcapng` (~545 KB, 3550 packets) and nothing else. It's all UDP on port
7777 between two hosts, the payloads carry a `SAMP` magic, and the server name is "Pixel Drift
Freeroam", so it's a San Andreas Multiplayer / open.mp game session. The description is a troll: the
picture you're after is never on screen at any single moment, it's smeared across object motion.

## Triage

```
tcpdump -r output.pcapng -nn | head
# 192.168.18.2.60730 > 192.168.18.155.7777: UDP, length 15
strings output.pcapng | grep -iE "open.mp|pixel|artwork"
# Pixel Drift Freeroam
# open.mp server
# artwork  Yes
```

Two things are going on: a bunch of SA-MP server-browser query traffic (the `SAMP`-prefixed packets,
ignore them), and one actual game connection on client port 54277 which is RakNet. The game
connection is where everything lives.

Client→server packets are SA-MP encrypted (the table cipher from open.mp's `SAMPRakNet::Decrypt`,
plus an XOR of every other byte with `port ^ 0xCC = 0xAD`, with a checksum byte up front). But that
direction is just the player's own sync. Everything the server *pushes* is server→client, and that
direction is plain RakNet, so the flag data needs no decryption at all.

## Decoding the RakNet RPCs

The server→client stream is bit-packed RakNet (datagram header, then per-message
number/reliability/length, then byte-aligned data). Message id `0x14` is `ID_RPC`. Mapping the RPC
numbers against open.mp's `Shared/NetCode/*.hpp`:

```
44  = CreateObject   u16 id, i32 model, vec3 pos, vec3 rot, f32 drawdist, ...
99  = MoveObject      u16 id, vec3 current, vec3 target, f32 speed, vec3 targetRot
```

The whole session is **584 objects** (all model 19789): created scattered around the player at the
start, then every one of them handed a `MoveObject` in a one-second burst ~65s in. So the server
spawns a cloud of invisible objects and tells them all to drift to new spots.

## Everything looks random

Pull the positions out and plot them however you like — create positions, target positions, any
in-between frame, in XY / XZ / YZ — and it's a uniform noise cloud every single time. That's the
"drift", and it's the whole point: there is no frame where the objects line up into anything. Bit
planes off the Z coordinate, per-object scalars as greyscale, the camera the server sets — all noise.

## The tell: it reflects through a centre

Two things give it away once you look at the raw numbers per object:

```
create_z + target_z == 110.0    # exact, for every object
distance / speed     ~= 45       # same travel time for every object
```

So every object is `centre ± offset`: it starts at `centre + offset` and drifts to `centre - offset`
over the same duration. The offset is the random part. Average an object's start and end and the
offset cancels, leaving just the centre.

## Midpoints

```python
mid[i] = (create[i] + target[i]) / 2
```

The midpoints aren't random at all. `z` is exactly 55 for all of them, `y` snaps to **7 discrete
rows** (1 unit apart), and `x` sits on a 1-unit grid. It's a 7-pixel-tall bitmap with the drift
offsets hiding it. Drop each object into its grid cell and render:

```python
xs = np.array([mid[i][0] for i in ids]); ys = np.array([mid[i][1] for i in ids])
cols = np.round(xs - xs.min()).astype(int)
rows = {v: r for r, v in enumerate(sorted({round(float(y),2) for y in ys}))}  # 7 rows
img = np.zeros((7, cols.max()+1), int)
for i, c in zip(ids, cols):
    img[rows[round(float(mid[i][1]),2)], c] = 1
# imshow(img[::-1])  ->  one line of text
```

The 584 midpoints land as 584 clean pixels (no overlaps) and spell out:

```
THEM?!CTF{SH3_IS_S0_PERF3FCT_BL4H_BLAH_BL4H}
```

`SH3 IS S0 PERF3FCT BL4H BLAH BL4H` — note `PERF3FCT` really is double-F in the bitmap, and the
middle word is `BLAH` with a real `A` while the outer two use `4`.

## tldr

- `output.pcapng` is a SA-MP / open.mp session ("Pixel Drift Freeroam") on UDP 7777.
- Server→client is plain RakNet; decode the reliability layer + RPCs (open.mp NetCode: 44 =
  CreateObject, 99 = MoveObject).
- It's 584 objects spawned scattered, then all told to drift to new spots — a noise cloud at every
  frozen frame, which is the misdirection.
- The tell: `create_z + target_z == 110` and `distance/speed` is constant, so every object reflects
  through a shared centre.
- Average each object's start and end (the midpoint) and the random offset cancels; the midpoints
  snap to a 7px-tall grid.
- Render the grid → the flag.

## Files

The scripts from the writeup, ready to run (drop `output.pcapng` in the same folder,
`pip install numpy`):

- [`parse_pcap.py`](parse_pcap.py) — minimal pcapng reader + UDP extractor
- [`decrypt.py`](decrypt.py) / [`decrypt_table.txt`](decrypt_table.txt) — SA-MP packet decrypt (only needed for the client→server half)
- [`raknet.py`](raknet.py) — RakNet bitstream + reliability-layer parser
- [`rpc2.py`](rpc2.py) — pull the server→client RPCs out with timestamps
- [`solve_flag.py`](solve_flag.py) — CreateObject/MoveObject → midpoints → prints the flag bitmap
