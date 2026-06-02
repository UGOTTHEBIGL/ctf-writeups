#!/usr/bin/env python3
# Pixel Drift - reconstruct the hidden picture from the object drift.
# Needs output.pcapng in this folder, plus the helper modules and decrypt_table.txt.
#   pip install numpy
import struct
import numpy as np
from rpc2 import get_sc_rpcs_timed

create, target = {}, {}
for order, ts, mn, rid, nbits, raw in get_sc_rpcs_timed():
    if rid == 44:            # CreateObject: u16 id, i32 model, vec3 pos, vec3 rot, ...
        oid = struct.unpack_from('<H', raw, 0)[0]
        create[oid] = np.array(struct.unpack_from('<fff', raw, 6))
    elif rid == 99:          # MoveObject: u16 id, vec3 current, vec3 target, f32 speed, ...
        oid = struct.unpack_from('<H', raw, 0)[0]
        target[oid] = np.array(struct.unpack_from('<fff', raw, 14))

ids = [i for i in create if i in target]

# the tell: every object reflects through a shared centre, so start+end cancels the offset
print("create_z + target_z  ->", {round(create[i][2] + target[i][2]) for i in ids})
mid = {i: (create[i] + target[i]) / 2 for i in ids}

xs = np.array([mid[i][0] for i in ids])
ys = np.array([mid[i][1] for i in ids])
yvals = sorted(set(round(float(y), 2) for y in ys))   # exactly 7 rows
rows = {v: r for r, v in enumerate(yvals)}
cols = np.round(xs - xs.min()).astype(int)
W, H = int(cols.max()) + 1, len(yvals)

img = np.zeros((H, W), int)
for i, c in zip(ids, cols):
    img[rows[round(float(mid[i][1]), 2)], c] = 1
img = img[::-1]              # row 0 = top

print(f"{len(ids)} objects, {W}x{H} bitmap\n")
for r in range(H):
    print(''.join('#' if img[r, c] else ' ' for c in range(W)))
