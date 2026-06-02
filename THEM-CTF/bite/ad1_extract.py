#!/usr/bin/env python3
"""
Self-contained reader/extractor for AccessData AD1 logical images (v3/v4).

Format reference: the AD1 layout (segmented-file margin, ADLOGICALIMAGE header,
sequential item records with a chunk-offset table of zlib chunks, and a
linked metadata chain) was reverse-engineered from this image and matches the
public AD1 spec by P.C. Bjelland.

Usage:
    python3 ad1_extract.py bite.ad1 --list            # parse tree, verify a sample
    python3 ad1_extract.py bite.ad1 --extract OUTDIR  # write all files to OUTDIR
"""
import os, sys, struct, zlib, hashlib, argparse

MARGIN = 512

class AD1:
    def __init__(self, path):
        self.f = open(path, "rb")
        self.size = os.path.getsize(path)
        self._read_header()

    def _r(self, n):
        b = self.f.read(n)
        if len(b) != n:
            raise EOFError(f"short read: wanted {n}, got {len(b)} at {self.f.tell()}")
        return b

    def _read_header(self):
        self.f.seek(MARGIN)                          # skip 512-byte segment margin
        sig = self._r(16)
        if not sig.startswith(b"ADLOGICALIMAGE"):
            raise ValueError(f"not an AD1 logical image (sig={sig!r})")
        self.version, = struct.unpack("<I", self._r(4))
        if self.version not in (3, 4):
            raise ValueError(f"unsupported AD1 version {self.version}")
        self._r(4)                                   # unknown
        self.chunk_size, = struct.unpack("<I", self._r(4))   # 65536
        self.hdr_len,    = struct.unpack("<q", self._r(8))
        self.hdr_len2,   = struct.unpack("<q", self._r(8))
        path_len,        = struct.unpack("<I", self._r(4))
        if self.version == 4:
            self._r(44)                              # unknown (v4 only)
        self.image_path = self._r(path_len)
        # For non-"Custom Content" images the body starts hdr_len2 in; this image
        # is Custom Content Image([Multi]), so items begin right here.
        if self.image_path != b"Custom Content Image([Multi])":
            self.f.seek(MARGIN + self.hdr_len2)

    def items(self):
        """Yield dict per item, in file order. content_reader lazily streams bytes."""
        folder_cache = {}
        while self.f.tell() < self.size - MARGIN:
            start = self.f.tell()                    # this item's offset (incl. margin)
            hdr = self.f.read(48)
            if len(hdr) < 48:
                break                                # ran into the tail / footer
            (next_group, next_in_group, end_data,
             start_data, dsize) = struct.unpack("<5q", hdr[:40])
            item_type, name_len = struct.unpack("<2I", hdr[40:48])
            # End-of-items sentinel: the v4 footer parses to a bogus, oversized
            # name length. Real item names are short, so this cleanly stops us.
            if name_len == 0 or name_len > 65535 or dsize < 0:
                break
            name = self._r(name_len)
            folder_index, = struct.unpack("<q", self._r(8))

            parent = folder_cache.get(folder_index + MARGIN, "")
            nm = name.decode("utf-8", "replace")
            path = (parent + "/" + nm) if parent else nm
            folder_cache[start] = path

            # ----- compressed data: chunk-offset table then zlib chunks -----
            comp_at = self.f.tell()
            chunk_sizes = []
            if dsize > 0:
                ncm1, = struct.unpack("<q", self._r(8))
                n = ncm1 + 1
                offs = struct.unpack(f"<{n}q", self._r(8 * n))
                chunk_sizes = [offs[i] - offs[i - 1] for i in range(1, n)]
            data_start = self.f.tell()
            total_comp = sum(chunk_sizes)

            yield {
                "type": item_type, "name": name, "path": path, "dsize": dsize,
                "chunk_sizes": chunk_sizes, "data_start": data_start,
                "meta_guard": end_data,
            }

            # caller may or may not have consumed the data; ensure we're positioned
            # right after the compressed data before reading metadata.
            self.f.seek(data_start + total_comp)

            # ----- metadata chain (we skip the values' content but must walk it) -----
            self._skip_metadata(end_data)

    def _skip_metadata(self, guard):
        nxt = guard
        while nxt > 0:
            nxt, = struct.unpack("<q", self._r(8))
            cat, key, vlen = struct.unpack("<3I", self._r(12))
            self._r(vlen)

    def read_content(self, item, sink=None):
        """Decompress item's chunks; return (sha-less) md5/sha1 and length.
        If sink is given, write decompressed bytes to it (streaming)."""
        self.f.seek(item["data_start"])
        md5 = hashlib.md5(); sha1 = hashlib.sha1(); total = 0
        for cs in item["chunk_sizes"]:
            dec = zlib.decompress(self._r(cs))
            md5.update(dec); sha1.update(dec); total += len(dec)
            if sink is not None:
                sink.write(dec)
        return md5.hexdigest(), sha1.hexdigest(), total


def is_dir(item):
    # type 5 is a directory node (its small "content" is NTFS index data, not a file)
    return item["type"] == 5


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--extract", metavar="OUTDIR")
    ap.add_argument("--verify-sample", type=int, default=8,
                    help="decompress+md5 first N files in --list mode")
    args = ap.parse_args()

    ad = AD1(args.image)
    sys.stderr.write(f"AD1 v{ad.version}  chunk_size={ad.chunk_size}  "
                     f"image_path={ad.image_path.decode('latin1')}\n\n")

    items = list(ad.items())
    # A path is a DIRECTORY on disk iff it has children in the AD1 tree, OR it is
    # a type-5 node. This resolves both NTFS quirks cleanly: files with named
    # streams ($DSC) become dirs holding the stream, and dir-items that also
    # appear as file-aliases (Chromium cache "index-dir") stay dirs.
    containers = {p.rsplit("/", 1)[0] for it in items
                  for p in [it["path"]] if "/" in p}

    def ensure_dir(p):
        if os.path.isfile(p):                        # a file was written here first
            os.replace(p, p + "~file")
        os.makedirs(p, exist_ok=True)

    n_files = n_dirs = total_bytes = skipped = 0
    verify_left = args.verify_sample if args.list else 10**9
    written = set()

    for it in items:
        path = it["path"]
        is_directory = it["type"] == 5 or path in containers

        if is_directory:
            n_dirs += 1
            if args.extract:
                disk = os.path.join(args.extract, path)
                ensure_dir(disk)
                # a real file that also has stream-children keeps its own data:
                if it["type"] != 5 and it["dsize"] > 0:
                    with open(os.path.join(disk, "(file-data)"), "wb") as fh:
                        ad.read_content(it, sink=fh)
            else:
                print(f"DIR  {'':>10}   {path}  (type={it['type']})")
            continue

        n_files += 1
        total_bytes += it["dsize"]
        if args.extract:
            disk = os.path.join(args.extract, path)
            if it["dsize"] == 0 and (disk in written or os.path.exists(disk)):
                skipped += 1                         # 0-byte alias of a real file
                continue
            if disk in written:                      # two real files, same path
                k = 2
                while f"{disk}.dup{k}" in written:
                    k += 1
                disk = f"{disk}.dup{k}"
            os.makedirs(os.path.dirname(disk) or ".", exist_ok=True)
            with open(disk, "wb") as fh:
                ad.read_content(it, sink=fh)
            written.add(disk)
        elif verify_left > 0 and it["dsize"] > 0:
            md5, sha1, ln = ad.read_content(it)
            verify_left -= 1
            print(f"FILE {ln:>10}B  md5={md5}  {path}")
        else:
            print(f"FILE {it['dsize']:>10}B  {path}")

    sys.stderr.write(f"\nitems: {n_files} files, {n_dirs} dirs; "
                     f"declared decompressed bytes = {total_bytes:,}"
                     + (f"; skipped {skipped} zero-byte aliases" if args.extract else "")
                     + "\n")


if __name__ == "__main__":
    main()
