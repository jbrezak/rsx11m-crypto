#!/usr/bin/env python3
"""Build an ODS-1 .dsk image.

Two modes:
  --empty           Create an empty ODS-1 volume (no files, just system structure).
  <input_dir>       Populate from a directory tree.

Usage:
  python catalog/ods1_create.py --empty --label TEST test.dsk
  python catalog/ods1_create.py catalog/extracted /tmp/out.dsk --label PIDPDK

Layout (matches RSX-11M FORMAT output empirically):
  LBN 0              boot block (zeros)
  LBN 1              homeblock
  LBN 2..ibmaplbn-1  free space  (ibmaplbn = total_blocks // 2)
  LBN ibmaplbn       index file bitmap  (ibmapsiz = 1 block)
  LBN hdr_base..     file header slots  (hdr_base = ibmaplbn + 1)
  LBN hdr_base+634   000000.DIR data
  LBN hdr_base+635   BITMAP.SYS SCB
  LBN hdr_base+636.. BITMAP.SYS storage bitmap blocks
  LBN total-20..     BADBLK.SYS  (last 20 blocks)
"""

from __future__ import annotations

import argparse
import fnmatch
import math
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from collections import defaultdict
from typing import Dict, List, Optional, Sequence, Tuple

try:
    import puremagic
except ImportError:  # pragma: no cover - dependency is documented in README
    puremagic = None

BLOCK         = 512
RAD50         = " ABCDEFGHIJKLMNOPQRSTUVWXYZ$.?0123456789"

# File-header layout (verified against RSX-11M FORMAT output):
#   [0]     H.IDOF  = 23  (ident area starts at word 23 = byte 46)
#   [1]     H.MPOF  = 46  (map   area starts at word 46 = byte 92)
#   [2-3]   H.FNUM  file number
#   [4-5]   H.FSEQ  file sequence number  (= H.FNUM for fresh volumes)
#   [6-7]   H.FLEV  = 0x0101
#   [8-9]   H.FOWN  owner UIC
#   [10-11] H.FPRO  protection  (0xE000 for system files)
#   [12-13] H.FCHA  characteristics  (0x0080 for directories)
#   [14-45] H.UFAT  32-byte user attribute area
#   [46-91] ident area  (I.FNAM/FTYP/FVER/RVNO/RVDT/RVTI/CRDT/CRTI/EXDT + pad)
#   [92-509] map area
#   [510-511] H.CKSM
ID_OFF_WORDS  = 23   # ident area offset in words
MAP_OFF_WORDS = 46   # map   area offset in words

# PDP-11 middle-endian 32-bit: high 16-bit word stored first, each word LE.
# Used for H.IBLB (homeblock), HIBLK/EFBLK (UFAT), total_blocks (SCB).
def pdp11_dword(val: int) -> bytes:
    hi = (val >> 16) & 0xFFFF
    lo =  val        & 0xFFFF
    return struct.pack("<HH", hi, lo)   # hi_word first (PDP-11 ME)

FID_INDEXF = 1
FID_BITMAP = 2
FID_BADBLK = 3
FID_MFD    = 4
FID_CORIMG = 5
N_SYS_FIDS = 5          # total system FIDs for --empty

DIR_ENTRY_SZ  = 16      # §4.2.1
BADBLK_BLOCKS = 20      # last N blocks reserved for BADBLK.SYS
INDEXF_SLOTS  = 634     # header slots covered by INDEXF.SYS retrieval
                        # (data files placed at hdr_base + INDEXF_SLOTS)
DEFAULT_BLOCKS = 20480  # 10 MB, same as reference test.dsk

FPRO_SYSTEM = 0xE000    # protection for system files (empirical from test.dsk)
FCHA_DIR    = 0x0080    # characteristics for directory files

TEXT_EXTS = frozenset({
    "MAC", "CMD", "COM", "TXT", "DOC", "HLP",
    "C", "CC", "H", "FOR", "FTN", "PAS", "BAS", "ASM",
    "B2S", "ODL", "INC", "TKB",
})

FD_CR  = 0x02
FD_BLK = 0x08
R_FIX  = 1
R_VAR  = 2


@dataclass(frozen=True)
class FileAttrs:
    rtyp: int = R_FIX
    ratt: int = 0
    rsiz: int = BLOCK
    hiblk: int = 0
    efblk: int = 0
    ffbyt: int = 0


@dataclass(frozen=True)
class SourceClassification:
    is_text: bool
    reason: str
    magic_mime: str = ""
    magic_name: str = ""
    header_attrs: Optional[FileAttrs] = None


# ─────────────────────────── helpers ────────────────────────────────────────

def parse_uic(s: str) -> int:
    m = re.fullmatch(r"\s*(\d+)\s*,\s*(\d+)\s*", s)
    if not m:
        raise ValueError("UIC must be 'group,member' decimal, e.g. 1,1")
    g, u = int(m.group(1)), int(m.group(2))
    if not (0 <= g <= 255 and 0 <= u <= 255):
        raise ValueError("UIC values must be 0..255")
    return (g << 8) | u


def parse_prot(s: str) -> int:
    s = s.strip().lower()
    return int(s, 16) if s.startswith("0x") else int(s, 10)


def parse_size(s: str) -> int:
    """Accept NNN (blocks), NNNk (KB), NNNm (MB)."""
    s = s.strip().lower().rstrip("b")   # strip trailing 'b' from 'mb'/'kb'
    if s.endswith("g"):
        return int(s[:-1]) * 2 * 1024 * 1024
    if s.endswith("m"):
        return int(s[:-1]) * 2048
    if s.endswith("k"):
        return int(s[:-1]) * 2
    return int(s)


def pad(data: bytes, n: int) -> bytes:
    return (data + b"\x00" * n)[:n]


def r50w(s: str) -> int:
    s = s.upper().ljust(3)[:3]
    v = 0
    for c in s:
        v = v * 40 + (RAD50.index(c) if c in RAD50 else 0)
    return v & 0xFFFF


def checksum16(data: bytes) -> int:
    """Plain running sum — RSX-11M+ stores and verifies this directly."""
    return sum(struct.unpack_from("<H", data, i)[0]
               for i in range(0, len(data), 2)) & 0xFFFF


def sanitize_rad50(s: str, max_len: int) -> str:
    return "".join(ch if ch in RAD50 else "?" for ch in s.upper())[:max_len]


def enc_name_ext(name9: str, ext3: str) -> bytes:
    """Pack name (up to 9 chars) + ext (up to 3 chars) into 4 RAD50 words."""
    n = sanitize_rad50(name9, 9).ljust(9)
    e = sanitize_rad50(ext3,  3).ljust(3)
    words = [r50w(n[i:i+3]) for i in range(0, 9, 3)] + [r50w(e)]
    return struct.pack("<4H", *words)


def split_files11_name(filename: str) -> Tuple[str, str, int]:
    base, ver = filename, 1
    if ";" in filename:
        base, tail = filename.rsplit(";", 1)
        if tail.isdigit():
            ver = int(tail)
    if "." in base:
        name, ext = base.rsplit(".", 1)
    else:
        name, ext = base, ""
    return sanitize_rad50(name, 9), sanitize_rad50(ext, 3), ver


def uic_str(uic: int) -> str:
    """Format UIC as '[ggg,mmm]' padded to 12 chars per STD 167."""
    g = (uic >> 8) & 0xFF
    m =  uic       & 0xFF
    return f"[{g:03d},{m:03d}]".ljust(12)


def legacy_is_varcr_text(s: "FileSpec", raw_mode: bool = False) -> bool:
    """Legacy extension-based text heuristic kept for comparison tests."""
    if raw_mode or s.is_dir:
        return False
    if s.ext in TEXT_EXTS:
        return True
    return s.name == "MAKEFILE" and s.ext == ""


def eof_fields(size_bytes: int) -> Tuple[int, int]:
    """
    Return F.EFBK/F.FFBY for a file size in bytes.

    Exact block boundaries use the "next block / 0 bytes" representation so
    the reader reconstructs the correct length.
    """
    if size_bytes <= 0:
        return 0, 0
    blocks, remainder = divmod(size_bytes, BLOCK)
    if remainder == 0:
        return blocks + 1, 0
    return blocks + 1, remainder


def _looks_like_text(data: bytes) -> bool:
    if not data:
        return True
    sample = data[:4096]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        pass
    printable = sum(1 for b in sample if b in b"\t\n\r\f\b" or 32 <= b < 127)
    return printable / max(1, len(sample)) >= 0.85


def _magic_mime_for_path(path: Path, source_bytes: Optional[bytes] = None) -> str:
    if puremagic is None:
        raise SystemExit("puremagic is required for magic-based classification; "
                         "install it with `python3 -m pip install puremagic`")
    try:
        if source_bytes is not None:
            mime = puremagic.from_string(source_bytes, mime=True, filename=str(path))
        else:
            mime = puremagic.from_file(str(path), mime=True)
    except Exception:
        return ""
    return (mime or "").strip()


def _force_varcr_match(path: Path, root: Path,
                       patterns: Sequence[str]) -> Optional[str]:
    if not patterns:
        return None
    rel = path.relative_to(root).as_posix().lower()
    name = path.name.lower()
    for pat in patterns:
        p = pat.strip().lower()
        if not p:
            continue
        if fnmatch.fnmatchcase(rel, p) or fnmatch.fnmatchcase(name, p):
            return pat
    return None


def _probe_files11_header(data: bytes) -> Optional[FileAttrs]:
    if len(data) < BLOCK:
        return None
    hdr = data[:BLOCK]
    if hdr[0] != ID_OFF_WORDS or hdr[1] != MAP_OFF_WORDS:
        return None
    if checksum16(hdr[:BLOCK - 2]) != struct.unpack_from("<H", hdr, BLOCK - 2)[0]:
        return None
    rtyp = hdr[14]
    ratt = hdr[15]
    rsiz = struct.unpack_from("<H", hdr, 16)[0]
    hiblk_hi = struct.unpack_from("<H", hdr, 18)[0]
    hiblk_lo = struct.unpack_from("<H", hdr, 20)[0]
    efblk_hi = struct.unpack_from("<H", hdr, 22)[0]
    efblk_lo = struct.unpack_from("<H", hdr, 24)[0]
    ffbyt = struct.unpack_from("<H", hdr, 26)[0]
    return FileAttrs(
        rtyp=rtyp, ratt=ratt, rsiz=rsiz,
        hiblk=(hiblk_hi << 16) | hiblk_lo,
        efblk=(efblk_hi << 16) | efblk_lo,
        ffbyt=ffbyt,
    )


def classify_source_file(path: Path, root: Path, raw_mode: bool = False,
                         var_cr_patterns: Optional[Sequence[str]] = None,
                         source_bytes: Optional[bytes] = None) -> SourceClassification:
    """Classify a source file for ODS-1 creation."""
    if raw_mode:
        return SourceClassification(is_text=False, reason="raw")

    force_pat = _force_varcr_match(path, root, var_cr_patterns or ())
    if force_pat is not None:
        return SourceClassification(is_text=True, reason=f"var-cr:{force_pat}")

    if source_bytes is None:
        source_bytes = path.read_bytes()
    header_attrs = _probe_files11_header(source_bytes)
    if header_attrs is not None:
        return SourceClassification(
            is_text=False,
            reason="files11-header",
            header_attrs=header_attrs,
        )

    mime = _magic_mime_for_path(path, source_bytes=source_bytes)
    if mime:
        if mime.startswith("text/") or mime in {
            "application/json",
            "application/xml",
            "application/xhtml+xml",
            "application/javascript",
            "application/x-shellscript",
            "application/x-empty",
        }:
            return SourceClassification(is_text=True, reason="magic", magic_mime=mime)
        return SourceClassification(is_text=False, reason="magic", magic_mime=mime)

    return SourceClassification(
        is_text=_looks_like_text(source_bytes),
        reason="fallback-text" if _looks_like_text(source_bytes) else "fallback-binary",
    )


def split_text_records(data: bytes) -> List[bytes]:
    """
    Split text on any CR/LF combination while preserving blank lines and a
    trailing newline as a terminal record terminator.
    """
    if not data:
        return []

    records: List[bytes] = []
    start = 0
    i = 0
    n = len(data)
    while i < n:
        if data[i] in (0x0A, 0x0D):
            records.append(data[start:i])
            j = i + 1
            if j < n and data[j] in (0x0A, 0x0D) and data[j] != data[i]:
                j += 1
            start = j
            i = j
            continue
        i += 1
    if start < n:
        records.append(data[start:n])
    return records


def text_to_var_fdcr(data: bytes) -> Tuple[bytes, int]:
    """
    Convert text to Files-11 variable-length records with implied CR.

    Returns the encoded byte stream and the longest record length.
    """
    out = bytearray()
    max_record = 0
    for record in split_text_records(data):
        if len(record) > 0x7FFF:
            raise SystemExit("Text record exceeds Files-11 variable-record limit")
        max_record = max(max_record, len(record))
        out += struct.pack("<H", len(record))
        out += record
        if len(record) & 1:
            out.append(0)
    return bytes(out), max_record


# ─────────────────────────── homeblock ──────────────────────────────────────

def make_homeblock(ibmaplbn: int, ibmapsiz: int, maxfil: int, cluster: int,
                   total_blocks: int, volname: str,
                   owner_uic: int, volprot: int) -> bytes:
    """
    RSX-11M+ extended ODS-1 homeblock layout (empirically verified):
      0-1   H.IBSZ  index bitmap size
      2-5   H.IBLB  index bitmap LBN  (PDP-11 middle-endian: hi word first)
      6-7   H.FMAX  max files
      8-9   H.SBCL  cluster factor
      10-11 H.DVTY  device type (0)
      12-13 H.VLEV  0x0101 = ODS-1
      14-25 H.VNAM  12-byte ASCII volume name, null-padded
      26-29         unused
      30-31 H.VOWN  volume owner UIC
      32-33 H.VCHA  volume characteristics (0)
      34-35 H.DFPR  default file protection
      36-37 H.VPRO  volume protection code
      38-43         unused
      44    H.WISZ  default window size (7)
      45    H.FIEX  default file extend  (5)
      46    H.LRUC  directory pre-access limit (3)
      47-53 H.REVD  last modification date (7 bytes)
      54-55 H.REVC  modification count
      56-57         unused
      58-59 H.CHK1  first  checksum (plain sum of words 0-28)
      60-73 H.VDAT  volume creation date (14 bytes)
      74-455        unused
      456-459 H.PKSR  pack serial number
      460-471         unused
      472-483 H.INDN  volume name (ASCII, space-padded to 12)  STD 167
      484-495 H.INDO  volume owner "[ggg,mmm]" space-padded     STD 167
      496-507 H.INDF  "DECFILE11A  "                            STD 167
      508-509         unused
      510-511 H.CHK2  second checksum (plain sum of words 0-254)
    """
    hb = bytearray(BLOCK)
    struct.pack_into("<H",  hb,  0, ibmapsiz)
    hb[2:6] = pdp11_dword(ibmaplbn)              # H.IBLB  (PDP-11 ME)
    struct.pack_into("<H",  hb,  6, maxfil & 0xFFFF)
    struct.pack_into("<H",  hb,  8, cluster & 0xFFFF)
    # H.DVTY @10: leave 0
    struct.pack_into("<H",  hb, 12, 0x0101)       # H.VLEV  ODS-1
    hb[14:26] = volname.upper()[:12].encode("ascii", "replace").ljust(12, b"\x00")
    struct.pack_into("<H",  hb, 30, owner_uic & 0xFFFF)  # H.VOWN
    # H.VCHA @32: leave 0
    struct.pack_into("<H",  hb, 34, 0x0018)       # H.DFPR  default file prot
    struct.pack_into("<H",  hb, 36, volprot & 0xFFFF)    # H.VPRO
    hb[44] = 7                                    # H.WISZ
    hb[45] = 5                                    # H.FIEX
    hb[46] = 3                                    # H.LRUC
    struct.pack_into("<H",  hb, 58, checksum16(hb[:58]))  # H.CHK1
    # STD 167 identification block
    hb[472:484] = volname.upper()[:12].ljust(12).encode("ascii", "replace")
    hb[484:496] = uic_str(owner_uic).encode("ascii", "replace")
    hb[496:508] = b"DECFILE11A  "                 # H.INDF
    struct.pack_into("<H",  hb, 510, checksum16(hb[:510]))  # H.CHK2
    return bytes(hb)


# ─────────────────────────── file header ────────────────────────────────────

def make_file_header(fid: int, name: str, ext: str, version: int,
                     retrieval: List[Tuple[int, int]],
                     owner_uic: int,
                     is_dir: bool = False,
                     is_system: bool = False,
                     ufat_ratt: int = 0,
                     ufat_hiblk: int = 0,
                     ufat_efblk: int = 0,
                     ufat_ffbyt: int = 0,
                     ufat_rtyp:  int = 0,
                     ufat_mrs:   int = 0) -> bytes:
    """
    Build a 512-byte ODS-1 file header.

    H.FSEQ is always set equal to H.FNUM (= fid) for freshly created volumes.
    H.FPRO is FPRO_SYSTEM for all files (system and user-space alike) on a
    fresh volume; callers can extend this if needed.
    H.FCHA is FCHA_DIR for directories, 0 otherwise.
    H.UFAT HIBLK and EFBLK use PDP-11 middle-endian (high word first).
    Map area uses Format-1 retrieval pointers (CTSZ=1, LBSZ=3, 4 bytes each).
    """
    hdr = bytearray(BLOCK)

    # Fixed area
    hdr[0] = ID_OFF_WORDS
    hdr[1] = MAP_OFF_WORDS
    struct.pack_into("<H", hdr,  2, fid)           # H.FNUM
    struct.pack_into("<H", hdr,  4, fid)           # H.FSEQ  = fid on fresh vol
    struct.pack_into("<H", hdr,  6, 0x0101)        # H.FLEV
    struct.pack_into("<H", hdr,  8, owner_uic)     # H.FOWN
    struct.pack_into("<H", hdr, 10, FPRO_SYSTEM)   # H.FPRO
    struct.pack_into("<H", hdr, 12, FCHA_DIR if is_dir else 0)  # H.FCHA

    # H.UFAT (bytes 14-45, 32 bytes)
    hdr[14] = ufat_rtyp                            # record type
    hdr[15] = ufat_ratt                            # record attributes
    struct.pack_into("<H", hdr, 16, ufat_mrs)      # max record size
    hdr[18:22] = pdp11_dword(ufat_hiblk)           # HIBLK (PDP-11 ME)
    hdr[22:26] = pdp11_dword(ufat_efblk)           # EFBLK (PDP-11 ME)
    struct.pack_into("<H", hdr, 26, ufat_ffbyt)    # FFBYT

    # Ident area (bytes 46-91 = ID_OFF_WORDS*2 .. MAP_OFF_WORDS*2-1)
    ib = ID_OFF_WORDS * 2                          # = 46
    hdr[ib:ib+8] = enc_name_ext(name, ext)         # I.FNAM (6b) + I.FTYP (2b)
    struct.pack_into("<h", hdr, ib + 8,  version)  # I.FVER
    # I.RVNO=0 @ib+10, dates zeroed, unused pad @ib+45

    # Map area (bytes 92-509 = MAP_OFF_WORDS*2 .. 509)
    mb = MAP_OFF_WORDS * 2                         # = 92
    # M.ESQN=0, M.ERVN=0, M.EFNU=0, M.EFSQ=0 all zero
    hdr[mb + 6] = 1                                # M.CTSZ = 1
    hdr[mb + 7] = 3                                # M.LBSZ = 3
    rp = bytearray()
    for lbn, cnt in retrieval:
        rp.append((lbn >> 16) & 0xFF)              # LBN bits 23:16
        rp.append((cnt - 1)   & 0xFF)              # count-1
        rp += struct.pack("<H", lbn & 0xFFFF)      # LBN bits 15:0
    words_used = (len(rp) + 1) // 2
    max_words  = (BLOCK - (mb + 10) - 2) // 2     # = 204
    hdr[mb + 8] = words_used & 0xFF
    hdr[mb + 9] = max_words  & 0xFF
    hdr[mb + 10:mb + 10 + len(rp)] = rp

    # Checksum
    struct.pack_into("<H", hdr, BLOCK - 2, checksum16(hdr[:BLOCK - 2]))
    return bytes(hdr)


# ─────────────────────────── directory block ─────────────────────────────────

def make_dir_block(entries: List[Tuple[str, str, int, int, int]]) -> bytes:
    """
    ODS-1 directory block.  Entry layout §4.2.1 (16 bytes = 8 words):
      [0-1]  D.FID  file number
      [2-3]  D.FSEQ file sequence number
      [4-5]  D.RVN  relative volume number (0)
      [6-13] D.NAME filename (3 words) + type (1 word) in RAD50
      [14-15] D.VER  version (signed)
    """
    blk = bytearray(BLOCK)
    off = 0
    for name, ext, ver, fid, fseq in entries:
        if off + DIR_ENTRY_SZ > BLOCK:
            break
        struct.pack_into("<H", blk, off + 0,  fid)
        struct.pack_into("<H", blk, off + 2,  fseq)
        struct.pack_into("<H", blk, off + 4,  0)        # RVN
        blk[off + 6:off + 14] = enc_name_ext(name, ext)
        struct.pack_into("<h", blk, off + 14, ver)
        off += DIR_ENTRY_SZ
    return bytes(blk)


# ─────────────────────────── BITMAP.SYS ─────────────────────────────────────

def make_bitmap_sys(total_blocks: int,
                    allocated: List[Tuple[int, int]]) -> Tuple[bytes, bytes]:
    """
    Build BITMAP.SYS content as two separate byte strings:
      scb_block  — VBN 1: Storage Control Block (512 bytes)
      bm_data    — VBN 2..n+1: actual storage bitmap (n_bm * 512 bytes)

    Bitmap convention (§5.2.2): bit j = 1 → LBN j is FREE.
                                  bit j = 0 → LBN j is ALLOCATED.
    Bits are packed right-to-left in sequentially numbered bytes.

    SCB format for total_blocks < 516,096 (§5.2.1):
      bytes 0-2:  unused (zero)
      byte  3:    n_bm  (number of bitmap blocks)
      bytes 4..:  4 bytes per bitmap block (free_count word + free_ptr word)
      4 bytes:    total_blocks in PDP-11 middle-endian (hi word first)
    """
    n_bm = math.ceil(total_blocks / 4096)   # 4096 bits per 512-byte block

    # Build bitmap array (total rounded up to n_bm * 4096 bits)
    bm_bytes = bytearray(b"\xFF" * (n_bm * BLOCK))  # all free initially

    def allocate(start: int, count: int) -> None:
        for lbn in range(start, start + count):
            if 0 <= lbn < n_bm * 4096:
                bm_bytes[lbn // 8] &= ~(1 << (lbn % 8))

    for start, count in allocated:
        allocate(start, count)

    # Clear bits beyond actual disk size (spec: last k bits always clear)
    for lbn in range(total_blocks, n_bm * 4096):
        bm_bytes[lbn // 8] &= ~(1 << (lbn % 8))

    # Build SCB
    scb = bytearray(BLOCK)
    scb[3] = n_bm
    # Compute free_count for each bitmap block (free_ptr always 0)
    alloc_set = set()
    for start, count in allocated:
        for lbn in range(start, start + count):
            alloc_set.add(lbn)
    for i in range(n_bm):
        base = i * 4096
        end  = min(base + 4096, total_blocks)
        free_count = sum(1 for lbn in range(base, end) if lbn not in alloc_set)
        off = 4 + i * 4
        struct.pack_into("<H", scb, off, free_count)   # free_count
        # free_ptr stays 0
    total_off = 4 + n_bm * 4
    scb[total_off:total_off + 4] = pdp11_dword(total_blocks)

    return bytes(scb), bytes(bm_bytes)


# ─────────────────────────── INDEXF.SYS retrieval ────────────────────────────

def indexf_retrieval(ibmaplbn: int, ibmapsiz: int) -> List[Tuple[int, int]]:
    """
    Build INDEXF.SYS retrieval pointer list matching RSX-11M FORMAT layout.

    Covers: boot block (LBN 0), homeblock (LBN 1), then the index bitmap +
    INDEXF_SLOTS (634) header slots starting at ibmaplbn.  The 635-block
    header-area run is split into 256+256+123 to match the reference disk
    (Format-1 count field is 1 byte, max 256 per pointer).
    """
    remaining = ibmapsiz + INDEXF_SLOTS   # bitmap blocks + 634 header slots
    ptrs: List[Tuple[int, int]] = [(0, 1), (1, 1)]
    lbn = ibmaplbn
    while remaining > 0:
        chunk = min(remaining, 256)
        ptrs.append((lbn, chunk))
        lbn       += chunk
        remaining -= chunk
    return ptrs


# ─────────────────────────── disk writer ─────────────────────────────────────

class DiskWriter:
    def __init__(self, out_path: Path, total_blocks: int):
        self.total_blocks = total_blocks
        self.f = out_path.open("wb+")
        self.f.truncate(total_blocks * BLOCK)

    def write_block(self, lbn: int, data: bytes) -> None:
        self.f.seek(lbn * BLOCK)
        self.f.write(pad(data, BLOCK))

    def close(self) -> None:
        self.f.close()


# ─────────────────────────── --empty mode ────────────────────────────────────

def build_empty(out: Path, total_blocks: int, volname: str,
                owner_uic: int, volprot: int) -> None:
    """
    Create a minimal ODS-1 volume matching RSX-11M FORMAT output structure.

    FIDs created:
      1  INDEXF.SYS   index file (maps headers + bitmap)
      2  BITMAP.SYS   storage allocation bitmap
      3  BADBLK.SYS   bad block file (last BADBLK_BLOCKS blocks)
      4  000000.DIR   master file directory
      5  CORIMG.SYS   core image file (empty, reserved by RSX-11M)

    Data placement (all within / immediately after header area):
      LBN hdr_base + INDEXF_SLOTS + 0  → 000000.DIR data (1 block)
      LBN hdr_base + INDEXF_SLOTS + 1  → BITMAP.SYS SCB (1 block)
      LBN hdr_base + INDEXF_SLOTS + 2  → BITMAP.SYS bitmap (n_bm blocks)
      LBN total_blocks - BADBLK_BLOCKS → BADBLK.SYS data
    """
    ibmapsiz    = 1
    ibmaplbn    = total_blocks // 2
    hdr_base    = ibmaplbn + ibmapsiz
    header_slots = ibmapsiz * BLOCK * 8          # = 4096 for ibmapsiz=1
    # H.FMAX: empirically ibmaplbn//8 - BADBLK_BLOCKS - 1  (matches RSX-11M FORMAT)
    maxfil      = ibmaplbn // 8 - BADBLK_BLOCKS - 1

    # Data LBNs
    dir_lbn    = hdr_base + INDEXF_SLOTS         # 000000.DIR data
    scb_lbn    = dir_lbn + 1                     # BITMAP.SYS SCB
    n_bm       = math.ceil(total_blocks / 4096)  # storage bitmap blocks
    bm_lbn     = scb_lbn + 1                     # BITMAP.SYS bitmap data start
    badblk_lbn = total_blocks - BADBLK_BLOCKS    # BADBLK.SYS data

    # ── build storage bitmap ──────────────────────────────────────────────
    allocated_ranges: List[Tuple[int, int]] = [
        (0, 2),                              # boot + homeblock
        (ibmaplbn, ibmapsiz),                # index file bitmap
        (hdr_base, INDEXF_SLOTS),            # 634 header slots in INDEXF retr.
        (dir_lbn,  1),                       # 000000.DIR data
        (scb_lbn,  1 + n_bm),               # BITMAP.SYS SCB + bitmap
        (badblk_lbn, BADBLK_BLOCKS),         # BADBLK.SYS
    ]
    scb_data, bm_data = make_bitmap_sys(total_blocks, allocated_ranges)

    # ── MFD entries (FID, FSEQ same as FID on fresh volume) ───────────────
    mfd_entries = [
        ("INDEXF", "SYS", 1, FID_INDEXF, FID_INDEXF),
        ("BITMAP", "SYS", 1, FID_BITMAP, FID_BITMAP),
        ("BADBLK", "SYS", 1, FID_BADBLK, FID_BADBLK),
        ("000000", "DIR", 1, FID_MFD,    FID_MFD),
        ("CORIMG", "SYS", 1, FID_CORIMG, FID_CORIMG),
    ]
    n_entries = len(mfd_entries)
    dir_bytes = n_entries * DIR_ENTRY_SZ

    # ── INDEXF.SYS retrieval covers boot, HB, bitmap, 634 header slots ───
    idx_retr = indexf_retrieval(ibmaplbn, ibmapsiz)

    # ── write disk ────────────────────────────────────────────────────────
    out.parent.mkdir(parents=True, exist_ok=True)
    dw = DiskWriter(out, total_blocks)
    try:
        # LBN 0: boot block (zeros)
        dw.write_block(0, b"\x00" * BLOCK)

        # LBN 1: homeblock
        dw.write_block(1, make_homeblock(
            ibmaplbn, ibmapsiz, maxfil, 1,
            total_blocks, volname, owner_uic, volprot,
        ))

        # LBN ibmaplbn: index file bitmap (FIDs 1-5 in use)
        ibm = bytearray(ibmapsiz * BLOCK)
        for fid in range(1, N_SYS_FIDS + 1):
            bit = fid - 1
            ibm[bit // 8] |= 1 << (bit % 8)
        for i in range(ibmapsiz):
            dw.write_block(ibmaplbn + i, ibm[i*BLOCK:(i+1)*BLOCK])

        # File headers (LBN hdr_base + fid - 1)
        dw.write_block(hdr_base + 0, make_file_header(
            fid=FID_INDEXF, name="INDEXF", ext="SYS", version=1,
            retrieval=idx_retr,
            owner_uic=owner_uic, is_system=True,
        ))
        dw.write_block(hdr_base + 1, make_file_header(
            fid=FID_BITMAP, name="BITMAP", ext="SYS", version=1,
            retrieval=[(scb_lbn, 1), (bm_lbn, n_bm)],
            owner_uic=owner_uic, is_system=True,
        ))
        dw.write_block(hdr_base + 2, make_file_header(
            fid=FID_BADBLK, name="BADBLK", ext="SYS", version=1,
            retrieval=[(badblk_lbn, BADBLK_BLOCKS)],
            owner_uic=owner_uic, is_system=True,
        ))
        dw.write_block(hdr_base + 3, make_file_header(
            fid=FID_MFD, name="000000", ext="DIR", version=1,
            retrieval=[(dir_lbn, 1)],
            owner_uic=owner_uic, is_dir=True,
            ufat_rtyp=1, ufat_mrs=DIR_ENTRY_SZ,
            ufat_hiblk=1, ufat_efblk=1, ufat_ffbyt=dir_bytes,
        ))
        dw.write_block(hdr_base + 4, make_file_header(
            fid=FID_CORIMG, name="CORIMG", ext="SYS", version=1,
            retrieval=[],
            owner_uic=owner_uic, is_system=True,
        ))

        # 000000.DIR data block
        dw.write_block(dir_lbn, make_dir_block(mfd_entries))

        # BITMAP.SYS: SCB block + bitmap blocks
        dw.write_block(scb_lbn, scb_data)
        for i in range(n_bm):
            dw.write_block(bm_lbn + i, bm_data[i*BLOCK:(i+1)*BLOCK])

        # BADBLK.SYS: bad block descriptor at VBN 1 (§5.3.2)
        # Map area sans M.ESQN/ERVN/EFNU/EFSQ; CTSZ=0, LBSZ=1, USE=0, MAX=0
        # Remainder filled with 0xFF (FORMAT convention; checksum not maintained)
        bb = bytearray(b"\xFF" * BLOCK)
        bb[0] = 0x00   # M.CTSZ = 0
        bb[1] = 0x01   # M.LBSZ = 1
        bb[2] = 0x00   # M.USE  = 0
        bb[3] = 0x00   # M.MAX  = 0
        bb[4] = 0x00   # (padding zeros to match FORMAT)
        bb[5] = 0x00
        bb[6] = 0x00
        bb[7] = 0x00
        dw.write_block(badblk_lbn, bytes(bb))

    finally:
        dw.close()

    print(f"Written {out}  ({total_blocks:,} blocks = {total_blocks*BLOCK:,} bytes)")
    print(f"  label={volname!r}  owner={owner_uic:#06x}  ibmaplbn={ibmaplbn}")
    print(f"  hdr_base={hdr_base}  dir_lbn={dir_lbn}  scb_lbn={scb_lbn}")
    print(f"  badblk_lbn={badblk_lbn}  n_bm={n_bm}")


# ─────────────────────────── directory-tree mode ────────────────────────────

@dataclass
class FileSpec:
    path: Path
    name: str
    ext: str
    version: int
    is_dir: bool = False
    fid: int = 0
    data_lbn: int = 0
    data_blocks: int = 0
    size_bytes: int = 0
    dir_entries: List[Tuple[str, str, int, int, int]] = field(default_factory=list)
    parent_path: Optional[Path] = None
    converted_data: Optional[bytes] = None
    record_size: int = 0
    file_attrs: Optional[FileAttrs] = None
    classification: str = ""
    magic_mime: str = ""


def _stream_to_var_fdcr(data: bytes) -> bytes:
    """Convert Unix LF text to ODS-1 R.VAR+FD.CR format."""
    encoded, _ = text_to_var_fdcr(data)
    return encoded


def scan_tree(root: Path, deep: bool) -> Tuple[List, List]:
    import sys
    dirs: List[Tuple[Path, Path]] = []
    files: List[Tuple[Path, Path]] = []
    queue = [(root, 0)]
    while queue:
        cur, depth = queue.pop(0)
        for p in sorted(cur.iterdir()):
            if p.is_file():
                files.append((p, cur))
            elif p.is_dir():
                if depth >= 1 and not deep:
                    print(f"Warning: nested dir {p.relative_to(root)} skipped "
                          "(use --deep-dirs)", file=sys.stderr)
                    continue
                dirs.append((p, cur))
                queue.append((p, depth + 1))
    return dirs, files


def blocks_for_size(size: int) -> int:
    return (size + BLOCK - 1) // BLOCK if size > 0 else 0


def make_tree_file_header(s: FileSpec, owner_uic: int,
                           fileprot: int) -> bytes:
    """File header for directory-tree mode (user files and dirs)."""
    retrieval = [(s.data_lbn, s.data_blocks)] if s.data_blocks else []

    if s.is_dir:
        # RSX-11M convention: directories report as full blocks.
        # efblk = data_blocks + 1, ffbyt = 0  (means "entire last block used").
        eof_vbn, eof_byte = eof_fields(s.size_bytes)
        return make_file_header(
            fid=s.fid, name=s.name, ext=s.ext, version=s.version,
            retrieval=retrieval, owner_uic=owner_uic, is_dir=True,
            ufat_rtyp=1, ufat_mrs=DIR_ENTRY_SZ,
            ufat_hiblk=s.data_blocks,
            ufat_efblk=eof_vbn,
            ufat_ffbyt=eof_byte,
        )

    total_blk = sum(cnt for _, cnt in retrieval)
    eof_vbn, eof_byte = eof_fields(s.size_bytes)
    attrs = s.file_attrs or FileAttrs(
        rtyp=R_VAR if s.classification == "text" else R_FIX,
        ratt=(FD_CR if s.classification == "text" else 0),
        rsiz=s.record_size if s.classification == "text" else BLOCK,
        hiblk=total_blk,
        efblk=eof_vbn,
        ffbyt=eof_byte,
    )
    return make_file_header(
        fid=s.fid, name=s.name, ext=s.ext, version=s.version,
        retrieval=retrieval, owner_uic=owner_uic,
        ufat_rtyp=attrs.rtyp, ufat_ratt=attrs.ratt, ufat_mrs=attrs.rsiz,
        ufat_hiblk=attrs.hiblk, ufat_efblk=attrs.efblk, ufat_ffbyt=attrs.ffbyt,
    )


def build_from_tree(root: Path, out: Path, total_blocks_arg: int,
                    label: str, owner_uic: int, volprot: int,
                    fileprot: int, cluster: int, deep: bool,
                    raw_mode: bool = False,
                    var_cr_patterns: Optional[Sequence[str]] = None) -> None:
    """Create an ODS-1 image populated from a directory tree.

    Uses the same FORMAT-style layout as build_empty():
      ibmaplbn = total_blocks // 2   (bitmap at disk midpoint)
      hdr_base = ibmaplbn + 1        (headers immediately after bitmap)
      INDEXF.SYS covers 634 header slots  (hdr_base .. hdr_base+633)
      MFD data at hdr_base + INDEXF_SLOTS
      BITMAP.SYS data (SCB + n_bm blocks) follows MFD data
      BADBLK.SYS at last BADBLK_BLOCKS of disk
      CORIMG.SYS present as FID 5 (empty, no data blocks)
      User dirs and files start after BITMAP.SYS data
    """
    dirs, files = scan_tree(root, deep=deep)

    specs: List[FileSpec] = [
        FileSpec(Path(""), "INDEXF", "SYS", 1),
        FileSpec(Path(""), "BITMAP", "SYS", 1),
        FileSpec(Path(""), "BADBLK", "SYS", 1),
        FileSpec(Path(""), "000000", "DIR", 1, is_dir=True, parent_path=root),
        FileSpec(Path(""), "CORIMG", "SYS", 1),
    ]
    for dir_path, parent_path in dirs:
        n = sanitize_rad50(dir_path.name, 9)
        specs.append(FileSpec(dir_path, n, "DIR", 1, is_dir=True,
                               parent_path=parent_path))
    for file_path, parent_dir in files:
        n, e, v = split_files11_name(file_path.name)
        specs.append(FileSpec(file_path, n, e, v, parent_path=parent_dir))

    for i, s in enumerate(specs, start=1):
        s.fid = i

    by_fid  = {s.fid: s for s in specs}
    mfd     = by_fid[FID_MFD]
    max_fid = len(specs)

    # Classify files before sizing so header-derived payload sizes can be honored.
    for s in specs:
        if s.is_dir or s.fid <= N_SYS_FIDS:
            continue
        if not s.path.is_file():
            continue
        source_bytes = s.path.read_bytes()
        cls = classify_source_file(s.path, root, raw_mode=raw_mode,
                                   var_cr_patterns=var_cr_patterns,
                                   source_bytes=source_bytes)
        s.classification = cls.reason
        s.magic_mime = cls.magic_mime
        if cls.header_attrs is not None:
            s.file_attrs = cls.header_attrs
            s.converted_data = source_bytes
            s.size_bytes = len(source_bytes)
            s.record_size = cls.header_attrs.rsiz
        elif cls.is_text:
            s.converted_data, s.record_size = text_to_var_fdcr(source_bytes)
            s.file_attrs = FileAttrs(
                rtyp=R_VAR, ratt=FD_CR, rsiz=s.record_size,
                hiblk=0, efblk=0, ffbyt=0,
            )
        else:
            s.converted_data = source_bytes
            s.record_size = BLOCK
            s.file_attrs = FileAttrs(
                rtyp=R_FIX, ratt=FD_BLK, rsiz=BLOCK,
                hiblk=0, efblk=0, ffbyt=0,
            )

    # Build directory entries
    children: Dict[Path, List[FileSpec]] = defaultdict(list)
    for s in specs:
        if s.parent_path is not None:
            children[s.parent_path].append(s)

    for fid in (FID_INDEXF, FID_BITMAP, FID_BADBLK, FID_MFD, FID_CORIMG):
        s = by_fid[fid]
        mfd.dir_entries.append((s.name, s.ext, s.version, s.fid, s.fid))
    for s in sorted(children[root], key=lambda x: (x.name, x.ext, x.version)):
        if s.fid <= N_SYS_FIDS:
            continue   # already added explicitly above
        mfd.dir_entries.append((s.name, s.ext, s.version, s.fid, s.fid))

    for s in specs:
        if s.is_dir and s.fid > N_SYS_FIDS:
            for child in sorted(children[s.path],
                                 key=lambda x: (x.name, x.ext, x.version)):
                s.dir_entries.append(
                    (child.name, child.ext, child.version, child.fid, child.fid))

    # ── layout constants ─────────────────────────────────────────────────────
    total_blocks = total_blocks_arg
    ibmapsiz     = max(1, math.ceil(max_fid / 4096))
    ibmaplbn     = total_blocks // 2
    hdr_base     = ibmaplbn + ibmapsiz
    maxfil       = ibmaplbn // 8 - BADBLK_BLOCKS - 1
    n_bm         = math.ceil(total_blocks / 4096)
    badblk_lbn   = total_blocks - BADBLK_BLOCKS

    # ── file sizes ────────────────────────────────────────────────────────────
    for s in specs:
        if s.is_dir:
            s.size_bytes  = max(BLOCK, len(s.dir_entries) * DIR_ENTRY_SZ)
            s.data_blocks = blocks_for_size(s.size_bytes)
        elif s.fid in (FID_INDEXF, FID_CORIMG):
            s.size_bytes  = 0          # no data blocks; retrieval covers data
            s.data_blocks = 0
        elif s.fid == FID_BITMAP:
            s.size_bytes  = (1 + n_bm) * BLOCK   # SCB + bitmap blocks
            s.data_blocks = 1 + n_bm
        elif s.fid == FID_BADBLK:
            s.size_bytes  = BADBLK_BLOCKS * BLOCK
            s.data_blocks = BADBLK_BLOCKS
        else:
            if s.size_bytes == 0:
                s.size_bytes  = len(s.converted_data) if s.converted_data else 0
            s.data_blocks = blocks_for_size(s.size_bytes)
            if s.file_attrs is not None:
                s.file_attrs = FileAttrs(
                    rtyp=s.file_attrs.rtyp,
                    ratt=s.file_attrs.ratt,
                    rsiz=s.file_attrs.rsiz,
                    hiblk=s.data_blocks,
                    efblk=eof_fields(s.size_bytes)[0],
                    ffbyt=eof_fields(s.size_bytes)[1],
                )

    # ── data LBN assignment ───────────────────────────────────────────────────
    # Fixed placements for system files
    mfd_data_blocks = by_fid[FID_MFD].data_blocks
    dir_lbn         = hdr_base + INDEXF_SLOTS        # MFD data
    scb_lbn         = dir_lbn + mfd_data_blocks      # BITMAP.SYS SCB
    bm_lbn          = scb_lbn + 1                    # BITMAP.SYS bitmap data
    user_data_base  = bm_lbn + n_bm                  # first user-file LBN

    by_fid[FID_INDEXF].data_lbn  = 0          # no body block
    by_fid[FID_BITMAP].data_lbn  = scb_lbn
    by_fid[FID_BADBLK].data_lbn  = badblk_lbn
    by_fid[FID_MFD   ].data_lbn  = dir_lbn
    by_fid[FID_CORIMG].data_lbn  = 0          # no body block

    next_lbn = user_data_base
    for s in specs:
        if s.fid <= N_SYS_FIDS:
            continue
        s.data_lbn  = next_lbn
        next_lbn   += s.data_blocks

    if next_lbn > badblk_lbn:
        raise SystemExit(
            f"Files too large for disk: need LBN {next_lbn}, "
            f"BADBLK starts at {badblk_lbn}  (use --size to increase disk size)")

    # ── storage bitmap ────────────────────────────────────────────────────────
    alloc: List[Tuple[int, int]] = [
        (0,          2),                        # boot + homeblock
        (ibmaplbn,   ibmapsiz),                 # index file bitmap
        (hdr_base,   INDEXF_SLOTS),             # 634 header slots
        (dir_lbn,    mfd_data_blocks),          # MFD data
        (scb_lbn,    1 + n_bm),                 # BITMAP.SYS SCB + bitmap
        (badblk_lbn, BADBLK_BLOCKS),            # BADBLK.SYS
    ]
    for s in specs:
        if s.fid > N_SYS_FIDS and s.data_blocks:
            alloc.append((s.data_lbn, s.data_blocks))
    scb_data, bm_data = make_bitmap_sys(total_blocks, alloc)

    idx_retr = indexf_retrieval(ibmaplbn, ibmapsiz)

    # ── write disk ────────────────────────────────────────────────────────────
    out.parent.mkdir(parents=True, exist_ok=True)
    dw = DiskWriter(out, total_blocks)
    try:
        # Boot block
        dw.write_block(0, b"\x00" * BLOCK)

        # Homeblock
        dw.write_block(1, make_homeblock(
            ibmaplbn, ibmapsiz, maxfil, cluster,
            total_blocks, label, owner_uic, volprot,
        ))

        # Index file bitmap
        ibm = bytearray(ibmapsiz * BLOCK)
        for s in specs:
            bit = s.fid - 1
            ibm[bit // 8] |= 1 << (bit % 8)
        for i in range(ibmapsiz):
            dw.write_block(ibmaplbn + i, ibm[i*BLOCK:(i+1)*BLOCK])

        # ── system file headers ───────────────────────────────────────────────
        dw.write_block(hdr_base + 0, make_file_header(
            fid=FID_INDEXF, name="INDEXF", ext="SYS", version=1,
            retrieval=idx_retr, owner_uic=owner_uic, is_system=True,
        ))
        dw.write_block(hdr_base + 1, make_file_header(
            fid=FID_BITMAP, name="BITMAP", ext="SYS", version=1,
            retrieval=[(scb_lbn, 1), (bm_lbn, n_bm)],
            owner_uic=owner_uic, is_system=True,
        ))
        dw.write_block(hdr_base + 2, make_file_header(
            fid=FID_BADBLK, name="BADBLK", ext="SYS", version=1,
            retrieval=[(badblk_lbn, BADBLK_BLOCKS)],
            owner_uic=owner_uic, is_system=True,
        ))
        dw.write_block(hdr_base + 3,                 # 000000.DIR (MFD)
                       make_tree_file_header(by_fid[FID_MFD], owner_uic, fileprot))
        dw.write_block(hdr_base + 4, make_file_header(
            fid=FID_CORIMG, name="CORIMG", ext="SYS", version=1,
            retrieval=[], owner_uic=owner_uic, is_system=True,
        ))

        # ── user file headers ─────────────────────────────────────────────────
        for s in specs:
            if s.fid <= N_SYS_FIDS:
                continue
            dw.write_block(hdr_base + s.fid - 1,
                           make_tree_file_header(s, owner_uic, fileprot))

        # ── BITMAP.SYS data: SCB + bitmap blocks ──────────────────────────────
        dw.write_block(scb_lbn, scb_data)
        for i in range(n_bm):
            dw.write_block(bm_lbn + i, bm_data[i*BLOCK:(i+1)*BLOCK])

        # ── BADBLK.SYS data: bad block descriptor at VBN 1 ───────────────────
        bb = bytearray(b"\xFF" * BLOCK)
        bb[0:8] = b"\x00\x01\x00\x00\x00\x00\x00\x00"
        dw.write_block(badblk_lbn, bytes(bb))
        # remaining BADBLK blocks stay zero (disk was truncated to zeros)

        # ── MFD and user file/dir data ────────────────────────────────────────
        per = BLOCK // DIR_ENTRY_SZ
        for s in specs:
            if s.data_blocks == 0 or s.fid in (FID_BITMAP, FID_BADBLK):
                continue
            if s.is_dir:
                for i in range(0, max(1, len(s.dir_entries)), per):
                    dw.write_block(s.data_lbn + (i // per),
                                   make_dir_block(s.dir_entries[i:i+per]))
                continue
            data = s.converted_data or b""
            for i in range(s.data_blocks):
                dw.write_block(s.data_lbn + i, data[i*BLOCK:(i+1)*BLOCK])
    finally:
        dw.close()

    n_files = sum(1 for s in specs if not s.is_dir and s.fid > N_SYS_FIDS)
    n_dirs  = sum(1 for s in specs if s.is_dir and s.fid > N_SYS_FIDS)
    print(f"Written {out}  ({total_blocks:,} blocks)")
    print(f"  label={label!r}  ibmaplbn={ibmaplbn}  hdr_base={hdr_base}")
    print(f"  dir_lbn={dir_lbn}  scb_lbn={scb_lbn}  badblk_lbn={badblk_lbn}")
    print(f"  files={n_files}  dirs={n_dirs}  total_fids={max_fid}")


# ─────────────────────────── main ────────────────────────────────────────────

def main() -> None:
    ap = argparse.ArgumentParser(
        description="Build ODS-1 .dsk image (empty volume or from directory)")
    ap.add_argument("input_dir", nargs="?",
                    help="Source directory (omit with --empty)")
    ap.add_argument("output_dsk")
    ap.add_argument("--empty", action="store_true",
                    help="Create empty ODS-1 volume (no input directory needed)")
    ap.add_argument("--size", default=str(DEFAULT_BLOCKS),
                    help=f"Disk size: blocks, NNNk, or NNNm "
                         f"(default {DEFAULT_BLOCKS} = {DEFAULT_BLOCKS*BLOCK//1024//1024} MB)")
    ap.add_argument("--label",   default="TESTDSK")
    ap.add_argument("--owner",   default="1,1")
    ap.add_argument("--volprot", default="0xE000")
    ap.add_argument("--fileprot", default="0x0000")
    ap.add_argument("--cluster", type=int, default=1)
    ap.add_argument("--deep-dirs", action="store_true",
                    help="Allow nested subdirectories")
    ap.add_argument("--raw", action="store_true",
                    help="Store text files without record conversion")
    ap.add_argument("--var-cr", action="append", default=[],
                    help="Comma-separated glob patterns that force VAR+CR text")
    args = ap.parse_args()

    out         = Path(args.output_dsk)
    owner_uic   = parse_uic(args.owner)
    volprot     = parse_prot(args.volprot)
    fileprot    = parse_prot(args.fileprot)
    total_blocks = parse_size(args.size)

    var_cr_patterns: List[str] = []
    for entry in args.var_cr:
        var_cr_patterns.extend(p.strip() for p in entry.split(",") if p.strip())

    if args.empty:
        build_empty(out, total_blocks, args.label, owner_uic, volprot)
    else:
        if not args.input_dir:
            ap.error("input_dir required unless --empty is specified")
        root = Path(args.input_dir)
        if not root.is_dir():
            raise SystemExit(f"Input directory not found: {root}")
        build_from_tree(root, out, total_blocks, args.label,
                        owner_uic, volprot, fileprot,
                        args.cluster, deep=args.deep_dirs,
                        raw_mode=args.raw, var_cr_patterns=var_cr_patterns)


if __name__ == "__main__":
    main()
