#!/usr/bin/env python3
"""
Cutdown, importable DesignaKnit .stp binary reader for core pattern outputs.

This minimal variant focuses strictly on the binary data needed
for core outputs: pattern grids, PNG/SVG rendering, color &
stitch palettes, cable definitions, stitch definitions, pattern notes, and
structural chunk mapping.

Non-essential sections and internal editor metadata are labeled with offsets in the chunk
and header maps so file boundaries stay exact, but are otherwise ignored.

Binary Layout & XOR Decryption
------------------------------
Only the RLE payloads inside `color_pattern` and `stitch_pattern` block chains
are XOR-encrypted. Every section boundary and 4-byte block header
(`int16 end_row`, `int16 size`) is plaintext. `derive_xor_key()` reconstructs the
21,000-byte symmetric keystream from plaintext header seeds (`currentver`,
`DesignerNum`, `PatternCollectionNumber`, `RandomNum`,
`DesignerProtectionOptions`, `DesignersCustomerLicence`, `DesignerMessage`),
and each block payload is XORed starting from `key[0]`.
"""

import struct
import zlib  # for saving png without loading the PIL


# We only need `DAKPatternConverter`
__all__ = [
    "STPError",
    "STITCH_FONT_NAMES",
    "ChunkInfo",
    "DAKColor",
    "DAKStitch",
    "STPBlock",
    "STPHeader",
    "PATHeader",
    "CableDefinition",
    "StitchDefinition",
    "Cell",
    "DAKPatternConverter",
    "rle",
    "inspect_stp_chunks",
    "parse_pat_file",
    "read_pat_file",
    "build_synthetic_stp",
]

TEXT_ENCODING = "cp1252"
_INT32_MIN = -(1 << 31)
_INT32_MAX = (1 << 31) - 1

# for XOR encoding
KEY_CONCAT_LIMITS_DK9 = (0x06, 0x15, 0x24, 0x29, 0x38, 0x47)
KEY_CONCAT_LIMITS_LEGACY = (0x6E, 0x7D, 0x8C, 0xAA, 0xB9, 0xC8)

SYMBDEF_SLOTS = (
    "hand_rs_knit",
    "hand_ws_purl",
    "hand_rs_purl",
    "hand_ws_knit",
    "machine",
)

STITCH_FONT_NAMES = {
    0x20: "Knit",
    0x2E: "Purl",
    0x30: "Hold / Non-Knit",
    0x32: "Tuck 2",
    0x34: "Tuck 4",
    0x2B: "Tuck",
    0x3D: "Slip",
    0x22: "Transfer / Double Eye",
    0x23: "Miss / Float",
    0x83: "Yarn Over",
    0x84: "Knit 2 Together",
    0x85: "Slip Slip Knit",
    0x86: "Centered Double Decrease",
    0x87: "Make 1 Left",
    0x88: "Make 1 Right",
    0x89: "Purl 2 Together",
    0x8A: "Slip 1, Knit 1, Pass Over",
}


class STPError(ValueError):
    """Raised when an .stp file is invalid, truncated, or structurally corrupt."""


# ---------------------------------------------------------------------------
# Low-level binary helpers
# ---------------------------------------------------------------------------

def getWordAt(data, i):
    return struct.unpack_from("<H", data, i)[0]


def getSignedWordAt(data, i):
    return struct.unpack_from("<h", data, i)[0]


def getDWordAt(data, i):
    return struct.unpack_from("<I", data, i)[0]


def getSignedDWordAt(data, i):
    return struct.unpack_from("<i", data, i)[0]


def putWordAt(data, i, x):
    data[i] = x & 0xFF
    data[i + 1] = (x >> 8) & 0xFF


def _pascal_bytes(data, i, field_size=None):
    size = data[i] & 0xFF
    if field_size is not None:
        size = min(size, field_size - 1)
    return bytes(data[i + 1 : i + 1 + size])


def getStringAt(data, i, field_size=None):
    return _pascal_bytes(data, i, field_size).decode(TEXT_ENCODING, "replace")


def _cstr(data):
    return bytes(data).split(b"\0", 1)[0].decode(TEXT_ENCODING, "replace").rstrip()


def _need(data, pos, size, what):
    if pos < 0 or pos + size > len(data):
        raise STPError(
            "file truncated while reading {} at offset {:#x}".format(what, pos)
        )


def _check_int32(value):
    if not _INT32_MIN <= value <= _INT32_MAX:
        raise STPError("integer overflow while deriving decryption key")
    return value


def _trunc_mod(a, b):
    r = abs(a) % abs(b)
    return -r if a < 0 else r


def _int_to_str(value):
    return str(value).encode("ascii")[:15]


def _append_short(dst, src, max_len):
    return (dst + src)[:max_len]


def rle(raw_row):
    """Run-length encode a single row of byte values for DK9 .stp blocks."""
    n = len(raw_row)
    if n == 0:
        return b""
    out = bytearray()
    i = 0
    while i < n:
        val = raw_row[i] & 0xFF
        run = 1
        while i + run < n and run < 0x7E and (raw_row[i + run] & 0xFF) == val:
            run += 1
        if run == 1 and val < 0x7F:
            out.append(val)
        else:
            out.append(0x80 | run)
            out.append(val)
        i += run
    return bytes(out)


# ---------------------------------------------------------------------------
# Header fields (required for outputs/decryption) + labeled ignored regions
# ---------------------------------------------------------------------------

_HEADER_FIELDS = (
    ("width", 0x07, "h", "patternstitches"),
    ("height", 0x09, "h", "patternrows"),
    ("xrepeats", 0x0B, "h", "xrepeats"),
    ("yrepeats", 0x0D, "h", "yrepeats"),
    ("cable_count", 0x1B, "h", "ContainsCables"),
    ("stitch_def_count", 0x1D, "h", "ContainsSymDefs"),
    ("main_colour", 0x1F, "B", "PatColour"),
    ("currentver", 0x20, "B", "curr_ver"),
    ("cway_method", 0x2C, "B", "cwayMethod"),
    ("stitch_font_number", 0x2E, "B", "StitchFontNumber"),
    ("has_stitch_pattern", 0x30, "B", "HasStitchPattern"),
    ("designer_num", 0x35, "i", "DesignerNum"),
    ("pattern_collection_number", 0x39, "i", "PatternCollectionNumber"),
    ("random_num", 0x3D, "h", "RandomNum"),
    ("designer_protection_options", 0x3F, "H", "DesignerProtectionOptions"),
    ("font_name", 0xB1, "c32", "FontName"),
    ("version", 0xD8, "B", "DK89"),
    ("start_hknitting_at_left", 0xE9, "B", "StartKnittingLeft"),
    ("circular_not_flat", 0xEA, "B", "Circular"),
    ("start_hknitting_wrong_side", 0xEC, "B", "StartKnittingOtherSide"),
    ("has_colour_pattern", 0xED, "B", "ColorPattern"),
    ("has_pubrec", 0xEF, "B", "Pubrec"),
    ("has_trace_image", 0xF4, "B", "TraceImage"),
)

# Regions of the 0xF8-byte header labeled in metadata tables but not parsed.
_IGNORED_HEADER_REGIONS = (
    (0x03, 4, "Internal memory sizes (ignored)"),
    (0x0F, 12, "Editor selection box bounds (ignored)"),
    (0x21, 11, "Editor paint & colourway UI flags (ignored)"),
    (0x31, 4, "Grid & palette UI flags (ignored)"),
    (0x41, 112, "Protection strings [XOR seed only] & palette UI state (ignored)"),
    (0xD1, 7, "Jacquard sequence & SRDS flags (ignored)"),
    (0xD9, 16, "Stitch Designer ruler coordinates (ignored)"),
    (0xEE, 1, "Changer flag (ignored)"),
    (0xF0, 4, "Machine tech numbers E6000/E8000 (ignored)"),
    (0xF5, 3, "Spare header bytes (ignored)"),
)


# ---------------------------------------------------------------------------
# Minimal domain classes
# ---------------------------------------------------------------------------

class ChunkInfo:
    """Structural section/block metadata extracted without decryption."""

    def __init__(self, kind, label, offset, size, encrypted=False, end_row=None, detail=""):
        self.kind = kind
        self.label = label
        self.offset = offset
        self.size = size
        self.encrypted = encrypted
        self.end_row = end_row
        self.detail = detail

    @property
    def end_offset(self):
        return self.offset + self.size


class STPHeader:
    """Core subset of the 0xF8-byte StitchPattern header."""

    file_format = "STP (D7c)"
    # Safe defaults for optional machine fields referenced by external exporters.
    stp_use_changer = 0
    e6000_tech_num = 0
    e8000_tech_num = 0

    def __init__(self, raw):
        buf = raw[:0xF8]
        self.magic = bytes(buf[0:3])
        for name, off, kind, _ in _HEADER_FIELDS:
            if kind == "B":
                v = buf[off]
            elif kind in ("h", "H", "i"):
                v = struct.unpack_from("<" + kind, buf, off)[0]
            else:
                v = _cstr(buf[off : off + int(kind[1:])])
            setattr(self, name, v)

    @property
    def stores_cables(self):
        return self.version >= 7

    @property
    def stores_stitch_definitions(self):
        return self.version >= 16

    def field_rows(self):
        rows = []
        for attr, off, kind, dk_name in _HEADER_FIELDS:
            val = getattr(self, attr)
            rows.append(
                {
                    "offset": off,
                    "dk_name": dk_name,
                    "attr": attr,
                    "kind": kind,
                    "value": val,
                }
            )
        for off, size, label in _IGNORED_HEADER_REGIONS:
            rows.append(
                {
                    "offset": off,
                    "dk_name": label,
                    "attr": "ignored",
                    "kind": f"{size}B",
                    "value": f"skipped ({size} bytes)",
                }
            )
        rows.sort(key=lambda r: r["offset"])
        return rows


_PAT_HEADER_FIELDS = (
    ("width", 0x13A, "h", "patternstitches"),
    ("height", 0x13C, "h", "patternrows"),
    ("xrepeats", 0x13E, "h", "xrepeats"),
    ("yrepeats", 0x140, "h", "yrepeats"),
    ("main_colour", 0x151, "B", "PatMainColour"),
    ("currentver", 0x152, "B", "currentver"),
    ("cway_method", 0x15A, "B", "Legacy Mode / cwayMethod"),
)

_PAT_IGNORED_HEADER_REGIONS = (
    (0x03, 129, "DOS ASCII color map [fallback palette only] (ignored)"),
    (0x84, 129, "DOS secondary color map (ignored)"),
    (0x105, 48, "16-color EGA/VGA BGR palette [fallback palette only] (ignored)"),
    (0x135, 5, "Legacy color count / mode flags (ignored)"),
    (0x142, 15, "Editor selection box bounds & pre-DK7 flags (ignored)"),
    (0x153, 7, "Legacy paint UI buttons & state (ignored)"),
    (0x15B, 10, "Legacy DOS tail flags & internal memory sizes (ignored)"),
)

class PATHeader:
    """Core subset of the 0x165-byte header of legacy DesignaKnit .pat (D4C/D6C) files."""

    stores_cables = False
    stores_stitch_definitions = False
    cable_count = 0
    stitch_def_count = 0
    stitch_font_number = 0
    start_hknitting_at_left = 0
    circular_not_flat = 0
    start_hknitting_wrong_side = 0
    has_colour_pattern = 1
    has_stitch_pattern = 0
    stp_use_changer = 0
    e6000_tech_num = 0
    e8000_tech_num = 0
    pattern_collection_number = 0
    has_pubrec = 0
    has_trace_image = 0

    def __init__(self, raw):
        buf = raw[:0x165]
        self.magic = bytes(buf[0:3])
        self.version = 4 if self.magic == b"D4C" else 6
        self.file_format = "PAT ({})".format(self.magic.decode("ascii", "replace"))
        self.font_name = ""
        for name, off, kind, _ in _PAT_HEADER_FIELDS:
            if kind == "B":
                v = buf[off]
            else:
                v = struct.unpack_from("<" + kind, buf, off)[0]
            setattr(self, name, v)

    def field_rows(self):
        rows = []
        for attr, off, kind, dk_name in _PAT_HEADER_FIELDS:
            rows.append(
                {
                    "offset": off,
                    "dk_name": dk_name,
                    "attr": attr,
                    "kind": kind,
                    "value": getattr(self, attr),
                }
            )
        for off, size, label in _PAT_IGNORED_HEADER_REGIONS:
            rows.append(
                {
                    "offset": off,
                    "dk_name": label,
                    "attr": "ignored",
                    "kind": f"{size}B",
                    "value": f"skipped ({size} bytes)",
                }
            )
        rows.sort(key=lambda r: r["offset"])
        return rows


class DAKColor:
    """Core fields of a 25-byte DesignaKnit PatItem entry."""

    def __init__(self, code=0x10, n=0, symbol=0, name="", r=0, g=0, b=0, binary=None, index=0):
        self.index = index
        if binary is not None:
            self.code = binary[0] & 0xFF
            self.flags = self.code
            self.symbol = binary[1] & 0xFF
            # Byte 2 (temp_flag), byte 4 (memo), byte 5 (texture) are ignored.
            self.n = binary[3] & 0xFF
            self.number = self.n
            self.rgb = (binary[6] & 0xFF, binary[7] & 0xFF, binary[8] & 0xFF)
            self.name = getStringAt(binary, 9, 16)
        else:
            self.code = code
            self.flags = code
            self.n = n
            self.number = n
            self.symbol = symbol
            self.name = name
            self.rgb = (r & 0xFF, g & 0xFF, b & 0xFF)

    @property
    def defined(self):
        return bool(self.code & 0x10)

    @property
    def hex_rgb(self):
        return "#{:02X}{:02X}{:02X}".format(*self.rgb)

    @property
    def rgb_tuple(self):
        return self.rgb

    @property
    def symbol_char(self):
        return chr(self.symbol) if 32 <= self.symbol < 127 else ""


class DAKStitch:
    """Entry from the 48-slot stitch palette (SP, flags)."""

    def __init__(self, index, symbol, flags, stitch_def=None):
        self.index = index
        self.number = index + 1
        self.symbol = symbol
        self.flags = flags
        self.stitch_def = stitch_def

    @property
    def defined(self):
        return self.symbol != 0

    @property
    def symbol_char(self):
        return chr(self.symbol) if 32 <= self.symbol < 127 else ""

    @property
    def name(self):
        if self.symbol in STITCH_FONT_NAMES:
            return STITCH_FONT_NAMES[self.symbol]
        if self.stitch_def is not None:
            for abbr in self.stitch_def.abbreviations:
                if abbr:
                    return abbr
        if self.symbol_char:
            return "Stitch '{}'".format(self.symbol_char)
        if self.symbol == 0:
            return "Undefined"
        return "Stitch 0x{:02X}".format(self.symbol)


class STPBlock:
    """One RLE block of a pattern chain (`int16 end_row`, `int16 size`, payload)."""

    def __init__(self, buffer, start, xorkey=None):
        self.offset = start
        self.end_row = getSignedWordAt(buffer, start)
        self.size = getSignedWordAt(buffer, start + 2)
        if self.size < 0:
            raise STPError("negative block size {} at {:#x}".format(self.size, start))
        _need(buffer, start + 4, self.size, "block payload")
        if xorkey is not None:
            if self.size > len(xorkey):
                raise STPError(
                    "block size {} exceeds key length {} at {:#x}".format(
                        self.size, len(xorkey), start
                    )
                )
            self.data = bytearray(
                buffer[start + 4 + i] ^ xorkey[i] for i in range(self.size)
            )
        else:
            self.data = bytearray(buffer[start + 4 : start + 4 + self.size])


class CableDefinition:
    """Core crossing/text fields of a 590-byte Cable record."""

    standard_number = 0
    source = ""

    def __init__(self, raw):
        self.width = raw[0]
        self.front = raw[1]
        self.back = raw[2]
        self.flags = raw[3]
        self.code = getStringAt(raw, 0x06, 9)
        self.name = getStringAt(raw, 0x1A, 41)
        self.id = getSignedWordAt(raw, 0x46)
        self.abbreviation = getStringAt(raw, 0x48, 9)
        self.instruction1 = getStringAt(raw, 0x58, 201)
        self.instruction2 = getStringAt(raw, 0x121, 201)

    @property
    def description(self):
        return " ".join(s for s in (self.instruction1, self.instruction2) if s)

    @property
    def crosses_right(self):
        return bool(self.flags & 1)

    @property
    def purl_centre(self):
        return not (2 <= (self.flags >> 4) <= 3)

    def knit_purl(self):
        w, n1, n2 = self.width, self.front, self.back
        if n2 == 0:
            if self.crosses_right:
                return "K" * n1 + "P" * max(0, w - n1)
            return "P" * max(0, w - n1) + "K" * n1
        if n1 + n2 >= w or not self.purl_centre:
            return "K" * w
        mid = "P" * (w - n1 - n2)
        if self.crosses_right:
            return "K" * n1 + mid + "K" * n2
        return "K" * n2 + mid + "K" * n1


class StitchDefinition:
    """A 1270-byte stitch instruction record."""

    def __init__(self, raw):
        self.symbol = raw[0]
        self.abbreviations = [
            getStringAt(raw, 0x01 + 21 * i, 21) for i in range(5)
        ]
        self.instructions = [
            getStringAt(raw, 0x6A + 225 * i, 225) for i in range(5)
        ]


class Cell:
    """Resolved stitch-pattern cell (Stitch or CableDef)."""

    def __init__(self, stitch=None, cable=None, cable_offset=0):
        self.stitch = stitch
        self.cable = cable
        self.cable_offset = cable_offset

    @property
    def display_name(self):
        if self.cable is not None:
            kp = self.cable.knit_purl()
            ch = kp[self.cable_offset] if self.cable_offset < len(kp) else "K"
            return "{} ({} {}/{}, {})".format(
                self.cable.name or self.cable.abbreviation or "Cable",
                ch,
                self.cable_offset + 1,
                self.cable.width,
                self.cable.abbreviation or self.cable.code,
            )
        return self.stitch.name if self.stitch is not None else "Unknown"


# ---------------------------------------------------------------------------
# Binary Parser & Chunk Mapper
# ---------------------------------------------------------------------------

class DAKPatternConverter:
    """Minimal DesignaKnit .stp parser extracting core pattern/chart outputs."""

    stp_max_x = 2000
    stp_max_y = 3000
    header_size = 0xF8
    max_colors = 71
    color_size = 25
    color_data_size = max_colors * color_size
    max_stitches = 48
    stitch_size = 2
    stitch_data_size = max_stitches * stitch_size
    row_yarn_slot_count = 6
    max_note_lines = 10
    cable_record_size = 590
    stitch_record_size = 1270
    pubrec_header_size = 0x4D2
    notation_header_size = 0xCA
    max_notations = 30
    max_notation_lines = 8
    trace_record_size = 0x148
    cable_flag = 0x40
    xor_key_length = 21000
    stp_magic = b"D7c"
    pat_magics = (b"D4C", b"D6C")
    pat_header_size = 0x165

    def __init__(self, debug=False):
        self.debug = debug
        self.reset()

    def __repr__(self):
        return f"<DAKPatternConverter: {self.width}x{self.height}, {len(self.used_colors())} colors>"

    def reset(self):
        self.filename = None
        self.raw_bytes = b""
        self.header = None
        self.height = 0
        self.width = 0
        self.color_blocks = []
        self.stitch_blocks = []
        self.color_pattern = []
        self.stitch_pattern = []
        self.colors = {}
        self.color_list = []
        self.stitches = {}
        self.stitch_list = []
        self.notes = []
        self.cables = []
        self.stitch_definitions = []
        self.pubrec = None       # Always None in minimal parser (chunk labeled & skipped)
        self.trace_image = None  # Always None in minimal parser (chunk labeled & skipped)
        self.chunks = []
        self.warnings = []

    def _skip_pubrec(self, data, pos):
        """Determine byte span of a Publication Record without decoding its contents."""
        _need(data, pos, self.pubrec_header_size, "publication record")
        count = data[pos + 0x1D]
        if count > self.max_notations:
            raise STPError("{} notations (max {})".format(count, self.max_notations))
        pos += self.pubrec_header_size
        for _ in range(count):
            _need(data, pos, self.notation_header_size, "notation")
            nlines = getSignedWordAt(data, pos + 0x5E) & 0xFF
            if nlines > self.max_notation_lines:
                raise STPError("notation with {} text lines".format(nlines))
            lengths = struct.unpack_from("<8h", data, pos + 0x88)
            pos += self.notation_header_size
            for k in range(nlines):
                n = lengths[k]
                if not (0 <= n <= 0xFF):
                    raise STPError("bad notation line length {}".format(n))
                _need(data, pos, n, "notation text")
                pos += n
        return pos, count

    def _decode_pat_rle(self, data, start, width, height):
        """Decode plaintext .pat RLE stream starting at `start` (0x165)."""
        pos = start
        rows = []
        for row_idx in range(height):
            out = bytearray()
            while len(out) < width:
                _need(data, pos, 1, ".pat RLE row {}".format(row_idx))
                val = data[pos]
                pos += 1
                run = 1
                if val & 0x80:
                    run = val & 0x7F
                    _need(data, pos, 1, ".pat RLE repeat value")
                    val = data[pos]
                    pos += 1
                if run > 0:
                    out.extend(bytes((val,)) * run)
            if len(out) != width:
                raise STPError(".pat row {} overruns pattern width".format(row_idx))
            rows.append(bytes(out))
        return rows, pos

    def _skip_pat_post_rle(self, data, pos):
        """Advance past the optional DOS record block terminated by 0xFE."""
        n = len(data)
        if pos >= n:
            return pos
        if data[pos] == 0xFE:
            return pos + 1
        if pos + 1 < n and data[pos] == 0xFF and data[pos + 1] == 0xFE:
            return pos + 2
        cur = pos + 1
        while cur < n:
            b = data[cur]
            cur += 1
            if b == 0xFE:
                return cur
            if cur >= n:
                break
            cur += data[cur] + 1
            if cur >= n:
                break
            cur += data[cur] + 3
        return min(cur, n)

    def _inspect_pat_chunks(self, data):
        if len(data) < self.pat_header_size:
            raise STPError("file is too short for a .pat header (need 357 bytes)")
        hdr = PATHeader(data)
        width, height = hdr.width, hdr.height
        if not (0 < width <= self.stp_max_x and 0 < height <= self.stp_max_y):
            raise STPError("unsupported .pat dimensions {}x{}".format(width, height))

        chunks = [
            ChunkInfo(
                kind="header",
                label="Header (.pat DOS Tables + Properties)",
                offset=0,
                size=self.pat_header_size,
                encrypted=False,
                detail="Magic {}, {}x{}, core fields parsed (legacy UI/DOS regions ignored)".format(
                    hdr.magic.decode("ascii", "replace"), width, height
                ),
            )
        ]

        rle_start = self.pat_header_size
        _, rle_end = self._decode_pat_rle(data, rle_start, width, height)
        chunks.append(
            ChunkInfo(
                kind="color_block",
                label="Color Pattern (Plaintext RLE)",
                offset=rle_start,
                size=rle_end - rle_start,
                encrypted=False,
                end_row=height,
                detail="Rows 1..{} ({}B unencrypted RLE)".format(
                    height, rle_end - rle_start
                ),
            )
        )

        pos = rle_end
        if pos < len(data):
            sep_end = self._skip_pat_post_rle(data, pos)
            chunks.append(
                ChunkInfo(
                    kind="pat_separator",
                    label="Post-RLE / 0xFE Marker [ignored]",
                    offset=pos,
                    size=sep_end - pos,
                    encrypted=False,
                    detail="Skipped DOS separator / legacy trailer marker",
                )
            )
            pos = sep_end

        if pos + self.color_data_size <= len(data):
            chunks.append(
                ChunkInfo(
                    kind="color_palette",
                    label="Color Palette (71 x tPaltItem)",
                    offset=pos,
                    size=self.color_data_size,
                    detail="71 slots x 25 bytes (RGB, symbol, name)",
                )
            )
            pos += self.color_data_size

        changer_len = self.row_yarn_slot_count * height
        if pos + changer_len <= len(data):
            chunks.append(
                ChunkInfo(
                    kind="row_yarns",
                    label="Colour Changer Table [ignored]",
                    offset=pos,
                    size=changer_len,
                    detail="Skipped ({} rows x 6 yarn slots)".format(height),
                )
            )
            pos += changer_len

        if pos + 32 <= len(data) and data[pos] != 0:
            chunks.append(
                ChunkInfo(
                    kind="font_name",
                    label="Font Name (FontNameVer7)",
                    offset=pos,
                    size=32,
                    detail="Font '{}'".format(_cstr(data[pos : pos + 32])),
                )
            )
            pos += 32

        if pos < len(data):
            chunks.append(
                ChunkInfo(
                    kind="trailing",
                    label="Trailing / Zero-Padded Notes Buffer [ignored]",
                    offset=pos,
                    size=len(data) - pos,
                    detail="Skipped ({} trailing byte(s))".format(len(data) - pos),
                )
            )

        return chunks

    def inspect_chunks(self, data):
        """Map all .stp sections and blocks without decrypting payloads."""
        data = bytes(data)
        if len(data) < 3:
            raise STPError("file is too short to inspect")
        magic = data[0:3]
        if magic in self.pat_magics:
            return self._inspect_pat_chunks(data)
        if magic != self.stp_magic:
            raise STPError(
                "not an .stp or .pat file (expected magic b'D7c', b'D4C', or b'D6C', got {!r})".format(
                    magic
                )
            )
        if len(data) < self.header_size:
            raise STPError("file is too short for an .stp header (need 248 bytes)")

        hdr = STPHeader(data)
        width, height = hdr.width, hdr.height
        if not (0 < width <= self.stp_max_x and 0 < height <= self.stp_max_y):
            raise STPError("unsupported pattern dimensions {}x{}".format(width, height))

        chunks = [
            ChunkInfo(
                kind="header",
                label="Header (StitchPattern)",
                offset=0,
                size=self.header_size,
                encrypted=False,
                detail="{}x{}, DK version {}, core fields parsed (UI/ruler regions ignored)".format(
                    width, height, hdr.version
                ),
            )
        ]

        pos = self.header_size

        def walk_chain(chain_kind, chain_label):
            nonlocal pos
            prev_row = 0
            idx = 0
            while prev_row != height:
                _need(data, pos, 4, "{} block header".format(chain_label))
                end_row = getSignedWordAt(data, pos)
                size = getSignedWordAt(data, pos + 2)
                if end_row > height or end_row <= prev_row:
                    raise STPError("bad {} block end_row {} at {:#x}".format(chain_label, end_row, pos))
                if not (0 <= size <= self.xor_key_length):
                    raise STPError("bad {} block size {} at {:#x}".format(chain_label, size, pos))
                _need(data, pos + 4, size, "{} block payload".format(chain_label))
                chunks.append(
                    ChunkInfo(
                        kind=chain_kind,
                        label="{} Block #{}".format(chain_label, idx + 1),
                        offset=pos,
                        size=4 + size,
                        encrypted=True,
                        end_row=end_row,
                        detail="Rows {}..{} ({}B XOR RLE payload)".format(
                            prev_row + 1, end_row, size
                        ),
                    )
                )
                pos += 4 + size
                prev_row = end_row
                idx += 1

        walk_chain("color_block", "Color Pattern")
        walk_chain("stitch_block", "Stitch Pattern")

        _need(data, pos, self.color_data_size, "color palette")
        chunks.append(
            ChunkInfo(
                kind="color_palette",
                label="Color Palette (71 x PatItem)",
                offset=pos,
                size=self.color_data_size,
                detail="71 slots x 25 bytes (RGB, symbol, name)",
            )
        )
        pos += self.color_data_size

        _need(data, pos, self.stitch_data_size, "stitch palette")
        chunks.append(
            ChunkInfo(
                kind="stitch_palette",
                label="Stitch Palette (48 x 2B)",
                offset=pos,
                size=self.stitch_data_size,
                detail="48 entries of (SP, flags)",
            )
        )
        pos += self.stitch_data_size

        changer_size = self.row_yarn_slot_count * height
        _need(data, pos, changer_size, "colour changer table")
        chunks.append(
            ChunkInfo(
                kind="row_yarns",
                label="Colour Changer Table [ignored]",
                offset=pos,
                size=changer_size,
                detail="Skipped ({} rows x 6 yarn slots)".format(height),
            )
        )
        pos += changer_size

        _need(data, pos, 2, "note count")
        note_count = getWordAt(data, pos)
        if note_count > self.max_note_lines:
            raise STPError("{} note lines (max {})".format(note_count, self.max_note_lines))
        notes_start = pos
        pos += 2
        for _ in range(note_count):
            _need(data, pos, 1, "note length")
            slen = data[pos]
            _need(data, pos, 1 + slen, "note string")
            pos += 1 + slen
        chunks.append(
            ChunkInfo(
                kind="notes",
                label="Note Lines",
                offset=notes_start,
                size=pos - notes_start,
                detail="{} note line(s)".format(note_count),
            )
        )

        ncables = hdr.cable_count if hdr.stores_cables else 0
        if ncables < 0:
            raise STPError("negative cable count")
        cables_size = self.cable_record_size * ncables
        _need(data, pos, cables_size, "cable definitions")
        if ncables > 0 or hdr.stores_cables:
            chunks.append(
                ChunkInfo(
                    kind="cables",
                    label="Cable Definitions (Cable)",
                    offset=pos,
                    size=cables_size,
                    detail="{} record(s) x 590 bytes".format(ncables),
                )
            )
        pos += cables_size

        ndefs = hdr.stitch_def_count if hdr.stores_stitch_definitions else 0
        if ndefs < 0:
            raise STPError("negative stitch definition count")
        defs_size = self.stitch_record_size * ndefs
        _need(data, pos, defs_size, "stitch definitions")
        if ndefs > 0 or hdr.stores_stitch_definitions:
            chunks.append(
                ChunkInfo(
                    kind="stitch_definitions",
                    label="Stitch Definitions",
                    offset=pos,
                    size=defs_size,
                    detail="{} record(s) x 1270 bytes".format(ndefs),
                )
            )
        pos += defs_size

        if hdr.has_pubrec == ord(","):
            pub_start = pos
            pos, n_notations = self._skip_pubrec(data, pos)
            chunks.append(
                ChunkInfo(
                    kind="pubrec",
                    label="Publication Record (tPubRec) [ignored]",
                    offset=pub_start,
                    size=pos - pub_start,
                    detail="Skipped ({} notation block(s))".format(n_notations),
                )
            )

        if hdr.has_trace_image == ord("d") and pos + self.trace_record_size <= len(data):
            chunks.append(
                ChunkInfo(
                    kind="trace_image",
                    label="Trace Image (tOpdTrace) [ignored]",
                    offset=pos,
                    size=self.trace_record_size,
                    detail="Skipped (328 bytes; background trace unparsed)",
                )
            )
            pos += self.trace_record_size

        if pos < len(data):
            chunks.append(
                ChunkInfo(
                    kind="trailing",
                    label="Trailing / Padding Bytes [ignored]",
                    offset=pos,
                    size=len(data) - pos,
                    detail="Skipped ({} trailing byte(s))".format(len(data) - pos),
                )
            )

        return chunks

    def derive_xor_key(
        self,
        header,
        length=None,
        concat_limits=KEY_CONCAT_LIMITS_DK9,
        legacy_fixups=False,
    ):
        """Derive the 21,000-byte XOR keystream from plaintext header seeds."""
        if length is None:
            length = self.xor_key_length
        if len(header) < 0xB1:
            raise STPError("header too short to derive key")

        if legacy_fixups:
            h = bytearray(header)
            pair = bytes(h[0x39:0x3B])
            if pair == b"Su":
                h[0x3A] = ord("v")
            elif pair == b"Si":
                h[0x3A] = ord("h")
            elif pair == b"Jt":
                h[0x39 : 0x3B] = b"Iu"
        else:
            h = header

        designer_num = getDWordAt(h, 0x35)
        collection = getSignedDWordAt(h, 0x39)
        random_num = getSignedWordAt(h, 0x3D)
        protection = getWordAt(h, 0x3F)
        currentver = h[0x20]

        key = _check_int32((designer_num >> 1) + (protection << 2))
        key = _check_int32(key + collection)
        key = _check_int32(key + random_num)
        key = _check_int32(key + currentver)

        salt1 = getDWordAt(h, 0x39) & 0xFFFF
        salt2 = min(1, designer_num & 0xFFF)

        licence = _pascal_bytes(h, 0x41)
        ks = _pascal_bytes(h, 0x60)
        for src, cap in zip(
            (
                licence,
                _int_to_str(random_num),
                _int_to_str(currentver),
                licence,
                _int_to_str(currentver),
                _int_to_str(random_num),
            ),
            concat_limits,
        ):
            ks = _append_short(ks, src, cap)

        for i in range(1, len(ks) + 1):
            b = ks[i - 1] >> 1
            r = i % 3
            if r == 0:
                key = _check_int32(key + i * b + (salt2 + b) // 7)
            elif r == 1:
                key = _check_int32(key + (b // 5) * protection + i * salt2 + b * 6)
            else:
                key = _check_int32(key + i * salt1 + b * 4)

        ks = _int_to_str(_check_int32(key * 3))
        for mult, cap in (
            (1, 0x1E), (4, 0x2D), (2, 0x3C), (5, 0x4B), (6, 0x5A), (8, 0x69), (7, 0x78)
        ):
            ks = _append_short(ks, _int_to_str(_check_int32(key * mult)), cap)

        n = len(ks)
        return bytes((_trunc_mod(key, i) & 0xFF) ^ ks[i % n] for i in range(1, length + 1))

    def _decrypt_chain(self, data, pos, height, key):
        blocks = []
        prev = 0
        while prev != height:
            _need(data, pos, 4, "block header")
            block = STPBlock(data, pos, xorkey=key)
            if block.end_row > height or block.end_row <= prev:
                raise STPError("bad block row {} at {:#x}".format(block.end_row, pos))
            blocks.append(block)
            pos += 4 + block.size
            prev = block.end_row
        return blocks, pos

    def _decode_rle(self, blocks, width, height):
        rows = []
        start = 0
        for bi, block in enumerate(blocks):
            buf = block.data
            pos = 0
            for row in range(start, block.end_row):
                out = bytearray()
                while len(out) < width:
                    if pos >= len(buf):
                        raise STPError("row {} is truncated".format(row))
                    val = buf[pos]
                    pos += 1
                    count = 1
                    if val >= 0x7F:
                        count = val & 0x7F
                        if pos >= len(buf):
                            raise STPError("row {} is truncated".format(row))
                        val = buf[pos]
                        pos += 1
                    if count > 0:
                        out.extend(bytes((val,)) * count)
                if len(out) != width:
                    raise STPError("row {} overruns pattern width".format(row))
                rows.append(bytes(out))
            if pos != len(buf):
                self.warnings.append(
                    "block {} has {} unused bytes".format(bi, len(buf) - pos)
                )
            start = block.end_row
        if len(rows) != height:
            raise STPError("pattern has {} rows, expected {}".format(len(rows), height))
        return rows

    def _parse_pat_bytes(self, data, filename):
        """Parse core pattern, palette, and font fields from a .pat (D4C/D6C) buffer."""
        self.chunks = self._inspect_pat_chunks(data)
        self.header = hdr = PATHeader(data)
        self.width, self.height = hdr.width, hdr.height

        self.color_pattern, pos = self._decode_pat_rle(
            data, self.pat_header_size, self.width, self.height
        )
        # .pat files contain no stitch matrix; default every cell to Knit (1).
        self.stitch_pattern = [bytes([1]) * self.width for _ in range(self.height)]
        self.stitch_list = [
            DAKStitch(i, 0x20 if i == 0 else 0, 0x0F if i == 0 else 0)
            for i in range(self.max_stitches)
        ]
        self.stitches = {1: self.stitch_list[0]}

        pos = self._skip_pat_post_rle(data, pos)
        self.color_list = []
        self.colors = {}
        if pos + self.color_data_size <= len(data):
            for i in range(self.max_colors):
                entry = data[pos + self.color_size * i : pos + self.color_size * (i + 1)]
                col = DAKColor(binary=entry, index=i)
                self.color_list.append(col)
                if col.defined:
                    self.colors[i] = col
            pos += self.color_data_size

        # Fall back to the DOS 128-entry ASCII map + 16x3 EGA BGR table if needed.
        if not self.colors:
            self.color_list = [
                DAKColor(code=0, n=0, symbol=0, name="", r=0, g=0, b=0, index=i)
                for i in range(self.max_colors)
            ]
            seq = 0
            for i in range(0x80):
                a = data[0x03 + i]
                if a != 0xFF:
                    seq += 1
                    k = a & 0x0F
                    r, g, b = data[0x107 + 3 * k], data[0x106 + 3 * k], data[0x105 + 3 * k]
                    flags = 0x50 if (hdr.main_colour == i) else 0x10
                    col = DAKColor(
                        code=flags,
                        n=seq,
                        symbol=i,
                        name="DOS EGA #{}".format(k),
                        r=r,
                        g=g,
                        b=b,
                        index=i,
                    )
                    self.colors[i] = col
                    if i < self.max_colors:
                        self.color_list[i] = col
            for idx in self.used_colors():
                if idx not in self.colors and idx < 16:
                    r, g, b = data[0x107 + 3 * idx], data[0x106 + 3 * idx], data[0x105 + 3 * idx]
                    col = DAKColor(
                        code=0x10, n=idx + 1, symbol=idx, name="EGA #{}".format(idx),
                        r=r, g=g, b=b, index=idx,
                    )
                    self.colors[idx] = col
                    self.color_list[idx] = col

        # Skip ignored Colour Changer table before checking FontNameVer7.
        changer_len = self.row_yarn_slot_count * self.height
        if pos + changer_len <= len(data):
            pos += changer_len
        if pos + 32 <= len(data) and data[pos] != 0:
            hdr.font_name = _cstr(data[pos : pos + 32])

        return self

    def parse_bytes(
        self,
        data,
        filename="<bytes>",
        concat_limits=KEY_CONCAT_LIMITS_DK9,
        legacy_fixups=False,
    ):
        """Parse core pattern, palette, note, cable, and stitch-def sections."""
        self.reset()
        self.filename = filename
        data = bytes(data)
        self.raw_bytes = data

        if len(data) >= 3 and data[0:3] in self.pat_magics:
            return self._parse_pat_bytes(data, filename)

        self.chunks = self.inspect_chunks(data)
        self.header = hdr = STPHeader(data)
        self.width, self.height = hdr.width, hdr.height

        key = self.derive_xor_key(
            data, concat_limits=concat_limits, legacy_fixups=legacy_fixups
        )

        pos = self.header_size
        self.color_blocks, pos = self._decrypt_chain(data, pos, self.height, key)
        self.stitch_blocks, pos = self._decrypt_chain(data, pos, self.height, key)
        self.color_pattern = self._decode_rle(self.color_blocks, self.width, self.height)
        self.stitch_pattern = self._decode_rle(self.stitch_blocks, self.width, self.height)

        # Color palette (71 x 25 bytes)
        _need(data, pos, self.color_data_size, "color palette")
        for i in range(self.max_colors):
            entry = data[pos + self.color_size * i : pos + self.color_size * (i + 1)]
            col = DAKColor(binary=entry, index=i)
            self.color_list.append(col)
            if col.defined:
                self.colors[i] = col
        pos += self.color_data_size

        # Stitch palette (48 x 2 bytes)
        _need(data, pos, self.stitch_data_size, "stitch palette")
        raw_stitches = data[pos : pos + self.stitch_data_size]
        pos += self.stitch_data_size

        # Colour changer table: skip (labeled in chunk map, not parsed)
        pos += self.row_yarn_slot_count * self.height

        # Note lines
        _need(data, pos, 2, "note count")
        count = getWordAt(data, pos)
        pos += 2
        if count > self.max_note_lines:
            raise STPError("{} note lines (max {})".format(count, self.max_note_lines))
        for _ in range(count):
            _need(data, pos, 1, "note line")
            slen = data[pos]
            _need(data, pos, 1 + slen, "note line")
            self.notes.append(getStringAt(data, pos, 81))
            pos += 1 + slen

        # Cables (version >= 7)
        ncables = hdr.cable_count if hdr.stores_cables else 0
        if ncables < 0:
            raise STPError("negative cable count")
        _need(data, pos, self.cable_record_size * ncables, "cable definitions")
        self.cables = [
            CableDefinition(
                data[pos + self.cable_record_size * i : pos + self.cable_record_size * (i + 1)]
            )
            for i in range(ncables)
        ]
        pos += self.cable_record_size * ncables
        if self.cables and hdr.version < 17:
            self.warnings.append(
                "DesignaKnit ignores cable records of files saved before version 17"
            )

        # Stitch definitions (version >= 16)
        ndefs = hdr.stitch_def_count if hdr.stores_stitch_definitions else 0
        if ndefs < 0:
            raise STPError("negative stitch definition count")
        _need(data, pos, self.stitch_record_size * ndefs, "stitch definitions")
        self.stitch_definitions = [
            StitchDefinition(
                data[pos + self.stitch_record_size * i : pos + self.stitch_record_size * (i + 1)]
            )
            for i in range(ndefs)
        ]
        pos += self.stitch_record_size * ndefs

        for i in range(self.max_stitches):
            sym = raw_stitches[2 * i]
            flags = raw_stitches[2 * i + 1]
            sdef = self.stitch_definition(sym) if sym else None
            st = DAKStitch(i, sym, flags, stitch_def=sdef)
            self.stitch_list.append(st)
            if st.defined:
                self.stitches[i + 1] = st

        # Publication record & Trace image are already mapped in `self.chunks` and ignored here.
        return self

    def used_colors(self):
        seen = set()
        for row in self.color_pattern:
            seen.update(row)
        return sorted(seen)

    def color_of(self, index):
        if index in self.colors:
            return self.colors[index]
        if 0 <= index < len(self.color_list):
            return self.color_list[index]
        return DAKColor(code=0, n=0, symbol=0, name="Out of range", r=128, g=128, b=128, index=index)

    def cable_by_id(self, cable_id):
        for cable in self.cables:
            if cable.id == cable_id:
                return cable
        return None

    def stitch_definition(self, symbol):
        for d in self.stitch_definitions:
            if d.symbol == symbol:
                return d
        return None

    def row_yarn_slots(self, _row):
        """Colour changer rows are ignored in the minimal parser."""
        return []

    def stitch_cells(self):
        """Resolve stitch_pattern rows into Cell objects (bottom row 0 first)."""
        grid = []
        for r, row in enumerate(self.stitch_pattern):
            w = len(row)
            cells = [None] * w
            for i in range(w):
                v = row[i]
                nxt = row[(i + 1) % w]
                if (v & self.cable_flag) or not (nxt & self.cable_flag):
                    continue
                cid = v | ((nxt & 0x3F) << 6)
                cable = self.cable_by_id(cid)
                if cable is None:
                    raise STPError("row {} col {}: unknown cable id {}".format(r, i, cid))
                for k in range(cable.width):
                    j = (i + k) % w
                    if k and not (row[j] & self.cable_flag):
                        raise STPError("row {} col {}: cable {} is cut short".format(r, j, cid))
                    cells[j] = Cell(cable=cable, cable_offset=k)
            for i in range(w):
                if cells[i] is not None:
                    continue
                v = row[i]
                if v & self.cable_flag:
                    raise STPError("row {} col {}: stray cable cell".format(r, i))
                if not (1 <= v <= len(self.stitch_list)):
                    raise STPError("row {} col {}: bad stitch value {}".format(r, i, v))
                cells[i] = Cell(stitch=self.stitch_list[v - 1])
            grid.append(cells)
        return grid

    # ---- Standalone Indexed-Color PNG Export ----------------------------

    @staticmethod
    def _png_chunk(tag, payload):
        body = tag + payload
        crc = zlib.crc32(body) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + body + struct.pack(">I", crc)

    def to_indexed_png(self, palette_mode="minimal", top_down=True):
        """Encode `color_pattern` as an 8-bit indexed PNG (`color_type=3`).

        Args:
            palette_mode:
                "minimal" — includes only colors actually used in `color_pattern`,
                    remapped to indices `0..K-1`.
                `"original" — writes all 71 palette slots (`0..70`) into the
                    PNG PLTE chunk so pixel bytes preserve the exact `.stp` palette indices.
            top_down:
                If `True` (default), row `height - 1` (top knitted row) is
                written as PNG scanline 0. Set `False` for bottom-up row order.
        """
        if not self.color_pattern or self.width <= 0 or self.height <= 0:
            raise STPError("no parsed pattern available to export")

        mode = str(palette_mode).lower()
        if mode == "minimal":
            used = self.used_colors()
            index_map = {col_idx: pi for pi, col_idx in enumerate(used)}
            palette_rgb = [self.color_of(col_idx).rgb_tuple for col_idx in used]
        elif mode == "original":
            max_slot = max(
                [self.max_colors] + [idx + 1 for idx in self.colors.keys() if idx < 256]
            )
            index_map = {i: i for i in range(max_slot)}
            palette_rgb = [self.color_of(i).rgb_tuple for i in range(max_slot)]
        else:
            raise ValueError(
                "palette_mode must be 'minimal' or 'original'"
            )

        plte = bytearray()
        for r, g, b in palette_rgb:
            plte.extend((r & 0xFF, g & 0xFF, b & 0xFF))

        rows = self.color_pattern[::-1] if top_down else self.color_pattern
        raw_scanlines = bytearray()
        for row in rows:
            raw_scanlines.append(0)
            for val in row:
                raw_scanlines.append(index_map.get(val, 0))

        ihdr = struct.pack(">IIBBBBB", self.width, self.height, 8, 3, 0, 0, 0)
        idat = zlib.compress(bytes(raw_scanlines), 9)
        return (
            b"\x89PNG\r\n\x1a\n"
            + self._png_chunk(b"IHDR", ihdr)
            + self._png_chunk(b"PLTE", bytes(plte))
            + self._png_chunk(b"IDAT", idat)
            + self._png_chunk(b"IEND", b"")
        )

    def save_indexed_png(self, output_path, palette_mode="minimal", top_down=True):
        """Save `color_pattern` to `output_path` as an 8-bit indexed PNG.

        Args:
            output_path: Destination `.png` file path.
            palette_mode: "minimal" (minimally reduced palette) or
                "original" (original 71-entry `.stp` palette indices).
            top_down: Emit top knitted row first when `True` (default).

        Returns:
            Number of bytes written.
        """
        png_bytes = self.to_indexed_png(palette_mode=palette_mode, top_down=top_down)
        with open(output_path, "wb") as f:
            f.write(png_bytes)
        return len(png_bytes)


def inspect_stp_chunks(data):
    return DAKPatternConverter().inspect_chunks(data)


def parse_pat_file(data, filename="<bytes>", **kwargs):
    return DAKPatternConverter().parse_bytes(data, filename=filename, **kwargs)


def read_pat_file(path, **kwargs):
    with open(path, "rb") as f:
        return parse_pat_file(f.read(), filename=path, **kwargs)


def build_synthetic_stp(width=24, height=24):
    """Build a valid, XOR-encrypted DesignaKnit 9 .stp file for verification."""
    conv = DAKPatternConverter()
    hdr = bytearray(conv.header_size)
    hdr[0:3] = conv.stp_magic
    putWordAt(hdr, 0x03, width)
    putWordAt(hdr, 0x05, height)
    putWordAt(hdr, 0x07, width)
    putWordAt(hdr, 0x09, height)
    putWordAt(hdr, 0x0B, 1)
    putWordAt(hdr, 0x0D, 1)
    putWordAt(hdr, 0x1B, 1)
    putWordAt(hdr, 0x1D, 1)
    hdr[0x1F] = 32
    hdr[0x20] = ord("F")
    struct.pack_into("<i", hdr, 0x35, 10000000)
    struct.pack_into("<i", hdr, 0x39, 123)
    struct.pack_into("<h", hdr, 0x3D, 4821)
    hdr[0xB1:0xB6] = b"Arial"
    hdr[0xD8] = 0x12
    hdr[0xED] = 1

    key = conv.derive_xor_key(hdr)
    color_rows, stitch_rows = [], []
    for r in range(height):
        crow, srow = bytearray(), bytearray()
        for c in range(width):
            dx, dy = abs(c - width // 2), abs(r - height // 2)
            if (dx + dy) % 6 == 0:
                crow.append(35)
            elif (dx + dy) % 6 == 3:
                crow.append(39)
            elif r in (0, height - 1) or c in (0, width - 1):
                crow.append(33)
            else:
                crow.append(32)

            if r in (8, 16) and 10 <= c < 14:
                srow.append(1 if c == 10 else 0x40)
            elif (r + c) % 7 == 0:
                srow.append(2)
            elif (r % 4 == 2) and (c % 5 == 0):
                srow.append(5)
            else:
                srow.append(1)
        color_rows.append(bytes(crow))
        stitch_rows.append(bytes(srow))

    def pack_chain(rows):
        out = bytearray()
        for idx, row in enumerate(rows):
            xored = bytes(b ^ k for b, k in zip(rle(row), key))
            out.extend(struct.pack("<hh", idx + 1, len(xored)))
            out.extend(xored)
        return bytes(out)

    palette = bytearray(conv.color_data_size)
    for slot, (sym, box_pos, rgb, cname) in {
        32: (ord(" "), 1, (244, 241, 234), "Natural Cream"),
        33: (ord("1"), 2, (30, 41, 59), "Deep Slate"),
        35: (ord("2"), 3, (37, 99, 235), "Cobalt Blue"),
        39: (ord("3"), 4, (194, 65, 12), "Rust Terracotta"),
    }.items():
        off = slot * conv.color_size
        palette[off] = 0x50 if slot == 32 else 0x10
        palette[off + 1] = sym
        palette[off + 3] = box_pos
        palette[off + 6 : off + 9] = bytes(rgb)
        nb = cname.encode(TEXT_ENCODING)[:15]
        palette[off + 9] = len(nb)
        palette[off + 10 : off + 10 + len(nb)] = nb

    stitches = bytearray(conv.stitch_data_size)
    for idx, (sc, sf) in {
        0: (0x20, 0x0F), 1: (0x2E, 0x01), 2: (0x32, 0x05), 3: (0x34, 0x05),
        4: (0x2B, 0x05), 5: (0x3D, 0x05), 6: (0x83, 0x04), 7: (0x84, 0x04),
    }.items():
        stitches[2 * idx] = sc
        stitches[2 * idx + 1] = sf

    row_yarns = bytearray(conv.row_yarn_slot_count * height)
    note_lines = [
        b"Synthetic DesignaKnit 9 Verification Sample",
        b"Includes Fair Isle motif, tuck stitches, and 2/2 right cable",
    ]
    notes_buf = bytearray(struct.pack("<H", len(note_lines)))
    for line in note_lines:
        notes_buf.append(len(line))
        notes_buf.extend(line)

    cable = bytearray(conv.cable_record_size)
    cable[0:4] = bytes((4, 2, 2, 1))
    for off, txt in (
        (0x06, b"C422KKR"),
        (0x1A, b"2/2 Right Cross Cable"),
        (0x48, b"C4F"),
        (0x58, b"Slip 2 sts to cable needle, hold in back, K2, K2 from cable needle."),
    ):
        cable[off] = len(txt)
        cable[off + 1 : off + 1 + len(txt)] = txt
    struct.pack_into("<hh", cable, 0x44, 12, 1)

    symdef = bytearray(conv.stitch_record_size)
    symdef[0] = 0x2B
    abbr, instr = b"Tuck", b"Tuck stitch in main bed"
    for i in range(5):
        symdef[0x01 + 21 * i] = len(abbr)
        symdef[0x02 + 21 * i : 0x02 + 21 * i + len(abbr)] = abbr
        symdef[0x6A + 225 * i] = len(instr)
        symdef[0x6B + 225 * i : 0x6B + 225 * i + len(instr)] = instr

    return (
        bytes(hdr)
        + pack_chain(color_rows)
        + pack_chain(stitch_rows)
        + bytes(palette)
        + bytes(stitches)
        + bytes(row_yarns)
        + bytes(notes_buf)
        + bytes(cable)
        + bytes(symdef)
    )


if __name__ == "__main__":
    newimage = read_pat_file(path="../testdata/072.pat")
    newimage = read_pat_file(path="../testdata/Synthetic.stp")
    print(newimage)
    print("width, height:", newimage.width, newimage.height)
    print("color indices:",newimage.used_colors())
    for line in newimage.color_pattern:
        print(line)
    for y,row in enumerate(newimage.stitch_cells()):
        line = f"{y}: "
        for cell in row:
            line+= f"{cell.display_name} "
        print(line)
    # print(newimage.stitch_cells())
    print(newimage.stitch_cells()[0][0], newimage.stitch_cells()[0][0].display_name)
    newimage.save_indexed_png("foo.png", palette_mode="minimal", top_down=True)  # "original" = 71 entries