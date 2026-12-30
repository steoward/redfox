#!/usr/bin/env python3
"""Generate Blood Unicode 15.1.0 tables for the redfox unicode seam.

Reads UCD 15.1.0 data files from ../ucd and writes tables_*.blood into
the unicode package directory (default: ../../redfox/libs/unicode).
"""
import os
import sys
import unicodedata
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
UCD = os.environ.get("UCD_DIR", os.path.join(HERE, "ucd"))
OUT = os.environ.get("UNICODE_OUT", os.path.join(HERE, ".."))
if len(sys.argv) > 1:
    UCD = sys.argv[1]
if len(sys.argv) > 2:
    OUT = sys.argv[2]

MAXCP = 0x110000


def read_lines(name):
    with open(os.path.join(UCD, name), encoding="utf-8") as f:
        return f.read().splitlines()


def parse_range(s):
    s = s.strip()
    if ".." in s:
        a, b = s.split("..")
        return int(a, 16), int(b, 16)
    v = int(s, 16)
    return v, v


def strip_comment(line):
    return line.split("#", 1)[0].strip()


def parse_semicolon_file(name, min_fields=2):
    out = []
    for line in read_lines(name):
        body = strip_comment(line)
        if not body:
            continue
        parts = [p.strip() for p in body.split(";")]
        if len(parts) < min_fields:
            continue
        out.append(parts)
    return out


def parse_hexseq(s):
    s = s.strip()
    if not s:
        return []
    return [int(x, 16) for x in s.split()]


def merge_ranges(ranges):
    """ranges: list of (start, end, value) -> sorted merged where adjacent with same value merge."""
    if not ranges:
        return []
    rs = sorted(ranges)
    out = [list(rs[0])]
    for a, b, v in rs[1:]:
        if v == out[-1][2] and a <= out[-1][1] + 1:
            if b > out[-1][1]:
                out[-1][1] = b
        else:
            out.append([a, b, v])
    return [(a, b, v) for a, b, v in out]


def merge_bool_ranges(ranges):
    """ranges: list of (start, end) -> merged inclusive ranges."""
    if not ranges:
        return []
    rs = sorted(ranges)
    out = [list(rs[0])]
    for a, b in rs[1:]:
        if a <= out[-1][1] + 1:
            if b > out[-1][1]:
                out[-1][1] = b
        else:
            out.append([a, b])
    return [(a, b) for a, b in out]


def fmt_arr(typ, values, per_line=12, hexfmt=True):
    lines = []
    cur = []
    for v in values:
        if hexfmt and typ in ("u32", "u64"):
            cur.append(f"0x{v:X}{typ}")
        else:
            cur.append(f"{v}{typ}")
        if len(cur) == per_line:
            lines.append(", ".join(cur) + ",")
            cur = []
    if cur:
        lines.append(", ".join(cur) + ",")
    return "\n".join("    " + l for l in lines)


def emit_array(name, typ, values, vis="priv", per_line=12, hexfmt=True):
    if not values:
        return f"{vis} const {name}: [{typ}; 0] = []\n"
    return (f"{vis} const {name}: [{typ}; {len(values)}] = [\n"
            + fmt_arr(typ, values, per_line, hexfmt) + "\n]\n")


def emit_range_table(prefix, ranges, valtyp="u8", vis="priv"):
    """ranges: list of (start, end, value). Emits PREFIX_START/END/VAL."""
    starts = [a for a, _, _ in ranges]
    ends = [b for _, b, _ in ranges]
    vals = [v for _, _, v in ranges]
    s = emit_array(prefix + "_START", "u32", starts, vis, 12)
    s += emit_array(prefix + "_END", "u32", ends, vis, 12)
    s += emit_array(prefix + "_VAL", valtyp, vals, vis, 16, hexfmt=False)
    return s


def emit_bool_table(prefix, ranges, vis="priv"):
    starts = [a for a, _ in ranges]
    ends = [b for _, b in ranges]
    return (emit_array(prefix + "_START", "u32", starts, vis, 12)
            + emit_array(prefix + "_END", "u32", ends, vis, 12))


# ---------------------------------------------------------------------------
# Parse UCD
# ---------------------------------------------------------------------------

def parse_unicode_data():
    """Returns list of records: (start, end, cat, ccc, bidi, decomp_tag, decomp, upper, lower, title)."""
    lines = read_lines("UnicodeData.txt")
    recs = []
    pending = None
    for line in lines:
        if not line.strip():
            continue
        f = line.split(";")
        cp = int(f[0], 16)
        name = f[1]
        cat = f[2]
        ccc = int(f[3]) if f[3] else 0
        bidi = f[4]
        decomp = f[5].strip()
        upper = int(f[12], 16) if f[12] else None
        lower = int(f[13], 16) if f[13] else None
        title = int(f[14], 16) if f[14] else None
        if name.endswith(", First>"):
            pending = [cp, cp, cat, ccc, bidi, decomp, upper, lower, title]
            continue
        if name.endswith(", Last>"):
            assert pending is not None
            pending[1] = cp
            recs.append(tuple(pending))
            pending = None
            continue
        recs.append((cp, cp, cat, ccc, bidi, decomp, upper, lower, title))
    return recs


def parse_decomp(s):
    """Return (tag_or_None, [cps]) or (None, None)."""
    s = s.strip()
    if not s:
        return None, None
    tag = None
    if s.startswith("<"):
        i = s.index(">")
        tag = s[1:i]
        s = s[i + 1:].strip()
    return tag, parse_hexseq(s)


def parse_prop_list(name, wanted=None):
    """Returns dict prop -> list of (start, end). Handles 2-field property files."""
    res = defaultdict(list)
    for parts in parse_semicolon_file(name, 2):
        a, b = parse_range(parts[0])
        prop = parts[1]
        if wanted is None or prop in wanted:
            res[prop].append((a, b))
    return res


def parse_derived_core():
    """Returns dict prop -> list[(start,end)] plus incb dict."""
    res = defaultdict(list)
    incb = defaultdict(list)
    for parts in parse_semicolon_file("DerivedCoreProperties.txt", 2):
        a, b = parse_range(parts[0])
        if parts[1] == "InCB" and len(parts) >= 3:
            incb[parts[2]].append((a, b))
        else:
            res[parts[1]].append((a, b))
    return res, incb


# ---------------------------------------------------------------------------
# Case tables
# ---------------------------------------------------------------------------

def gen_case(recs):
    # Simple mappings
    simple_upper = {}
    simple_lower = {}
    simple_title = {}
    for (start, end, cat, ccc, bidi, decomp, upper, lower, title) in recs:
        if start != end:
            continue
        if upper is not None and upper != start:
            simple_upper[start] = upper
        if lower is not None and lower != start:
            simple_lower[start] = lower
        # Titlecase_Mapping: field 14 if present, else field 12 (uppercase), else identity.
        t = title if title is not None else upper
        if t is not None and t != start:
            simple_title[start] = t

    # SpecialCasing unconditional entries
    full = {}  # cp -> (lower_list, title_list, upper_list)
    for parts in parse_semicolon_file("SpecialCasing.txt", 4):
        cp = int(parts[0], 16)
        lower = parse_hexseq(parts[1])
        title = parse_hexseq(parts[2])
        upper = parse_hexseq(parts[3])
        cond = parts[4].strip() if len(parts) > 4 else ""
        if cond:
            continue
        full[cp] = (lower, title, upper)

    # Case folding
    fold_full = {}
    fold_simple = {}
    fold_turkic = {}
    for parts in parse_semicolon_file("CaseFolding.txt", 3):
        cp = int(parts[0], 16)
        status = parts[1]
        mapping = parse_hexseq(parts[2])
        if status == "C":
            fold_full[cp] = mapping
            fold_simple[cp] = mapping[0]
        elif status == "F":
            fold_full[cp] = mapping
        elif status == "S":
            fold_simple[cp] = mapping[0]
        elif status == "T":
            fold_turkic[cp] = mapping[0]
    # full fold default: C if present else F (already stored); simple: C or S (already stored)

    out = []
    out.append("namespace unicode\n")
    out.append("// Generated from Unicode 15.1.0 CaseFolding.txt, SpecialCasing.txt and\n")
    out.append("// UnicodeData.txt by libs/unicode/tools/gen_unicode.py. Do not edit by hand.\n\n")

    def emit_map(prefix, d):
        keys = sorted(d.keys())
        vals = [d[k] for k in keys]
        return emit_array(prefix + "_FROM", "u32", keys) + emit_array(prefix + "_TO", "u32", vals)

    out.append(emit_map("SIMPLE_UPPER", simple_upper))
    out.append(emit_map("SIMPLE_LOWER", simple_lower))
    out.append(emit_map("SIMPLE_TITLE", simple_title))
    out.append(emit_map("FOLD_SIMPLE", fold_simple))

    def emit_full(prefix, index):
        cps = sorted(full.keys())
        offs = []
        data = []
        for cp in cps:
            seq = full[cp][index]
            offs.append(len(data))
            data.extend(seq)
        offs.append(len(data))
        s = emit_array(prefix + "_CP", "u32", cps)
        s += emit_array(prefix + "_OFF", "u32", offs)
        s += emit_array(prefix + "_DATA", "u32", data, per_line=12)
        return s

    out.append(emit_full("FULL_LOWER", 0))
    out.append(emit_full("FULL_TITLE", 1))
    out.append(emit_full("FULL_UPPER", 2))

    # Full case folding sequences (C + F)
    cps = sorted(fold_full.keys())
    offs = []
    data = []
    for cp in cps:
        seq = fold_full[cp]
        offs.append(len(data))
        data.extend(seq)
    offs.append(len(data))
    out.append(emit_array("FOLD_FULL_CP", "u32", cps))
    out.append(emit_array("FOLD_FULL_OFF", "u32", offs))
    out.append(emit_array("FOLD_FULL_DATA", "u32", data, per_line=12))

    # Turkic fold (T)
    cps = sorted(fold_turkic.keys())
    out.append(emit_array("FOLD_TURKIC_FROM", "u32", cps))
    out.append(emit_array("FOLD_TURKIC_TO", "u32", [fold_turkic[c] for c in cps]))

    stats = (len(simple_upper), len(simple_lower), len(simple_title),
             len(full), len(fold_full), len(fold_simple), len(fold_turkic))
    return "".join(out), stats


# ---------------------------------------------------------------------------
# Normalization tables
# ---------------------------------------------------------------------------

def gen_norm(recs):
    ccc_ranges = []
    decomp_map = {}  # cp -> (compat_flag, [full decomposition])
    one_step = {}    # cp -> (tag, [cps])
    for (start, end, cat, ccc, bidi, decomp, upper, lower, title) in recs:
        if start != end:
            continue
        if ccc != 0:
            ccc_ranges.append((start, start, ccc))
        if decomp:
            tag, seq = parse_decomp(decomp)
            one_step[start] = (tag, seq)

    # Full composition exclusion set
    excl = set()
    for parts in parse_semicolon_file("DerivedNormalizationProps.txt", 2):
        if parts[1] == "Full_Composition_Exclusion":
            a, b = parse_range(parts[0])
            for cp in range(a, b + 1):
                excl.add(cp)
    # also CompositionExclusions.txt (should be subset)
    for line in read_lines("CompositionExclusions.txt"):
        body = strip_comment(line)
        if not body:
            continue
        a, b = parse_range(body)
        for cp in range(a, b + 1):
            excl.add(cp)

    # Recursive decomposition
    def full_decomp(cp, compat):
        if cp in one_step:
            tag, seq = one_step[cp]
            if compat or tag is None:
                out = []
                for x in seq:
                    out.extend(full_decomp(x, compat))
                return out
        return [cp]

    for cp, (tag, seq) in one_step.items():
        compat_flag = 1 if tag is not None else 0
        decomp_map[cp] = (compat_flag, seq)

    # Composition pairs from canonical 2-scalar decompositions, excluding exclusions.
    pairs = {}
    for cp, (tag, seq) in one_step.items():
        if tag is not None or len(seq) != 2:
            continue
        if cp in excl:
            continue
        a, b = seq
        key = (a << 21) | b
        if key in pairs and pairs[key] != cp:
            raise SystemExit(f"duplicate composition pair for U+{cp:04X}")
        pairs[key] = cp

    # sanity: canonical singletons should be in excl; canonical pairs excluded -> excluded
    ccc_merged = merge_ranges(ccc_ranges)

    cps = sorted(decomp_map.keys())
    offs = []
    data = []
    compat_flags = []
    for cp in cps:
        flag, seq = decomp_map[cp]
        offs.append(len(data))
        data.extend(seq)
        compat_flags.append(flag)
    offs.append(len(data))

    keys = sorted(pairs.keys())
    vals = [pairs[k] for k in keys]

    out = []
    out.append("namespace unicode\n")
    out.append("// Generated from Unicode 15.1.0 UnicodeData.txt, DerivedNormalizationProps.txt\n")
    out.append("// and CompositionExclusions.txt by libs/unicode/tools/gen_unicode.py. Do not edit by hand.\n\n")
    out.append(emit_range_table("CCC", ccc_merged))
    out.append(emit_array("DECOMP_CP", "u32", cps))
    out.append(emit_array("DECOMP_OFF", "u32", offs))
    out.append(emit_array("DECOMP_COMPAT", "u8", compat_flags, per_line=20, hexfmt=False))
    out.append(emit_array("DECOMP_DATA", "u32", data))
    out.append(emit_array("COMP_KEY", "u64", keys, per_line=8))
    out.append(emit_array("COMP_VAL", "u32", vals))
    stats = (len(ccc_merged), len(cps), len(data), len(keys))
    return "".join(out), stats


# ---------------------------------------------------------------------------
# Character classes
# ---------------------------------------------------------------------------

CATS = ["Cn", "Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc", "Me", "Nd", "Nl", "No",
        "Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po", "Sm", "Sc", "Sk", "So",
        "Zs", "Zl", "Zp", "Cc", "Cf", "Cs", "Co"]
CAT_IDX = {c: i for i, c in enumerate(CATS)}


def gen_class(recs):
    # General category ranges (including Cn for unassigned).
    gc_ranges = []
    for (start, end, cat, ccc, bidi, decomp, upper, lower, title) in recs:
        gc_ranges.append((start, end, CAT_IDX[cat]))
    gc_merged = merge_ranges(gc_ranges)

    props = parse_prop_list("PropList.txt", {"White_Space", "Hex_Digit"})
    dcp, incb = parse_derived_core()

    def merged_prop(d, name):
        return merge_bool_ranges(d.get(name, []))

    out = []
    out.append("namespace unicode\n")
    out.append("// Generated from Unicode 15.1.0 UnicodeData.txt, DerivedCoreProperties.txt,\n")
    out.append("// PropList.txt and DerivedGeneralCategory.txt by libs/unicode/tools/gen_unicode.py.\n")
    out.append("// Do not edit by hand.\n\n")
    out.append(emit_range_table("GC", gc_merged))
    out.append(emit_bool_table("WHITE_SPACE", merged_prop(props, "White_Space")))
    for name, key in [("Alphabetic", "ALPHABETIC"),
                      ("ID_Start", "ID_START"), ("ID_Continue", "ID_CONTINUE"),
                      ("Lowercase", "LOWERCASE"), ("Uppercase", "UPPERCASE"),
                      ("Cased", "CASED"), ("Case_Ignorable", "CASE_IGNORABLE")]:
        out.append(emit_bool_table(key, merged_prop(dcp, name)))
    out.append(emit_bool_table("HEX_DIGIT_PROP", merged_prop(props, "Hex_Digit")))

    stats = (len(gc_merged),
             len(merged_prop(dcp, "Alphabetic")),
             len(merged_prop(dcp, "ID_Start")),
             len(merged_prop(dcp, "ID_Continue")),
             len(merged_prop(dcp, "Cased")),
             len(merged_prop(dcp, "Case_Ignorable")),
             len(merged_prop(dcp, "Lowercase")),
             len(merged_prop(dcp, "Uppercase")))
    return "".join(out), stats


# ---------------------------------------------------------------------------
# Segmentation tables
# ---------------------------------------------------------------------------

GCB_MAP = {"Other": 0, "CR": 1, "LF": 2, "Control": 3, "Extend": 4, "ZWJ": 5,
           "Regional_Indicator": 6, "Prepend": 7, "SpacingMark": 8,
           "L": 9, "V": 10, "T": 11, "LV": 12, "LVT": 13}

WB_MAP = {"Other": 0, "CR": 1, "LF": 2, "Newline": 3, "Extend": 4, "ZWJ": 5,
          "Regional_Indicator": 6, "Format": 7, "Katakana": 8, "Hebrew_Letter": 9,
          "ALetter": 10, "Single_Quote": 11, "Double_Quote": 12, "MidNumLet": 13,
          "MidLetter": 14, "MidNum": 15, "Numeric": 16, "ExtendNumLet": 17,
          "WSegSpace": 18}


def gen_seg():
    gcb = []
    for parts in parse_semicolon_file("auxiliary/GraphemeBreakProperty.txt", 2):
        a, b = parse_range(parts[0])
        gcb.append((a, b, GCB_MAP[parts[1]]))
    gcb_merged = merge_ranges(gcb)

    wb = []
    for parts in parse_semicolon_file("auxiliary/WordBreakProperty.txt", 2):
        a, b = parse_range(parts[0])
        wb.append((a, b, WB_MAP[parts[1]]))
    wb_merged = merge_ranges(wb)

    extpict = []
    for parts in parse_semicolon_file("emoji/emoji-data.txt", 2):
        if parts[1] == "Extended_Pictographic":
            a, b = parse_range(parts[0])
            extpict.append((a, b))
    extpict_merged = merge_bool_ranges(extpict)

    _, incb = parse_derived_core()
    incb_bits = {}
    for name, bit in [("Linker", 1), ("Consonant", 2), ("Extend", 4)]:
        for a, b in incb.get(name, []):
            for cp in range(a, b + 1):
                incb_bits[cp] = incb_bits.get(cp, 0) | bit
    # compress bitmask map to ranges
    incb_ranges = []
    if incb_bits:
        cps = sorted(incb_bits.keys())
        s = cps[0]
        prev = cps[0]
        v = incb_bits[s]
        for cp in cps[1:]:
            if cp == prev + 1 and incb_bits[cp] == v:
                prev = cp
                continue
            incb_ranges.append((s, prev, v))
            s = cp
            prev = cp
            v = incb_bits[cp]
        incb_ranges.append((s, prev, v))
    incb_merged = merge_ranges(incb_ranges)

    out = []
    out.append("namespace unicode\n")
    out.append("// Generated from Unicode 15.1.0 GraphemeBreakProperty.txt, WordBreakProperty.txt,\n")
    out.append("// emoji-data.txt and DerivedCoreProperties.txt (InCB) by\n")
    out.append("// libs/unicode/tools/gen_unicode.py. Do not edit by hand.\n\n")
    out.append(emit_range_table("GCB", gcb_merged))
    out.append(emit_range_table("WB", wb_merged))
    out.append(emit_bool_table("EXTPICT", extpict_merged))
    out.append(emit_range_table("INCB", incb_merged))
    stats = (len(gcb_merged), len(wb_merged), len(extpict_merged), len(incb_merged))
    return "".join(out), stats


# ---------------------------------------------------------------------------
# Bidi tables
# ---------------------------------------------------------------------------

BIDI_ORDER = ["L", "R", "AL", "EN", "ES", "ET", "AN", "CS", "NSM", "BN", "B", "S",
              "WS", "ON", "LRE", "LRO", "RLE", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"]
BIDI_IDX = {c: i for i, c in enumerate(BIDI_ORDER)}
BIDI_LONG = {
    "Left_To_Right": "L", "Right_To_Left": "R", "Arabic_Letter": "AL",
    "European_Number": "EN", "European_Separator": "ES", "European_Terminator": "ET",
    "Arabic_Number": "AN", "Common_Separator": "CS", "Nonspacing_Mark": "NSM",
    "Boundary_Neutral": "BN", "Paragraph_Separator": "B", "Segment_Separator": "S",
    "White_Space": "WS", "Other_Neutral": "ON",
    "Left_To_Right_Embedding": "LRE", "Left_To_Right_Override": "LRO",
    "Right_To_Left_Embedding": "RLE", "Right_To_Left_Override": "RLO",
    "Pop_Directional_Format": "PDF", "Left_To_Right_Isolate": "LRI",
    "Right_To_Left_Isolate": "RLI", "First_Strong_Isolate": "FSI",
    "Pop_Directional_Isolate": "PDI",
}


def gen_bidi():
    # Build full array from DerivedBidiClass.txt: @missing defaults + explicit ranges.
    vals = bytearray(MAXCP)  # default L = 0
    explicit = []
    missing = []
    for line in read_lines("extracted/DerivedBidiClass.txt"):
        s = line.strip()
        if s.startswith("# @missing:"):
            body = s[len("# @missing:"):].strip()
            parts = [p.strip() for p in body.split(";")]
            a, b = parse_range(parts[0])
            name = parts[1]
            if name in BIDI_LONG:
                name = BIDI_LONG[name]
            missing.append((a, b, BIDI_IDX[name]))
            continue
        body = strip_comment(line)
        if not body:
            continue
        parts = [p.strip() for p in body.split(";")]
        a, b = parse_range(parts[0])
        explicit.append((a, b, BIDI_IDX[parts[1]]))
    for a, b, v in missing:
        for cp in range(a, b + 1):
            vals[cp] = v
    for a, b, v in explicit:
        for cp in range(a, b + 1):
            vals[cp] = v
    ranges = []
    i = 0
    while i < MAXCP:
        v = vals[i]
        j = i
        while j + 1 < MAXCP and vals[j + 1] == v:
            j += 1
        ranges.append((i, j, v))
        i = j + 1
    bidi_merged = merge_ranges(ranges)

    # BidiBrackets.txt: cp; paired; type (o/c)
    bcp = []
    bpair = []
    bopen = []
    for parts in parse_semicolon_file("BidiBrackets.txt", 3):
        cp = int(parts[0], 16)
        pair = int(parts[1], 16)
        typ = parts[2]
        bcp.append(cp)
        bpair.append(pair)
        bopen.append(1 if typ == "o" else 0)
    order = sorted(range(len(bcp)), key=lambda k: bcp[k])
    bcp = [bcp[k] for k in order]
    bpair = [bpair[k] for k in order]
    bopen = [bopen[k] for k in order]

    mfrom = []
    mto = []
    for parts in parse_semicolon_file("BidiMirroring.txt", 2):
        mfrom.append(int(parts[0], 16))
        mto.append(int(parts[1], 16))
    order = sorted(range(len(mfrom)), key=lambda k: mfrom[k])
    mfrom = [mfrom[k] for k in order]
    mto = [mto[k] for k in order]

    out = []
    out.append("namespace unicode\n")
    out.append("// Generated from Unicode 15.1.0 DerivedBidiClass.txt, BidiBrackets.txt and\n")
    out.append("// BidiMirroring.txt by libs/unicode/tools/gen_unicode.py. Do not edit by hand.\n\n")
    out.append(emit_range_table("BIDI", bidi_merged))
    out.append(emit_array("BRACKET_CP", "u32", bcp))
    out.append(emit_array("BRACKET_PAIR", "u32", bpair))
    out.append(emit_array("BRACKET_OPEN", "u8", bopen, per_line=20, hexfmt=False))
    out.append(emit_array("MIRROR_FROM", "u32", mfrom))
    out.append(emit_array("MIRROR_TO", "u32", mto))
    stats = (len(bidi_merged), len(bcp), len(mfrom))
    return "".join(out), stats


# ---------------------------------------------------------------------------
# IDNA table
# ---------------------------------------------------------------------------

IDNA_STATUS = {
    "valid": 0, "ignored": 1, "mapped": 2, "deviation": 3,
    "disallowed": 4, "disallowed_STD3_valid": 5, "disallowed_STD3_mapped": 6,
}


def gen_idna():
    entries = []
    for parts in parse_semicolon_file("idna/IdnaMappingTable.txt", 2):
        a, b = parse_range(parts[0])
        status = parts[1]
        mapping = []
        if len(parts) >= 3 and parts[2]:
            mapping = parse_hexseq(parts[2])
        entries.append((a, b, IDNA_STATUS[status], mapping))
    # Fill gaps as disallowed
    entries.sort()
    filled = []
    pos = 0
    for a, b, st, mp in entries:
        if a > pos:
            filled.append((pos, a - 1, IDNA_STATUS["disallowed"], []))
        filled.append((a, b, st, mp))
        pos = b + 1
    if pos < MAXCP:
        filled.append((pos, MAXCP - 1, IDNA_STATUS["disallowed"], []))
    # Verify complete coverage
    for i in range(1, len(filled)):
        assert filled[i][0] == filled[i - 1][1] + 1

    starts = [e[0] for e in filled]
    ends = [e[1] for e in filled]
    stats = [e[2] for e in filled]
    offs = []
    lens = []
    data = []
    for e in filled:
        offs.append(len(data))
        lens.append(len(e[3]))
        data.extend(e[3])

    out = []
    out.append("namespace unicode\n")
    out.append("// Generated from Unicode 15.1.0 IdnaMappingTable.txt by\n")
    out.append("// libs/unicode/tools/gen_unicode.py. Do not edit by hand.\n\n")
    out.append(emit_array("IDNA_START", "u32", starts))
    out.append(emit_array("IDNA_END", "u32", ends))
    out.append(emit_array("IDNA_STATUS", "u8", stats, per_line=20, hexfmt=False))
    out.append(emit_array("IDNA_OFF", "u32", offs))
    out.append(emit_array("IDNA_LEN", "u8", lens, per_line=20, hexfmt=False))
    out.append(emit_array("IDNA_DATA", "u32", data))
    return "".join(out), (len(filled), len(data))


def main():
    recs = parse_unicode_data()
    files = {}

    case_src, case_stats = gen_case(recs)
    files["tables_case.blood"] = case_src
    norm_src, norm_stats = gen_norm(recs)
    files["tables_norm.blood"] = norm_src
    class_src, class_stats = gen_class(recs)
    files["tables_class.blood"] = class_src
    seg_src, seg_stats = gen_seg()
    files["tables_seg.blood"] = seg_src
    bidi_src, bidi_stats = gen_bidi()
    files["tables_bidi.blood"] = bidi_src
    idna_src, idna_stats = gen_idna()
    files["tables_idna.blood"] = idna_src

    os.makedirs(OUT, exist_ok=True)
    for name, src in files.items():
        path = os.path.join(OUT, name)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(src)
        print(f"wrote {name}: {len(src)} bytes")
    print("case stats (upper,lower,title,full,fold_full,fold_simple,turkic):", case_stats)
    print("norm stats (ccc_ranges,decomp_cps,decomp_data,comp_pairs):", norm_stats)
    print("class stats (gc,alpha,idstart,idcont,cased,caseign,lower,upper):", class_stats)
    print("seg stats (gcb,wb,extpict,incb):", seg_stats)
    print("bidi stats (ranges,brackets,mirror):", bidi_stats)
    print("idna stats (ranges,data):", idna_stats)


if __name__ == "__main__":
    main()
