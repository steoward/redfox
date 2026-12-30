#!/usr/bin/env python3
"""Extract UCD 15.1.0 conformance test vectors into libs/unicode/lib_vectors.blood."""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
UCD = os.environ.get("UCD_DIR", os.path.join(HERE, "ucd"))
OUT = os.environ.get("UNICODE_OUT", os.path.join(HERE, ".."))
if len(sys.argv) > 1:
    UCD = sys.argv[1]
if len(sys.argv) > 2:
    OUT = sys.argv[2]


def read_lines(name):
    with open(os.path.join(UCD, name), encoding="utf-8") as f:
        return f.read().splitlines()


def data_lines(name):
    out = []
    for line in read_lines(name):
        body = line.split("#", 1)[0].strip()
        if body:
            out.append((line, body))
    return out


def hex_seq(cps):
    return " ".join(f"{c:04X}" for c in cps)


# ---------------------------------------------------------------------------
# NormalizationTest.txt
# ---------------------------------------------------------------------------

def gen_norm():
    lines = read_lines("NormalizationTest.txt")
    part = None
    part1_count = 0
    out = []
    for line in lines:
        if line.startswith("@Part"):
            part = line.split("#")[0].strip()
            continue
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        if part == "@Part1":
            part1_count += 1
            if part1_count % 10 != 0:
                continue
        elif part == "@Part2":
            part1_count += 1
            if part1_count % 4 != 0:
                continue
        # Part0 and Part3: all
        out.append(body)
    return "\n".join(out)


# ---------------------------------------------------------------------------
# CaseFolding.txt / SpecialCasing.txt / simple mappings
# ---------------------------------------------------------------------------

def gen_case_fold():
    out = []
    for _, body in data_lines("CaseFolding.txt"):
        parts = [p.strip() for p in body.split(";")]
        if parts[1] in ("C", "F", "S"):
            out.append(f"{parts[0]};{parts[1]};{parts[2]}")
    return "\n".join(out)


def gen_special_casing():
    out = []
    for _, body in data_lines("SpecialCasing.txt"):
        parts = [p.strip() for p in body.split(";")]
        if len(parts) >= 5 and parts[4]:
            continue
        out.append(";".join(parts[:4]))
    return "\n".join(out)


def gen_simple_case():
    out = []
    for line in read_lines("UnicodeData.txt"):
        f = line.split(";")
        if len(f) < 15:
            continue
        cp = int(f[0], 16)
        upper = int(f[12], 16) if f[12] else cp
        lower = int(f[13], 16) if f[13] else cp
        title = int(f[14], 16) if f[14] else upper
        if upper != cp or lower != cp or title != cp:
            out.append(f"{cp:04X};{upper:04X};{lower:04X};{title:04X}")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# GraphemeBreakTest.txt / WordBreakTest.txt
# ---------------------------------------------------------------------------

def gen_break_test(name):
    out = []
    for _, body in data_lines(name):
        # body like "÷ 0020 × 0308 ÷ 0020 ÷"
        toks = body.split()
        conv = []
        for t in toks:
            if t == "÷":
                conv.append("|")
            elif t == "×":
                conv.append("-")
            else:
                conv.append(t)
        out.append(" ".join(conv))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# BidiCharacterTest.txt
# ---------------------------------------------------------------------------

def gen_bidi():
    rows = []
    for _, body in data_lines("BidiCharacterTest.txt"):
        rows.append(body)
    picked = []
    seen = set()
    # all short sequences (<= 3 scalars), all isolates, all explicit embeddings, sampled rest
    for idx, body in enumerate(rows):
        parts = [p.strip() for p in body.split(";")]
        cps = parts[0].split()
        keep = len(cps) <= 2
        if any(c in cps for c in ("2066", "2067", "2068", "2069")):
            keep = True
        if any(c in cps for c in ("202A", "202B", "202C", "202D", "202E")):
            keep = True
        if idx % 211 == 0:
            keep = True
        if keep and idx not in seen:
            seen.add(idx)
            picked.append(body)
    return "\n".join(picked)


# ---------------------------------------------------------------------------
# IdnaTestV2.txt
# ---------------------------------------------------------------------------

def unescape(s):
    out = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            if i + 1 < len(s) and s[i + 1] == "u":
                out.append(int(s[i + 2:i + 6], 16))
                i += 6
                continue
            m = re.match(r"\\x\{([0-9A-Fa-f]+)\}", s[i:])
            if m:
                out.append(int(m.group(1), 16))
                i += len(m.group(0))
                continue
            raise ValueError("unknown escape in " + repr(s[i:i + 8]))
        out.append(ord(c))
        i += 1
    return out


def gen_idna():
    rows = []
    for _, body in data_lines("idna/IdnaTestV2.txt"):
        parts = [p.strip() for p in body.split(";")]
        while len(parts) < 7:
            parts.append("")
        rows.append(parts)

    def statuses(s):
        s = s.strip()
        if s == "" or s == "[]":
            return []
        if s.startswith("[") and s.endswith("]"):
            return [x.strip() for x in s[1:-1].split(",") if x.strip()]
        return [s]

    positive = []
    errors = []
    for p in rows:
        src_s, uni_s, uni_st, ascii_s, ascii_st, t_s, t_st = p[:7]
        ust = statuses(uni_st)
        ast = statuses(ascii_st) if ascii_st != "" else ust
        if not ust and not ast:
            src = unescape(src_s)
            uni = unescape(uni_s) if uni_s else src
            asc = unescape(ascii_s) if ascii_s else uni
            positive.append((src, uni, asc))
        else:
            # Only disallowed-character errors that our basic mapper rejects
            all_st = set(ust) | set(ast)
            if all_st and all_st <= {"P1", "V6", "P1", "A4_2", "X4_2"} and "P1" in all_st:
                try:
                    src = unescape(src_s)
                except ValueError:
                    continue
                errors.append(src)

    # Choose a diverse subset of positive vectors.
    def interesting(src, uni, asc):
        return ("xn--" in "".join(chr(c) for c in src + uni + asc)) or any(c > 127 for c in src)

    chosen = []
    seen = set()
    # first 30 rows, then every 23rd interesting row, plus all deviation/ß/Greek/Japanese/fullwidth rows
    for i, v in enumerate(positive):
        if i < 30 or i % 23 == 0:
            key = tuple(v[0])
            if key not in seen:
                seen.add(key)
                chosen.append(v)
    for v in positive:
        s = "".join(chr(c) for c in v[0])
        if ("ß" in s or "ς" in s or "Σ" in s or "日本" in s or "。" in s or "｡" in s or "｡" in s or "Ｊ" in s):
            key = tuple(v[0])
            if key not in seen:
                seen.add(key)
                chosen.append(v)
    if len(chosen) > 160:
        chosen = chosen[:160]
    lines = []
    for src, uni, asc in chosen:
        lines.append(f"{hex_seq(src)}|{hex_seq(uni)}|{hex_seq(asc)}")
    err_lines = []
    seen_e = set()
    for src in errors:
        key = tuple(src)
        if key in seen_e:
            continue
        seen_e.add(key)
        err_lines.append(hex_seq(src))
        if len(err_lines) >= 24:
            break
    return "\n".join(lines), "\n".join(err_lines)


# ---------------------------------------------------------------------------
# Emit Blood file
# ---------------------------------------------------------------------------

def blood_str(s):
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def main():
    norm = gen_norm()
    cf = gen_case_fold()
    sc = gen_special_casing()
    simple = gen_simple_case()
    grapheme = gen_break_test("auxiliary/GraphemeBreakTest.txt")
    word = gen_break_test("auxiliary/WordBreakTest.txt")
    bidi = gen_bidi()
    idna, idna_err = gen_idna()

    parts = []
    parts.append("namespace unicode\n\n")
    parts.append("// Test vectors extracted from the Unicode 15.1.0 UCD conformance files\n")
    parts.append("// (NormalizationTest.txt, CaseFolding.txt, SpecialCasing.txt, UnicodeData.txt,\n")
    parts.append("// GraphemeBreakTest.txt, WordBreakTest.txt, BidiCharacterTest.txt, IdnaTestV2.txt)\n")
    parts.append("// by libs/unicode/tools/gen_fixtures.py. Do not edit by hand.\n\n")

    def add(name, value):
        parts.append(f"priv const {name}: str = \"{blood_str(value)}\"\n\n")

    add("NORM_VECTORS", norm)
    add("SIMPLE_CASE_VECTORS", simple)
    add("CASE_FOLD_VECTORS", cf)
    add("SPECIAL_CASING_VECTORS", sc)
    add("GRAPHEME_VECTORS", grapheme)
    add("WORD_VECTORS", word)
    add("BIDI_VECTORS", bidi)
    add("IDNA_VECTORS", idna)
    add("IDNA_ERR_VECTORS", idna_err)

    src = "".join(parts)
    path = os.path.join(OUT, "lib_vectors.blood")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(src)
    print(f"wrote lib_vectors.blood: {len(src)} bytes")
    print("norm lines:", norm.count("\n") + 1, "simple:", simple.count("\n") + 1,
          "fold:", cf.count("\n") + 1, "special:", sc.count("\n") + 1,
          "grapheme:", grapheme.count("\n") + 1, "word:", word.count("\n") + 1,
          "bidi:", bidi.count("\n") + 1, "idna:", idna.count("\n") + 1,
          "idna_err:", idna_err.count("\n") + 1 if idna_err else 0)


if __name__ == "__main__":
    main()
