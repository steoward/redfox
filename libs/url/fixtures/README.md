# url seam fixtures

Standards data exercised by `libs/url/lib_tests.blood`.

| File | Source | Notes |
|---|---|---|
| `whatwg-url-vectors.tsv` | Curated subset of [WPT `url/resources/urltestdata.json`](https://github.com/web-platform-tests/wpt/blob/master/url/resources/urltestdata.json) (fetched 2026-12-30) | 251 vectors: 215 successful parses (href + origin) and 36 expected failures. Covers absolute URLs, relative resolution, backslash handling, credentials, IPv4 number forms, IPv6, IDNA, `javascript:`/`data:`/`file:`/`about:`/`mailto:`/`blob:`, non-special schemes, dot-segment normalization (incl. `%2e`), and percent-encode sets. Columns: `input`, `base` (`-` = none), expected `href` (`FAIL` = parse must fail), expected `origin` (`-` = not checked). Escapes: `\\ \t \n \r \xNN`. |
| `idna-vectors.tsv` | [WPT `url/resources/toascii.json`](https://github.com/web-platform-tests/wpt/blob/master/url/resources/toascii.json) (fetched 2026-12-30) | All 87 host-parsing/IDNA vectors, tested as `https://<input>/x`. 84/87 pass (96.6%); the 3 failures are UTS #46 CheckBidi/CheckJoiners cases not implemented by `std.url`'s IDNA. |
| `public_suffix_list.dat` | Subset of the [Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat), snapshot `2026-12-23_14-22-00_UTC` (commit `fb7b2f6c14cfb03225337305b59adbc9a0fadc1e`), MPL-2.0 | 1,962 rules: all single-label ICANN TLDs, all ICANN wildcard/exception rules, popular multi-label ICANN suffixes (`co.uk`, `com.au`, `co.jp`, `com.br`, ...), and popular private suffixes (`github.io`, `appspot.com`, `herokuapp.com`, `blogspot.com`, `netlify.app`, `vercel.app`, `s3.amazonaws.com`, ...). The same rules are embedded in `../psl_data.blood` (`PSL_RULES_TEXT`, Unicode IDN rules converted to Punycode A-labels) so lookup needs no filesystem access. |
| `psl-vectors.tsv` | Expected results computed with a reference implementation of the PSL algorithm over `public_suffix_list.dat` | 81 vectors: normal, wildcard (`*.ck`, `*.kawasaki.jp`, `*.sch.uk`), exception (`!www.ck`, `!city.kawasaki.jp`), private, implicit `*`, IDN, IP, trailing dot and case folding. Columns: `host`, `public_suffix`, `registrable_domain` (`-` = none). |

Expected pass rates are asserted in `lib_tests.blood`: the WHATWG URL subset must stay at >= 95%
(currently 100%) and the IDNA vectors at >= 95% (currently 96.6%). The PSL vectors must all pass.
