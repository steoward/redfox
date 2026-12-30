/*---
description: String constructor, String.prototype methods, UTF-16 length and escapes
---*/
let s = "Hello, World";
console.log(s.length, s.charAt(1), s.charCodeAt(0), s[0], s.slice(7), s.slice(-5), s.slice(0, 5));
console.log(s.substring(7, 12), s.substr(7, 5), s.indexOf("o"), s.lastIndexOf("o"));
console.log(s.includes("World"), s.startsWith("He"), s.endsWith("ld"));
console.log(s.toLowerCase(), s.toUpperCase(), "  pad  ".trim() + "|");
console.log("ab".repeat(3), "5".padStart(3, "0"), "5".padEnd(3, "x"), "x".concat("y", "z"));
console.log("a,b,c".split(",").join("|"), "abc".split("").join("-"), "a--b--c".split("--").join("|"));
console.log("foo bar foo".replace("foo", "baz"), "foo bar foo".replaceAll("foo", "baz"));
console.log("abc".at(-1), "abc".at(0), String(123), String(null), String(undefined));
console.log(String.fromCharCode(65, 66, 67), String.fromCodePoint(0x1F600).length);
console.log("héllo".length, "😀".length, "😀".codePointAt(0), "café".toUpperCase());
console.log(`tpl ${1 + 1} ${"x"}`, `line1
line2`.split("\n").length);
console.log("a\tb\nc".split("\t").length, "\u0041\x42\u{1F600}".length);
"STRING_OK";
