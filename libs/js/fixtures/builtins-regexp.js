/*---
description: RegExp literals, flags, exec/test, String replace/match/search
---*/
let r = /ab+c/;
console.log(r.test("xabbbcy"), r.test("ac"), r.source, r.flags, r.toString());
let m = /^(\d+)-(\d+)$/.exec("12-34");
console.log(m[0], m[1], m[2], m.index, m.input);
console.log("hello world".replace(/o/g, "0"), "a1b2c3".replace(/\d/g, "#"));
console.log("a1b2".match(/\d/g).join(","), "abc".search(/b/), "foo123bar".match(/(\d+)/)[1]);
console.log(/[a-z]+/i.test("ABC"), /a|b/.test("b"), /^x$/.test("x"), /\s/.test(" "), /\w+/.test("a_1"), /a{2,3}/.test("aa"));
console.log(/^a.c$/s.test("a\nc"), /^b$/m.test("a\nb"));
console.log("hello".match(/l/g).length, "hello".match(/z/));
let rx = new RegExp("(\\w+)=(\\d+)");
let mm = rx.exec("x=42");
console.log(mm[1], mm[2], rx.global, rx.source);
console.log("a-b-c".split(/-/).join("|"));
"REGEXP_OK";
