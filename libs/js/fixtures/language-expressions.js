/*---
description: ECMAScript expression operators, numeric literals, coercion, templates and spread
---*/
console.log(1 + 2 * 3, (1 + 2) * 3, 2 ** 8, 17 % 5);
console.log(0x1f, 0o17, 0b1010, 1e3, 1.5e-2, .5);
console.log(5 & 3, 5 | 3, 5 ^ 3, ~5, 1 << 4, -16 >> 2, -16 >>> 28);
console.log(1 < 2, "a" < "b", "10" < "9", 10 <= 10, 3 >= 4);
console.log(1 == "1", 1 === "1", null == undefined, NaN === NaN, Object.is(NaN, NaN));
console.log(true && "yes", false || "fallback", null ?? "default", 0 ?? "no");
console.log(1 ? "t" : "f", 0 ? "t" : "f");
let x = 5;
x += 3; x -= 1; x *= 2; x /= 7; x %= 2;
console.log(x, typeof 1, typeof "s", typeof true, typeof undefined, typeof null, typeof {}, typeof (() => 1));
let a = 1, b = 2;
let t = a; a = b; b = t;
console.log(a, b);
let s = `sum=${1 + 2} and ${`nested ${3 * 3}`}`;
console.log(s, "abc".length, [1, 2, 3].length);
let obj = { m: 4 };
console.log("m" in obj, delete obj.m, "m" in obj, [] instanceof Array, obj instanceof Object);
let arr = [1, ...[2, 3], 4];
let merged = { a: 1, ...{ b: 2, c: 3 }, c: 9 };
console.log(arr.join(","), JSON.stringify(merged));
"EXPR_OK";
