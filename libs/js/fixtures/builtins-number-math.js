/*---
description: Number conversion, parseInt/parseFloat, Number statics and Math
---*/
console.log(Number("42"), Number("3.14"), Number(""), Number("abc"), Number(true), Number(null), Number(undefined));
console.log(Number("0x10"), Number("0b101"), Number("0o17"), 1e3, 1.5e-2);
console.log(parseInt("42px"), parseInt("0x1f"), parseInt("101", 2), parseFloat("3.14xyz"), parseFloat("abc"));
console.log(Number.isNaN(NaN), Number.isNaN("NaN"), Number.isFinite(1), Number.isFinite(Infinity));
console.log(Number.isInteger(4), Number.isInteger(4.5), Number.isSafeInteger(9007199254740991));
console.log(Number.MAX_SAFE_INTEGER, Number.MIN_SAFE_INTEGER);
console.log((123).toString(), (255).toString(16), (5).toFixed(2), (3.14159).toFixed(3));
console.log(Math.abs(-5), Math.floor(2.7), Math.ceil(2.1), Math.round(2.5), Math.round(-2.5), Math.trunc(-2.7), Math.sign(-3));
console.log(Math.max(1, 9, 3), Math.min(1, 9, 3), Math.pow(2, 10), Math.sqrt(144), Math.cbrt(27));
console.log(Math.PI.toFixed(5), Math.E.toFixed(3), Math.sin(0), Math.cos(0), Math.log2(8), Math.log10(1000));
console.log(Math.hypot(3, 4), Math.imul(2, 4), Math.clz32(1));
console.log(0.1 + 0.2, (0.1 + 0.2).toFixed(2), 1 / 0, -1 / 0, 0 / 0);
console.log(5 % 2, -5 % 2, 2 ** 10, "5" + 3, "5" - 3, true + 1, null + 1);
"NUMBER_OK";
