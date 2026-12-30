/*---
description: Array constructor statics and Array.prototype methods
---*/
let a = [3, 1, 4, 1, 5];
console.log(a.length, a[0], a[99], a.join("-"));
a.push(9);
console.log(a.pop(), a.shift(), a.unshift(0), a.join(","));
console.log(a.slice(1, 3).join(","), a.slice(-2).join(","));
let sp = a.splice(1, 2, 7, 8, 9);
console.log(sp.join(","), a.join(","));
console.log(a.indexOf(1), a.lastIndexOf(1), a.includes(5), [NaN].includes(NaN), [NaN].indexOf(NaN));
console.log([1, 2, 3, 4].map(x => x * x).join(","));
console.log([1, 2, 3, 4].filter(x => x % 2 === 0).join(","));
let sum = 0;
[1, 2, 3].forEach(x => sum += x);
console.log(sum, [1, 2, 3, 4].reduce((s, x) => s + x), [1, 2, 3, 4].reduce((s, x) => s + x, 10));
console.log([10, 2, 33].sort().join(","), [10, 2, 33].sort((x, y) => x - y).join(","));
console.log([1, 2, 3].reverse().join(","), [1].concat([2, 3], 4).join(","));
console.log([1, 2, 3].every(x => x > 0), [1, 2, 3].some(x => x > 2), [1, 2, 3].find(x => x > 1), [1, 2, 3].findIndex(x => x > 1));
console.log([1, [2, [3, [4]]]].flat(2).join(","), [1, 2, 3].fill(0, 1).join(","), [5, 6, 7].at(-1));
console.log(Array.isArray([]), Array.isArray({}), Array.from("abc").join("-"), Array.of(1, 2).join(","));
console.log(Array.from([1, 2, 3], x => x * 10).join(","), new Array(3).length);
console.log([1, 2, 3].map((x, i) => x + i).join(","));
let sorted = ["b", "a", "c"];
sorted.sort();
console.log(sorted.join(""));
"ARRAY_OK";
