/*---
description: ECMAScript statements: declarations, control flow, labels, exceptions, functions, classes
---*/
let out = [];
for (let i = 0; i < 5; i++) {
  if (i === 1) continue;
  if (i === 4) break;
  out.push(i);
}
let w = 0;
while (w < 3) w++;
let d = 0;
do { d++; } while (d < 2);
console.log(out.join(","), w, d);
let keys = [];
for (const k in { x: 1, y: 2, z: 3 }) keys.push(k);
let vals = [];
for (const v of [7, 8, 9]) vals.push(v * 2);
console.log(keys.join(","), vals.join(","));
function classify(n) {
  switch (n) {
    case 0: return "zero";
    case 1:
    case 2: return "small";
    default: return "big";
  }
}
console.log(classify(0), classify(1), classify(2), classify(9));
let labelLog = [];
outer: for (let i = 0; i < 3; i++) {
  for (let j = 0; j < 3; j++) {
    if (j === 1) continue outer;
    if (i === 2) break outer;
    labelLog.push(`${i}${j}`);
  }
}
console.log(labelLog.join("|"));
let fin = [];
try {
  fin.push("try");
  throw new TypeError("bad");
} catch (e) {
  fin.push("catch:" + e.name + ":" + e.message);
} finally {
  fin.push("finally");
}
console.log(fin.join(","), (() => { try { return 1; } finally { fin.push("ret-fin"); } })(), fin.join(","));
function makeAdder(n) { return (x) => x + n; }
const add5 = makeAdder(5);
function withDefault(a, b = 3) { return a + b; }
function withRest(first, ...rest) { return first + rest.length; }
console.log(add5(10), withDefault(1), withDefault(1, 10), withRest("a", 1, 2, 3));
function fact(n) { return n <= 1 ? 1 : n * fact(n - 1); }
console.log(fact(6));
class Shape {
  constructor(name) { this.name = name; }
  describe() { return "shape:" + this.name; }
  static kind() { return "Shape"; }
  get upper() { return this.name.toUpperCase(); }
}
class Circle extends Shape {}
class Rect {
  width = 2;
  constructor(w) { this.width = w; }
  area() { return this.width * 3; }
}
let sh = new Shape("tri");
let rc = new Rect(4);
console.log(sh.describe(), Shape.kind(), sh.upper, rc.area(), sh instanceof Shape);
"STMT_OK";
