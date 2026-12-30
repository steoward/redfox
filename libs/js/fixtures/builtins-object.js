/*---
description: Object constructor statics, property descriptors, prototypes and spread
---*/
let o = { a: 1, b: 2 };
console.log(Object.keys(o).join(","), Object.values(o).join(","), JSON.stringify(Object.entries(o)));
let t = {};
Object.assign(t, { x: 1 }, { y: 2 }, o);
console.log(JSON.stringify(t));
let proto = { greet() { return "hi " + this.who; } };
let child = Object.create(proto);
child.who = "fox";
console.log(child.greet(), Object.getPrototypeOf(child) === proto, child.hasOwnProperty("who"), child.hasOwnProperty("greet"));
Object.defineProperty(o, "hidden", { value: 9, enumerable: false, writable: false, configurable: false });
let desc = Object.getOwnPropertyDescriptor(o, "hidden");
console.log(o.hidden, desc.value, desc.writable, desc.enumerable, desc.configurable);
console.log(Object.keys(o).join(","), Object.getOwnPropertyNames(o).join(","));
let frozen = Object.freeze({ k: 1 });
frozen.k = 2;
console.log(frozen.k, Object.isFrozen(frozen));
console.log(Object.hasOwn(o, "a"), Object.hasOwn(o, "zzz"), Object.is(NaN, NaN), Object.is(0, -0));
let fromEntries = Object.fromEntries([["a", 1], ["b", 2]]);
console.log(JSON.stringify(fromEntries));
console.log(Object.prototype.toString.call([]), Object.prototype.toString.call({}), Object.prototype.toString.call(null));
let getterObj = { _v: 3, get v() { return this._v * 2; }, set v(x) { this._v = x; } };
console.log(getterObj.v);
getterObj.v = 10;
console.log(getterObj.v, getterObj._v);
let spread = { ...{ a: 1, b: 2 }, b: 3, c: 4 };
console.log(JSON.stringify(spread), Object.getOwnPropertyNames(spread).join(","));
"OBJECT_OK";
