/*---
description: JSON.parse and JSON.stringify including indentation, toJSON and errors
---*/
let obj = { name: "redfox", nums: [1, 2, 3], ok: true, nil: null, nested: { a: 1.5, b: "x\ny" } };
let s = JSON.stringify(obj);
let back = JSON.parse(s);
console.log(s);
console.log(back.name, back.nums.length, back.nums[2], back.ok, back.nil, back.nested.a);
console.log(JSON.stringify([1, "two", null, true, undefined, function() {}]));
console.log(JSON.stringify({ a: undefined, b: function() {}, c: 1 }));
console.log(JSON.stringify({ a: 1, b: [2, 3] }, null, 2));
console.log(JSON.stringify({ a: 1 }, null, "--"));
console.log(JSON.parse("[1, 2, {\"x\": \"y\"}]").length, JSON.parse("\"hi\""), JSON.parse("42"), JSON.parse("true"), JSON.parse("null"));
console.log(JSON.stringify({ toJSON() { return { custom: 1 }; } }));
let err = "none";
try { JSON.parse("{bad}"); } catch (e) { err = e.name; }
console.log(err);
let cyc = {};
cyc.self = cyc;
let cerr = "none";
try { JSON.stringify(cyc); } catch (e) { cerr = e.name; }
console.log(cerr);
"JSON_OK";
