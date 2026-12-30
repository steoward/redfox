/*---
description: Map, Set and Date basic behavior
---*/
let m = new Map();
m.set("a", 1).set("b", 2).set("a", 3);
console.log(m.size, m.get("a"), m.get("b"), m.has("a"), m.has("z"));
m.delete("a");
console.log(m.size, m.get("a"), m.has("a"));
let m2 = new Map([["x", 10], ["y", 20]]);
console.log(m2.size, m2.get("x"), [...m2.keys()].join(","), [...m2.values()].join(","));
let mlog = [];
m2.forEach((v, k) => mlog.push(k + "=" + v));
console.log(mlog.join("&"));
let st = new Set([1, 2, 2, 3]);
st.add(4).add(1);
console.log(st.size, st.has(2), st.has(9), [...st].join(","));
st.delete(2);
console.log(st.size, [...st.values()].join(","));
let sarr = [];
new Set(["a", "b"]).forEach(v => sarr.push(v));
console.log(sarr.join(","), [...new Set(["x", "y"]).entries()].map(e => e[0] + e[1]).join(","));
m.clear(); st.clear();
console.log(m.size, st.size);
let d = new Date(0);
console.log(d.getTime(), d.toISOString(), d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), d.getUTCDay());
let d2 = new Date(2024, 1, 29, 12, 30, 45, 500);
console.log(d2.getFullYear(), d2.getMonth(), d2.getDate(), d2.getHours(), d2.getMinutes(), d2.getSeconds(), d2.getMilliseconds());
console.log(Date.UTC(2000, 0, 1), new Date(Date.UTC(2000, 0, 1)).toISOString());
console.log(new Date("2020-06-15T10:20:30.000Z").getTime(), Date.parse("2020-06-15"));
console.log(d2.toJSON(), new Date(86400000).toISOString(), new Date(1700000000000).toISOString());
console.log(d2.toUTCString(), d2.toString().startsWith("Thu Feb 29 2024"));
let bad = new Date("nonsense");
console.log(isNaN(bad.getTime()), bad.toString());
console.log(typeof Date.now(), Date.now() > 1700000000000);
"COLLECTIONS_OK";
