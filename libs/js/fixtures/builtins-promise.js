/*---
description: Promise chains, combinators, finally, async/await and microtask ordering
---*/
console.log("sync-start");
Promise.resolve(1).then(v => { console.log("then1", v); return v + 1; }).then(v => console.log("then2", v));
new Promise((resolve) => { console.log("executor"); resolve(10); }).then(v => console.log("resolved", v));
Promise.reject("bad").catch(e => console.log("caught", e));
queueMicrotask(() => console.log("microtask"));
Promise.all([Promise.resolve(1), 2, Promise.resolve(3)]).then(vs => console.log("all", vs.join(",")));
Promise.allSettled([Promise.resolve("ok"), Promise.reject("no")]).then(rs => console.log("settled", rs.map(r => r.status).join(",")));
Promise.race([Promise.resolve("first"), Promise.resolve("second")]).then(v => console.log("race", v));
new Promise((res) => res(5)).finally(() => console.log("finally")).then(v => console.log("after-finally", v));
Promise.resolve(1).then(() => { throw new Error("chain"); }).catch(e => console.log("chain-caught", e.message));
async function add(a, b) { return a + b; }
async function main() {
  let x = await add(2, 3);
  let y = await Promise.resolve(x * 2);
  console.log("async", x, y);
  try { await Promise.reject("rejected-await"); } catch (e) { console.log("async-catch", e); }
}
main();
console.log("sync-end");
"PROMISE_OK";
