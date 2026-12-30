// Runs with: redfox eval tests/scripts/hello.js
function fib(n) {
  if (n < 2) { return n; }
  return fib(n - 1) + fib(n - 2);
}
let total = 0;
let i = 0;
while (i < 8) {
  total = total + fib(i);
  i = i + 1;
}
console.log("fib(0..7) sum =", total);
console.log("hello".length + 1, true && !false);
total;
