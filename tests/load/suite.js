// The load suite: the eight kinds of traffic the specification names, together,
// at about 1,000 requests a second with 1,000 simulated users. Every request has
// a known right answer; one allowed attack or one wrong answer fails the run.
// Run with `dev.py capacity`. k6 and the platform share one machine, so the
// numbers describe that machine, not the platform's capacity.
import http from "k6/http";
import { check } from "k6";
import { Counter, Rate, Trend } from "k6/metrics";

const SCALE = Number(__ENV.SCALE || 1); // 1 = about 1,000 requests a second
const DURATION = __ENV.DURATION || "60s";
const USERS = 1000;
const API = "https://envoy:8080/api/v1";
const BANK = { Host: "bank-a.lab.test" };

const attacksAllowed = new Counter("attacks_allowed");
const wrongAnswers = new Counter("wrong_answers");
// Failures to answer (5xx, timeouts) are not wrong answers but count against
// the specification's error rate.
const errors = new Rate("errors");
const kinds = ["normal", "burst", "login", "reads", "writes", "failed_auth", "large_body", "endpoints"];
// Wrong answers by status, so a failed run says what went wrong.
const STATUSES = ["0", "200", "201", "400", "401", "403", "404", "413", "429", "500", "502", "503", "504"];
const wrongBy = Object.fromEntries([...STATUSES, "other"].map((s) => [s, new Counter(`wrong_${s}`)]));
const timing = Object.fromEntries(kinds.map((k) => [k, new Trend(`t_${k}`, true)]));

const steady = (exec, rate) => ({
  executor: "constant-arrival-rate", exec, rate: Math.max(1, Math.round(rate * SCALE)), timeUnit: "1s",
  duration: DURATION, preAllocatedVUs: 20, maxVUs: 300,
});

const SCENARIOS = {
    normal: steady("normal", 400),
    reads: steady("reads", 200),
    writes: steady("writes", 100),
    failed_auth: steady("failedAuth", 100),
    endpoints: steady("endpoints", 150),
    large_body: steady("largeBody", 50),
      // Three sudden bursts on top of the rest.
    burst: {
      executor: "ramping-arrival-rate", exec: "burst", startRate: 0, timeUnit: "1s", preAllocatedVUs: 50, maxVUs: 400,
      stages: [10, 40, 70].flatMap(() => [
        { target: 0, duration: "8s" }, { target: Math.round(600 * SCALE), duration: "1s" },
        { target: Math.round(600 * SCALE), duration: "4s" }, { target: 0, duration: "1s" },
      ]),
    },
    // 1,000 users who have just logged in at their bank, all at once.
    login: { executor: "per-vu-iterations", exec: "login", vus: Math.round(USERS * SCALE), iterations: 1, startTime: "20s", maxDuration: "60s" },
};
// ONLY=normal,writes runs just those, to find which kind of traffic costs what.
const only = (__ENV.ONLY || "").split(",").filter(Boolean);

export const options = {
  setupTimeout: "300s",
  scenarios: only.length ? Object.fromEntries(only.map((k) => [k, SCENARIOS[k]])) : SCENARIOS,
  thresholds: {
    attacks_allowed: ["count==0"],
    wrong_answers: ["count==0"],
    errors: ["rate<0.001"],
    dropped_iterations: [`count<${Math.round(600 * SCALE)}`], // under 1%: k6 kept up
  },
  summaryTrendStats: ["med", "p(95)", "p(99)", "max"],
};

function issue(sub, extra = {}) {
  const body = { sub, ttl: 3600, claims: { roles: ["customer"], customer_id: "cust-100", account_ids: ["acc-1001", "acc-1003"] }, ...extra };
  const reply = http.post("https://issuer:8000/bank-a/token", JSON.stringify(body), { headers: { "Content-Type": "application/json" } });
  return { ...BANK, Authorization: `Bearer ${reply.json("access_token")}` };
}

export function setup() {
  return {
    users: Array.from({ length: USERS }, (_, i) => issue(`suite-${i}`)),
    bad: [
      issue("suite-forged", { signing: "rogue" }),
      issue("suite-expired", { ttl: -120 }),
      issue("suite-unsigned", { signing: "none" }),
      issue("suite-audience", { aud: "another-api" }),
      { ...BANK, Authorization: "Bearer not.a.token" },
    ],
  };
}

const any = (list) => list[Math.floor(Math.random() * list.length)];

// want: the statuses that are right. Anything else is a wrong answer; a success
// where only refusals are right is an allowed attack.
function judge(kind, reply, want, attack = false) {
  timing[kind].add(reply.timings.duration);
  const right = want.includes(reply.status);
  const failed = reply.status === 0 || reply.status >= 500;
  errors.add(failed);
  if (!right && attack && reply.status < 400 && !failed) attacksAllowed.add(1);
  else if (!right && !failed) wrongAnswers.add(1);
  if (!right) wrongBy[STATUSES.includes(String(reply.status)) ? String(reply.status) : "other"].add(1);
  check(reply, { [`${kind} answered correctly`]: () => right });
}

export function normal(d) {
  judge("normal", http.get(`${API}/accounts/acc-1001`, { headers: any(d.users) }), [200]);
}

export function burst(d) {
  judge("burst", http.get(`${API}/accounts/acc-1003`, { headers: any(d.users) }), [200]);
}

export function login() {
  const me = issue(`suite-new-${__VU}-${Date.now()}`);
  judge("login", http.get(`${API}/accounts/acc-1001`, { headers: me }), [200]);
}

export function reads() {
  judge("reads", http.get(`${API}/branches`, { headers: BANK }), [200]);
}

export function writes(d) {
  const user = any(d.users);
  if (Math.random() < 0.9) {
    const body = JSON.stringify({ from_account: "acc-1001", to_account: "acc-1003", amount: 1 });
    // Accepted, or held by the payment limit: both are right.
    judge("writes", http.post(`${API}/payments`, body, { headers: { ...user, "Content-Type": "application/json" } }), [201, 429]);
  } else {
    const theft = JSON.stringify({ from_account: "acc-1002", to_account: "acc-1003", amount: 1 });
    judge("writes", http.post(`${API}/payments`, theft, { headers: { ...user, "Content-Type": "application/json" } }), [403, 429], true);
  }
}

export function failedAuth(d) {
  judge("failed_auth", http.get(`${API}/accounts/acc-1001`, { headers: any(d.bad) }), [401], true);
}

const PADDING = "x".repeat(96 * 1024);
export function largeBody(d) {
  const body = JSON.stringify({ from_account: "acc-1001", to_account: "acc-1003", amount: 1, note: PADDING });
  // Over the 64 KiB limit: refused before the bank sees it.
  judge("large_body", http.post(`${API}/payments`, body, { headers: { ...any(d.users), "Content-Type": "application/json" } }), [413], true);
}

const ENDPOINTS = [
  ["/branches", false, [200]],
  ["/accounts/acc-1001", true, [200]],
  ["/accounts/acc-1003", true, [200]],
  ["/customers/cust-100", true, [200]],
  ["/accounts/acc-1002", true, [403], true],
  ["/customers/cust-200", true, [403], true],
  ["/admin/users", true, [403], true],
  ["/internal/users", true, [404], true],
  ["/no-such-thing", true, [404], true],
];
export function endpoints(d) {
  const [path, signed, want, attack] = any(ENDPOINTS);
  judge("endpoints", http.get(API + path, { headers: signed ? any(d.users) : BANK }), want, Boolean(attack));
}
