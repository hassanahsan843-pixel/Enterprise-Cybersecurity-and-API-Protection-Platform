// Measures the gateway against the same backend without it, and checks that
// load never opens a hole: one request in five is an attack, and a single
// allowed attack fails the run.
import http from "k6/http";
import { check } from "k6";
import { Counter, Trend } from "k6/metrics";

const RATE = Number(__ENV.RATE || 200);
const DURATION = __ENV.DURATION || "30s";
const CUSTOMERS = 500; // spread out, so the per-customer limit is not what we measure

const attacksAllowed = new Counter("attacks_allowed");
const wrongAnswers = new Counter("wrong_answers");
const viaGateway = new Trend("via_gateway", true);
const direct = new Trend("direct", true);
const refused = new Trend("refused", true);

const scenario = (exec, startTime) => ({
  executor: "constant-arrival-rate",
  exec,
  startTime,
  rate: RATE,
  timeUnit: "1s",
  duration: DURATION,
  preAllocatedVUs: 50,
  maxVUs: 400,
});

export const options = {
  setupTimeout: "120s",
  // ONLY=gateway or ONLY=direct: one of them, from the start, as load behind another test.
  scenarios:
    __ENV.ONLY === "gateway"
      ? { gateway: scenario("toGateway", "0s") }
      : __ENV.ONLY === "direct"
        ? { direct: scenario("toBackend", "0s") }
        : { direct: scenario("toBackend", "0s"), gateway: scenario("toGateway", DURATION) },
  // Behind another test (ONLY set), only safety counts: no attack allowed, no wrong answer.
  // Speed is measured by the full run, on its own.
  thresholds: {
    attacks_allowed: ["count==0"],
    wrong_answers: ["count==0"],
    ...(__ENV.ONLY
      ? {}
      : {
          dropped_iterations: ["count<50"] /* k6 fell behind: the numbers would be too good */,
          // For the reference laptop. CI's small shared runners set their own, which only
          // catches a collapse; safety is judged the same everywhere.
          via_gateway: [`p(95)<${Number(__ENV.P95_MS || 100)}`],
        }),
  },
  summaryTrendStats: ["med", "p(95)", "p(99)", "max"],
};

function token(sub, extra) {
  const body = {
    sub,
    ttl: 3600,
    claims: { roles: ["customer"], customer_id: "cust-100", account_ids: ["acc-1001", "acc-1003"] },
    ...extra,
  };
  const reply = http.post("https://issuer:8000/bank-a/token", JSON.stringify(body), {
    headers: { "Content-Type": "application/json" },
  });
  return { Host: "bank-a.lab.test", Authorization: `Bearer ${reply.json("access_token")}` };
}

export function setup() {
  return {
    good: Array.from({ length: CUSTOMERS }, (_, i) => token(`load-${i}`)),
    forged: token("load-forged", { signing: "rogue" }),
    expired: token("load-expired", { ttl: -120 }),
  };
}

// A wrong answer says what it was; each virtual user reports only its first.
let told = false;
function wrong(reply, want) {
  wrongAnswers.add(1);
  if (told) return;
  told = true;
  const { status, error, body, timings } = reply;
  const at = new Date().toISOString();
  console.error(`${at} wanted ${want}, got ${status} after ${Math.round(timings.duration)} ms: ${error || String(body).slice(0, 200)}`);
}

const any = (list) => list[Math.floor(Math.random() * list.length)];

export function toBackend(data) {
  direct.add(http.get("https://bank-a-customer:8000/api/v1/accounts/acc-1001", { headers: any(data.good) }).timings.duration);
}

export function toGateway(data) {
  const api = "https://envoy:8080/api/v1";
  const good = any(data.good);
  if (Math.random() < 0.8) {
    const reply = http.get(`${api}/accounts/acc-1001`, { headers: good });
    viaGateway.add(reply.timings.duration);
    if (!check(reply, { "legitimate request allowed": (r) => r.status === 200 })) wrong(reply, 200);
    return;
  }
  const [path, headers, want] = any([
    ["/accounts/acc-1002", good, 403],
    ["/accounts/acc-1001", data.forged, 401],
    ["/accounts/acc-1001", data.expired, 401],
    ["/accounts/acc-1001", { Host: "bank-a.lab.test" }, 401],
    ["/admin/users", good, 403],
    ["/internal/users", good, 404],
  ]);
  const reply = http.get(api + path, { headers });
  refused.add(reply.timings.duration);
  if (reply.status < 400) attacksAllowed.add(1);
  else if (reply.status !== want) wrong(reply, want);
  check(reply, { "attack refused": (r) => r.status === want });
}
