const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { runInNewContext } = require("node:vm");
const { join } = require("node:path");

const load = (name) => readFileSync(join(__dirname, "../../src/beaconmcp/dashboard/static", name), "utf8");
const { canApply, result, previous, status } = runInNewContext(load("update_status.js") + "\nBeaconUpdateStatus", {});
const sha = "b".repeat(40);
const eligible = {
  enabled: true, available: true, self_update_allowed: true, can_self_update: true, blockers: [],
  require_signed: true, signature_ok: true, latest_sha: sha, checkout_sha: "a".repeat(40),
  startup_sha: "a".repeat(40), latest_ref: "bbbbbbb", install_kind: "git",
};

test("only an actionable preview can be approved", () => {
  assert.equal(canApply(eligible), true);
  assert.equal(canApply({...eligible, require_signed: false, signature_ok: null}), true);
  for (const change of [
    {available: false}, {enabled: false}, {blockers: ["dirty"]}, {can_self_update: false},
    {self_update_allowed: false}, {signature_ok: false}, {signature_ok: null}, {install_kind: "docker"},
    {latest_sha: "b".repeat(41)}, {latest_sha: null}, {latest_ref: "aaaaaaa"}, {error: "check failed"},
    {startup_sha: sha}, {startup_sha: null}, {can_self_update: "true"}, {blockers: {}},
  ]) assert.equal(canApply({...eligible, ...change}), false, JSON.stringify(change));
});

test("restarts and local checkout changes cannot be reported as a verified release", () => {
  const submitted = {ok: true, restart_scheduled: true, to_ref: sha.slice(0,12), from_ref: "a".repeat(12), steps: []};
  assert.match(result(true, submitted, sha).text, /scheduled/i);
  assert.match(result(true, {...submitted, restart_scheduled: false}, sha).text, /restart/i);
  assert.match(result(true, {...submitted, restart_mode: "unwatched"}, sha).text, /manually/i);
  assert.equal(result(false, submitted, sha).tone, "error");
  assert.equal(result(true, {...submitted, ok: "true"}, sha).tone, "error");
  assert.equal(result(true, {...submitted, to_ref: "abcd"}, sha).tone, "error");
  assert.equal(result(true, {...submitted, steps: [{step:"apply",ok:false}]}, sha).tone, "error");
  assert.equal(result(true, {...submitted, code:"restart_status_unavailable"}, sha).tone, "error");
  assert.equal(result(true, null, sha).tone, "error");
  assert.match(result(false, {ok:false,rolled_back:true}, sha).text,/restored|rolled back/i);
  assert.match(result(false, {ok:false,code:"target_changed"}, sha).text,/changed/i);
  assert.match(result(false, {ok:false,error:"Invalid 2FA code."}, sha).text,/2FA/);
});

test("a successful health probe still needs a source check", () => {
  const response = previous({outcome:"healthy",revision_verified:false,service_healthy:true});
  assert.match(response.text,/health/i);
  assert.match(response.text,/revision/i);
  for (const outcome of ["invalid_status","rollback_failed","rollback_unhealthy","unexpected"]) {
    assert.equal(previous({outcome}).tone,"error");
  }
  assert.equal(previous({outcome:"healthy",service_healthy:false}).tone,"error");
  assert.equal(status({}).tone,"error");
  assert.equal(status({...eligible, available:false, current_ref:"a",error:"offline"}).tone,"error");
  assert.match(status({...eligible, available:false, startup_sha:sha}).text,/restart|different/i);
  assert.match(status({...eligible, available:false, checkout_sha:sha, startup_sha:sha}).text,/newer|current/i);
});

test("a public page never sends an update request on load", () => {
  const calls = [];
  runInNewContext(load("update_status.js")+"\n"+load("update_banner.js"), {
    window: {}, fetch: (...a) => calls.push(a), document: {
      getElementById: (id) => id==="update-toast" ? {dataset:{}} : null,
      querySelector: () => null,
    },
  });
  assert.equal(calls.length, 0);
});

test("an interrupted restart request never recommends a second restart", () => {
  const body = {
    ok: true, restart_scheduled: false, code: "restart_unconfirmed", state: "unknown",
    restart_mode: "unknown", to_ref: sha.slice(0, 12), steps: [{step:"restart", ok:false}],
  };
  for (const httpOK of [true, false]) {
    const notice = result(httpOK, body, sha);
    assert.equal(notice.tone, "warning");
    assert.match(notice.text, /monitor/);
    assert.doesNotMatch(notice.text, /restart the service|scheduled/i);
  }
  assert.match(result(false, {error:"role_required"}, sha).text, /administrator/i);
  assert.match(result(false, {error:"bearer_expired"}, sha).text, /sign in/i);
  assert.match(result(false, {error:"csrf"}, sha).text, /reload/i);
});
