const BeaconUpdateStatus = (() => {
  "use strict";
  const revision = (value) => typeof value === "string" && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(value);
  const mismatch = (data) => revision(data.startup_sha) && data.startup_sha !== data.checkout_sha;
  const failure = (text) => ({tone: "error", text});
  const caution = (text) => ({tone: "warning", text});
  const information = (text) => ({tone: "", text});

  function canApply(data) {
    return data?.enabled === true && data.available === true && !data.error &&
      data.install_kind === "git" && data.self_update_allowed === true && data.can_self_update === true &&
      Array.isArray(data.blockers) && !data.blockers.length &&
      (data.require_signed === true ? data.signature_ok === true : data.require_signed === false && data.signature_ok !== false) &&
      revision(data.latest_sha) && data.latest_ref === data.latest_sha.slice(0, 7) &&
      revision(data.startup_sha) && revision(data.checkout_sha) && data.latest_sha !== data.checkout_sha && !mismatch(data);
  }

  function status(data) {
    if (data?.enabled === false) return information("Update checks are disabled.");
    if (data?.error) return failure("Check unavailable. " + data.error);
    if (data?.enabled !== true || !revision(data.latest_sha) || !revision(data.checkout_sha)) {
      return failure("The server did not identify both revisions. Check again.");
    }
    if (mismatch(data)) return caution("The checkout changed since startup. Verify local changes and restart the service.");
    if (data.signature_ok === false || data.require_signed && data.signature_ok !== true) {
      return failure("The target signature could not be verified. Review the trust policy before continuing.");
    }
    if (data.available === true) return information("An update is available.");
    if (data.available === false && data.latest_sha === data.checkout_sha) return information("The local checkout is current.");
    if (data.available === false) return caution("The revisions differ. The selected channel has no newer commits to apply.");
    return failure("Update availability is unknown. Check again.");
  }

  function previous(data) {
    switch (data?.outcome) {
      case "healthy":
        if (data.service_healthy === false || data.initial_restart_succeeded === false) break;
        return information("The service passed its last health check. Compare the startup revision with the intended target.");
      case "pending": return caution("The last restart has no confirmed result yet. Check again before retrying.");
      case "unwatched": return caution("The restart had no health monitor. Check the service manually.");
      case "restart_not_scheduled": return caution("The service needs a manual restart.");
      case "rolled_back":
        if (data.service_healthy === false || data.rollback_dependencies_restored === false) break;
        return caution("The checkout was rolled back. Verify the service and its dependencies.");
      case "superseded": return caution("Another checkout replaced the update. Verify the running service.");
      case "rollback_dirty": return failure("Local changes blocked rollback. Inspect the checkout before restarting.");
      case "rollback_dependencies_failed": return failure("Rollback could not restore dependencies. Repair them before restarting.");
      case "rollback_unhealthy":
      case "rollback_restart_failed": return failure("The service did not recover after rollback. Check the service logs.");
      case "rollback_failed": return failure("Rollback failed. Inspect the checkout and service logs.");
    }
    return failure("The last update state is unclear. Verify the checkout and service manually.");
  }

  function result(httpOK, data, target) {
    if (data?.rolled_back === true) return caution("The checkout was rolled back. Verify dependencies and service health.");
    if (data?.code === "target_changed") return failure("The target changed. Check again and review the new revision.");
    if (data?.code === "restart_status_unavailable") return failure("Restart status was lost. Verify the service before retrying.");
    if (data?.code === "restart_unconfirmed" || data?.restart_mode === "unknown") {
      return caution("Restart unconfirmed. Verify the service and its update monitor before retrying.");
    }
    if (data?.error === "role_required") return failure("This update requires an administrator account.");
    if (data?.error === "unauthorized" || data?.error === "bearer_expired") {
      return failure("Your session expired. Sign in again and check the service.");
    }
    if (data?.error === "csrf") return failure("Reload the page and review the update again.");
    if (!httpOK || data?.ok !== true) {
      const reason = data?.ok === false && (data.message || data.error);
      return failure(reason || "The update outcome is unknown. Check the service and checkout before retrying.");
    }
    if (!revision(target) || data.to_ref !== target.slice(0, 12) || !Array.isArray(data.steps)) {
      return failure("The server did not confirm the requested revision. Verify the checkout before retrying.");
    }
    if (data.steps.some((step) => step?.ok !== true)) {
      return failure("A step failed. Review the log and verify service health before continuing.");
    }
    if (data.restart_scheduled === true) {
      return caution(data.restart_mode === "unwatched" ?
        "Restart scheduled without health monitoring. Check the service manually." :
        "Restart scheduled. Reconnect and verify the startup revision and service health.");
    }
    if (data.from_ref === data.to_ref) return information("The checkout was already at this revision. Verify the running service.");
    return caution("The checkout changed. Restart the service manually and verify the startup revision.");
  }

  return {canApply, status, previous, result};
})();
