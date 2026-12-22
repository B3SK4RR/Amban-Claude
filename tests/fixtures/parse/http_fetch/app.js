// Forge web client v3.2
// TODO(jdoe): switch API_BASE back to production before the release.
const API_BASE = "http://api-dev.forge.lab/v2/";

function forgeHealth() {
  return fetch(API_BASE + "health").then(function (r) { return r.json(); });
}
