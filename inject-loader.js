// ================================================================
// AntiSanction Guard v2 — inject-loader.js (ISOLATED world)
// NOTHING executes on load. Background imports spoof.js via importScripts
// then chrome.scripting.executeScript({func: installSpoofs, args:[cfg], world:'MAIN'}).
// This loader only exists to satisfy manifest content_scripts contract;
// no message bridge, no postMessage, no injection.
// ================================================================

(function () {
  "use strict";

  // Fast config delivery (document_start, ISOLATED world):
  // The page's own inline scripts can run before webNavigation.onCommitted
  // finishes its storage round-trips. This loader asks the service worker
  // for the cached spoof config once and relays it synchronously into the
  // MAIN-world spoof.js via a one-shot CustomEvent keyed off the shared
  // bootstrap symbol name. spoof.js owns the actual install and the
  // single-use Symbol slot; this bridge only accelerates delivery.
  try {
    var EVENT_NAME = "__asgBootstrap";
    var host = "";
    try { host = location.hostname || ""; } catch (e) {}
    var send = (typeof chrome !== "undefined" && chrome.runtime && typeof chrome.runtime.sendMessage === "function")
      ? chrome.runtime.sendMessage.bind(chrome.runtime)
      : null;
    if (send) {
      var deliver = function (resp) {
        if (!resp || !resp.ok || !resp.cfg) return;
        try {
          window.dispatchEvent(new CustomEvent(EVENT_NAME, { detail: resp.cfg }));
        } catch (e) {}
      };
      try {
        // Support both the MV3 Promise form and the callback form.
        var cb = function (resp) {
          try { if (chrome.runtime.lastError) return; } catch (e) {}
          deliver(resp);
        };
        var result = send({ type: "GET_CACHED_SPOOF_CFG", host: host }, cb);
        if (result && typeof result.then === "function") {
          result.then(deliver).catch(function () {});
        }
      } catch (e) {}
    }
  } catch (e) {}

  console.log("[ASG] inject-loader loaded (fast-config bridge)");
})();