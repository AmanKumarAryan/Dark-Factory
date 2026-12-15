(function () {
  "use strict";

  var q = function (id) { return document.querySelector("[data-testid='" + id + "']"); };
  var el = {
    token: q("dashboard-token"),
    open: q("dashboard-open"),
    refresh: q("dashboard-refresh"),
    select: q("exposures-ecosystem"),
    loading: q("dashboard-loading"),
    error: q("dashboard-error"),
    fleet: document.getElementById("fleet"),
    rows: q("exposures"),
    empty: q("exposures-empty")
  };
  var KPI = {
    day: "summary-day",
    open_exposures: "summary-open-exposures",
    overdue: "summary-overdue",
    exploited_open: "summary-exploited-open",
    risk: "summary-risk"
  };

  // The token lives in this variable only: never in storage, a cookie, the URL or the DOM.
  var openedToken = null;
  var fleetShown = false;
  var sequence = 0;
  var controller = null;

  function text(node, value) { node.textContent = value; }

  function showFleet(visible) {
    el.fleet.hidden = !visible;
    fleetShown = visible;
  }

  function fail(message) {
    el.rows.replaceChildren();
    el.empty.hidden = true;
    showFleet(false);
    text(el.error, message);
    el.error.hidden = false;
  }

  function cell(tag, value, testid, cls) {
    var node = document.createElement(tag);
    text(node, value);
    node.setAttribute("role", "cell");
    if (testid) { node.setAttribute("data-testid", testid); }
    if (cls) { node.className = cls; }
    return node;
  }

  function stateOf(item) {
    if (item.exploited) { return "exploited"; }
    return item.overdue ? "overdue" : "open";
  }

  function renderRows(list) {
    var nodes = list.map(function (item) {
      var id = "exposure-" + item.deployment_id + "/" + item.advisory_id;
      var row = document.createElement("div");
      row.className = "row";
      row.setAttribute("role", "row");
      row.setAttribute("data-testid", id);
      var state = stateOf(item);
      row.appendChild(cell("span", item.deployment_id, null, null));
      row.appendChild(cell("span", item.advisory_id, null, null));
      row.appendChild(cell("span", item.ecosystem + " " + item.package, id + "-package", null));
      row.appendChild(cell("span", item.version, id + "-version", null));
      row.appendChild(cell("span", String(item.fix_by), id + "-due", "num"));
      row.appendChild(cell("span", state, id + "-state", "pill " + state));
      return row;
    });
    el.rows.replaceChildren.apply(el.rows, nodes);
    el.empty.hidden = nodes.length !== 0;
  }

  function renderSummary(summary) {
    Object.keys(KPI).forEach(function (name) { text(q(KPI[name]), String(summary[name])); });
  }

  function readJson(response) {
    if (!response.ok) { throw new Error("HTTP " + response.status); }
    return response.json();
  }

  // One read: summary (optional) and the first 50 exposures. Only the latest issued read may
  // change the page; an older answer, success or failure, is dropped.
  function load(token, withSummary) {
    sequence += 1;
    var mine = sequence;
    if (controller) { controller.abort(); }
    controller = new AbortController();
    var headers = { "Authorization": "Bearer " + token };
    var query = "/exposures?limit=50";
    if (el.select.value) { query += "&ecosystem=" + encodeURIComponent(el.select.value); }
    var init = { headers: headers, signal: controller.signal, cache: "no-store" };
    el.loading.hidden = false;
    var jobs = [fetch(query, init).then(readJson)];
    if (withSummary) { jobs.push(fetch("/summary", init).then(readJson)); }
    return Promise.all(jobs).then(function (answers) {
      if (mine !== sequence) { return false; }
      var list = answers[0] && answers[0].exposures;
      if (!Array.isArray(list)) { throw new Error("unexpected answer"); }
      if (withSummary) { renderSummary(answers[1]); }
      renderRows(list);
      el.error.hidden = true;
      showFleet(true);
      return true;
    }).catch(function () {
      if (mine !== sequence) { return false; }
      fail("The fleet could not be read. Check the ops token and try again.");
      return false;
    }).then(function (ok) {
      if (mine === sequence) { el.loading.hidden = true; }
      return ok;
    });
  }

  function openFleet() {
    var typed = el.token.value;
    return load(typed, true).then(function (ok) { if (ok) { openedToken = typed; } });
  }

  el.open.addEventListener("click", openFleet);
  el.token.addEventListener("keydown", function (event) {
    if (event.key === "Enter") { event.preventDefault(); openFleet(); }
  });
  el.refresh.addEventListener("click", function () {
    if (openedToken === null) { openFleet(); } else { load(openedToken, true); }
  });
  el.select.addEventListener("change", function () {
    if (fleetShown && openedToken !== null) { load(openedToken, false); }
  });
})();
