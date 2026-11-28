// Runs before the page paints, so a saved light theme does not flash dark first.
try { document.documentElement.dataset.theme = localStorage.getItem("suite_theme") || "dark"; } catch (e) { /* no storage */ }
// Keep the phone status bar (meta theme-color) the same colour as the title bar, in both themes.
(function () {
  function sync() {
    var m = document.querySelector('meta[name="theme-color"]');
    if (!m) return;
    var c = getComputedStyle(document.documentElement).getPropertyValue("--ground").trim();
    if (c) m.setAttribute("content", c);
  }
  document.addEventListener("DOMContentLoaded", sync);
  try { new MutationObserver(sync).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] }); } catch (e) { /* old browser */ }
})();
