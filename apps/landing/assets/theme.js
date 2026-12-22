/* Sets the colour theme before first paint (CSP allows no inline scripts). */
(function () {
  try {
    var p = localStorage.getItem("hd-site-theme");
    var dark = p ? p === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
  } catch (e) {
    document.documentElement.setAttribute("data-theme", "light");
  }
})();
