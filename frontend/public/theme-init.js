// Anti-flicker theme detection. Runs synchronously in <head> before
// any Angular code loads, so the correct theme stylesheet is active
// when the page first paints. Reads localStorage('vezha_theme'); if
// missing or 'system', uses prefers-color-scheme. Disables the
// off-theme stylesheet so only one set of CSS variables applies.
//
// Lives as an external script (not inline) so the strict CSP
// `script-src 'self'` doesn't block it.
(function () {
  var c = localStorage.getItem('vezha_theme') || 'system';
  var d =
    c === 'system'
      ? window.matchMedia('(prefers-color-scheme: dark)').matches
        ? 'dark'
        : 'light'
      : c;
  document.documentElement.setAttribute('data-theme', d);
  var off = d === 'dark' ? 'light' : 'dark';
  var offEl = document.getElementById('theme-' + off);
  if (offEl) offEl.disabled = true;
})();
