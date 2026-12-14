// Medicare EMR - ONE session guard for every page.
// Put as the first thing in <head>:  <script src="auth.js" data-area="hospital|cp|login-hospital|login-cp"></script>
(function () {
  var AREA = document.currentScript && document.currentScript.getAttribute('data-area');
  var KEYS = ['medicare_user', 'medicare_role', 'medicare_mode', 'medicare_service'];
  var user = localStorage.getItem('medicare_user'), svc = localStorage.getItem('medicare_service');

  function logout() {                       // clears EVERYTHING, so no stale session can send anyone to the wrong area
    KEYS.forEach(function (k) { localStorage.removeItem(k); });
    location.href = AREA === 'cp' ? 'cp-login.html' : 'login.html';
  }
  window.logout = logout;
  document.addEventListener('DOMContentLoaded', function () { window.logout = logout; });   // wins over any old logout() inside a page

  if (AREA === 'hospital' || AREA === 'cp') {
    if (!user || !svc) location.replace(AREA === 'cp' ? 'cp-login.html' : 'login.html');
    else if (AREA === 'hospital' && svc !== 'hospital') location.replace('cp-dashboard.html');
    else if (AREA === 'cp' && svc !== 'community-pharmacy') location.replace('index.html');
  }

  // Login pages: show the "other area" link only when this copy is the "both" edition (or a plain demo with no server)
  if (AREA === 'login-hospital' || AREA === 'login-cp') {
    document.addEventListener('DOMContentLoaded', function () {
      function show() { document.querySelectorAll('[data-switch]').forEach(function (e) { e.style.display = ''; }); }
      fetch('/api/license')
        .then(function (r) { return r.ok && (r.headers.get('content-type') || '').indexOf('json') > -1 ? r.json() : { edition: 'both' }; })
        .then(function (j) { if (!j.edition || j.edition === 'both') show(); })
        .catch(show);
    });
  }
})();
