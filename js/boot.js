// Runs before first paint: apply saved theme and language without a flash.
(function () {
  try {
    var p = JSON.parse(localStorage.getItem('totp.prefs.v1')) || {};
    var d = document.documentElement;
    if (p.theme === 'light' || p.theme === 'dark') d.dataset.theme = p.theme;
    d.lang = p.lang === 'ja' || p.lang === 'en' ? p.lang : /^ja\b/i.test(navigator.language || 'ja') ? 'ja' : 'en';
  } catch (e) {}
  // Hide the app area until the first render so late content never shifts layout.
  var c = document.documentElement.classList;
  c.add('js');
  setTimeout(function () { c.add('ready'); }, 4000);
})();
