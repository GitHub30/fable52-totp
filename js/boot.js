// Runs before first paint: apply saved theme and language without a flash.
(function () {
  try {
    var p = JSON.parse(localStorage.getItem('totp.prefs.v1')) || {};
    var d = document.documentElement;
    if (p.theme === 'light' || p.theme === 'dark') d.dataset.theme = p.theme;
    var tags = { ja: 'ja', en: 'en', zh: 'zh-CN', ko: 'ko', vi: 'vi' };
    var nav = (navigator.language || 'ja').toLowerCase().split('-')[0];
    d.lang = tags[p.lang] || tags[nav] || 'en';
    // A physical keyboard was seen on this device before: show shortcut hints right away.
    if (localStorage.getItem('totp.kbd.v1')) d.classList.add('has-kbd');
  } catch (e) {}
  // Hide the app area until the first render so late content never shifts layout.
  var c = document.documentElement.classList;
  c.add('js');
  setTimeout(function () { c.add('ready'); }, 4000);
})();
