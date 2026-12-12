// Applies saved theme and language before first paint (zero-flicker).
// Loaded synchronously from <head>; kept external so CSP needs no 'unsafe-inline'.
(function () {
  try {
    var t = localStorage.getItem('9sec_theme') || 'dark';
    document.documentElement.setAttribute('data-theme', t);
    var l = localStorage.getItem('9sec_lang') || 'zh-TW';
    if (l === 'tw') l = 'zh-TW';
    document.documentElement.setAttribute('lang', l === 'zh-TW' ? 'zh-Hant' : (l === 'jp' ? 'ja' : 'en'));
  } catch (e) {}
})();
