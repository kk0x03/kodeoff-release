/* 按系统推荐下载 + 版本自动发现（/downloads/SHA256SUMS）。渐进增强：无 JS/失败/未知系统回退页面原状。
   双语树（2026-10-25 海外版）：可见串按页面 <html lang> 出词——en 根树英文、zh 树中文，
   页面本身不带语言标记时回退中文（与历史行为一致）。 */
(function () {
  'use strict';
  var d = typeof document !== 'undefined' ? document : null;
  var FALLBACK_VERSION = '2.0.0';
  var IS_EN = d && /^en\b/i.test(d.documentElement.getAttribute('lang') || '');
  var DETECT_TEXT = IS_EN
    ? { macos: ' (macOS detected — the macOS build is recommended)', windows: ' (Windows detected — the Windows build is recommended)' }
    : { macos: '（已检测到 macOS，推荐下载 macOS 版）', windows: '（已检测到 Windows，推荐下载 Windows 版）' };
  var BADGE_TEXT = IS_EN ? 'Recommended for your system' : '为你的系统推荐';

  function detectOS(ua, touch) {
    ua = String(ua || '');
    if (/Windows (NT|Phone|CE)/i.test(ua)) return 'windows';
    if (/Macintosh|Mac OS X/i.test(ua)) return (touch || 0) > 1 ? 'generic' : 'macos';
    if (/Android/i.test(ua)) return 'generic';
    if (/Linux|CrOS|X11/i.test(ua)) return 'linux';
    return 'generic';
  }
  function compareVersions(a, b) {
    var pa = String(a).split('.'), pb = String(b).split('.');
    for (var i = 0; i < Math.max(pa.length, pb.length); i++) {
      var na = parseInt(pa[i], 10) || 0, nb = parseInt(pb[i], 10) || 0;
      if (na !== nb) return na > nb ? 1 : -1;
    }
    return 0;
  }
  function highestVersion(text) { /* SHA256SUMS 行尾文件名 Kodeoff-<版本>-…，取最高 */
    var re = /Kodeoff-(\d+(?:\.\d+)+)-/g, best = null, m;
    while ((m = re.exec(String(text || ''))) !== null) {
      if (best === null || compareVersions(m[1], best) > 0) best = m[1];
    }
    return best;
  }
  function applyVersion(v) {
    if (!v || !d) return;
    /* 页面自带的版本（页脚）不比清单低就不动：渐进增强只往前走。清单比页面旧（页面换了、清单还没换）时要是照改，
       版本文字会被改回去，链接会被改成「新标签 + 旧文件名」的坏组合。没有页脚版本的页面照旧。 */
    var own = d.querySelector('.footer-version');
    var ownVersion = own && /v(\d+(?:\.\d+)+)/.exec(own.textContent || '');
    if (ownVersion && compareVersions(v, ownVersion[1]) <= 0) return;
    Array.prototype.forEach.call(d.querySelectorAll('.hero-note, #download .download-lede, .footer-version'), function (el) {
      el.textContent = el.textContent.replace(/v\d+(?:\.\d+)+/g, 'v' + v);
    });
    Array.prototype.forEach.call(d.querySelectorAll('#download a[href*="/releases/download/"]'), function (a) {
      a.setAttribute('href', a.getAttribute('href')
        .replace(/\/releases\/download\/v\d+(?:\.\d+)+\//, '/releases/download/v' + v + '/')
        .replace(/Kodeoff-\d+(?:\.\d+)+-/, 'Kodeoff-' + v + '-'));
    });
  }
  function recommendDownload(os) {
    if (!d) return;
    var lede = d.querySelector('#download .download-lede');
    var mac = d.querySelector('#download a[href*="-macOS"]');
    var win = d.querySelector('#download a[href*="windows-x64"]');
    if (os === 'windows') {
      if (lede && DETECT_TEXT[os] && lede.dataset.winNoted !== '1') {
        lede.textContent += DETECT_TEXT[os];
        lede.dataset.winNoted = '1';
      }
      return;
    }
    var target = mac;
    var other = win;
    if (!target) return;
    target.classList.add('btn-primary');
    target.classList.remove('btn-secondary');
    if (other) {
      other.classList.add('btn-secondary');
      other.classList.remove('btn-primary');
    }
    if (!target.querySelector('.btn-badge')) {
      var badge = d.createElement('span');
      badge.className = 'btn-badge';
      badge.textContent = BADGE_TEXT;
      target.appendChild(badge);
    }
    if (lede && DETECT_TEXT[os]) lede.textContent += DETECT_TEXT[os];
  }
  function discoverVersion() {
    if (!d || typeof window.fetch !== 'function') return;
    window.fetch('/downloads/SHA256SUMS', { cache: 'no-store' }).then(function (res) {
      if (!res.ok) throw new Error('HTTP ' + res.status);
      return res.text();
    }).then(function (text) {
      applyVersion(highestVersion(text) || FALLBACK_VERSION);
    }).catch(function () { applyVersion(FALLBACK_VERSION); });
  }
  function init() {
    recommendDownload(detectOS(navigator.userAgent, navigator.maxTouchPoints));
    discoverVersion();
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { FALLBACK_VERSION: FALLBACK_VERSION, detectOS: detectOS, compareVersions: compareVersions, highestVersion: highestVersion, applyVersion: applyVersion, recommendDownload: recommendDownload };
    return;
  }
  if (d.readyState === 'loading') d.addEventListener('DOMContentLoaded', init);
  else init();
})();
