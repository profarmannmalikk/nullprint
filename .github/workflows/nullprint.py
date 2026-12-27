#!/usr/bin/env python3
"""
=================================================================
 NULLPRINT — Multi-Fingerprint Bench (Python Edition)
=================================================================
 A profile-driven fingerprint masking workbench for privacy
 research, QA and cross-environment testing.

   * build device identities (profiles) with deterministic seeds
   * generate a portable masking engine (plain JS / userscript /
     Puppeteer-Python / Playwright-Python)
   * compare raw environment vs. the masked surface in a ledger
   * optionally launch a real masked Chromium (pip install playwright)

 Run:      python nullprint.py
 CLI:      python nullprint.py --list
           python nullprint.py --export "Chrome 126 · Windows 11" -o engine.js
           python nullprint.py --launch "Safari 17 · macOS Sonoma"

 Use only on systems and accounts you are authorised to test.
=================================================================
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional

# ------------------------------------------------------------------
# palette
# ------------------------------------------------------------------
BG        = "#0b0d10"
BG_ALT    = "#0e1217"
PANEL     = "#12171d"
PANEL_2   = "#161d25"
LINE      = "#232c35"
LINE_SOFT = "#1a222b"
TEXT      = "#e9e4d9"
MUTED     = "#8d8779"
DIM       = "#5c646e"
ACCENT    = "#ffb020"
ACCENT_SF = "#3a2c12"
HOT       = "#ff7a45"
OK        = "#7dd88c"
BAD       = "#ff6b57"

MONO = ("Consolas", 10)
MONO_S = ("Consolas", 9)
HEAD = ("Segoe UI", 9, "bold")
DISPLAY = ("Segoe UI", 16, "bold")
DISPLAY_L = ("Segoe UI", 21, "bold")

APP_DIR = os.path.join(os.path.expanduser("~"), ".nullprint")
STORE = os.path.join(APP_DIR, "profiles.json")

DEFAULT_OPTS: Dict[str, Any] = {
    "navigator": True, "clientHints": True, "screen": True, "timezone": True,
    "canvas": True, "canvasNoise": 2, "webgl": True, "audio": True,
    "fonts": True, "webrtc": True, "deviceApis": True,
}

MODULES = [
    ("navigator",   "NAVIGATOR",   "UA · platform · languages · hardware"),
    ("clientHints", "CLIENT HINTS", "userAgentData · high entropy"),
    ("screen",      "DISPLAY",     "screen metrics · DPR · viewport"),
    ("timezone",    "TIMEZONE",    "Intl.DateTimeFormat · Date offsets"),
    ("canvas",      "CANVAS",      "export noise · getImageData"),
    ("webgl",       "WEBGL",       "vendor · renderer · precision"),
    ("audio",       "AUDIO",       "AudioBuffer · Analyser noise"),
    ("fonts",       "FONTS",       "canvas metrics · document.fonts"),
    ("webrtc",      "WEBRTC",      "peer connection · media devices"),
    ("deviceApis",  "DEVICE APIS", "battery · permissions"),
]


# ==================================================================
#  hashing helpers (mirror the JS FNV-1a variant)
# ==================================================================
def fnv1a(text: str) -> int:
    h = 0x811C9DC5
    for ch in text:
        h ^= ord(ch) & 0xFFFF
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def hash_long(text: str) -> str:
    rev = text[::-1]
    parts = [fnv1a(text), fnv1a(text + "|b"), fnv1a("|c" + rev), fnv1a(rev + "|d")]
    return "".join(f"{p:08X}" for p in parts)


def short_id() -> str:
    return hashlib.md5(os.urandom(8)).hexdigest()[:10]


# ==================================================================
#  ENGINE — the masking core that runs inside the browser
# ==================================================================
ENGINE_JS = r"""function nullprintEngine(profile, opts) {
  if (window.__nullprintActive && window.__nullprintActive.restore) {
    try { window.__nullprintActive.restore(); } catch (e) {}
  }
  const P = profile || {};
  const O = opts || {};
  const seed = (P.seed >>> 0) || 1;
  const restores = [];

  function define(obj, key, value) {
    if (!obj) return false;
    try {
      const desc = Object.getOwnPropertyDescriptor(obj, key);
      Object.defineProperty(obj, key, {
        configurable: true,
        enumerable: desc ? desc.enumerable : true,
        get: function () { return value; },
        set: function () {}
      });
      restores.push(function () {
        try { if (desc) Object.defineProperty(obj, key, desc); else delete obj[key]; }
        catch (e) {}
      });
      return true;
    } catch (e) { return false; }
  }

  function wrap(obj, key, factory) {
    if (!obj) return false;
    try {
      const orig = obj[key];
      if (typeof orig !== 'function') return false;
      obj[key] = factory(orig);
      restores.push(function () { try { obj[key] = orig; } catch (e) {} });
      return true;
    } catch (e) { return false; }
  }

  function nrand(x, y, c) {
    let h = (seed ^ Math.imul(x | 0, 374761393) ^ Math.imul(y | 0, 668265263) ^ Math.imul(c | 0, 2246822519)) >>> 0;
    h = Math.imul(h ^ (h >>> 15), 2246822519) >>> 0;
    h = Math.imul(h ^ (h >>> 13), 3266489917) >>> 0;
    return (h ^ (h >>> 16)) >>> 0;
  }

  /* ---- 1. navigator surface ---- */
  if (O.navigator !== false) {
    const np = (typeof Navigator !== 'undefined') ? Navigator.prototype : null;
    if (np) {
      if (P.userAgent) define(np, 'userAgent', P.userAgent);
      if (P.appVersion !== undefined) define(np, 'appVersion', P.appVersion);
      if (P.platform) define(np, 'platform', P.platform);
      define(np, 'vendor', P.vendor || '');
      if (P.language) define(np, 'language', P.language);
      if (P.languages) define(np, 'languages', Object.freeze(P.languages.slice()));
      if (P.hardwareConcurrency) define(np, 'hardwareConcurrency', P.hardwareConcurrency);
      if (P.deviceMemory) define(np, 'deviceMemory', P.deviceMemory);
      if (P.maxTouchPoints !== undefined) define(np, 'maxTouchPoints', P.maxTouchPoints);
      define(np, 'webdriver', false);
      define(np, 'pdfViewerEnabled', true);
    }
  }

  /* ---- 2. client hints ---- */
  if (O.clientHints !== false) {
    const np = (typeof Navigator !== 'undefined') ? Navigator.prototype : null;
    if (np) {
      if (P.brands && P.brands.length) {
        const uad = {
          brands: P.brands.map(function (b) { return { brand: b.brand, version: b.version }; }),
          mobile: !!P.mobile,
          platform: P.platformLabel || 'Windows',
          platformVersion: P.platformVersion || '15.0.0',
          architecture: P.architecture || 'x86',
          bitness: P.bitness || '64',
          model: P.model || '',
          uaFullVersion: P.uaFullVersion || ''
        };
        uad.getHighEntropyValues = function () {
          return Promise.resolve({
            brands: uad.brands,
            fullVersionList: uad.brands,
            mobile: uad.mobile,
            platform: uad.platform,
            platformVersion: uad.platformVersion,
            architecture: uad.architecture,
            bitness: uad.bitness,
            model: uad.model,
            uaFullVersion: uad.uaFullVersion
          });
        };
        uad.toJSON = function () { return { brands: uad.brands, mobile: uad.mobile, platform: uad.platform }; };
        define(np, 'userAgentData', uad);
      } else {
        define(np, 'userAgentData', undefined);
      }
    }
  }

  /* ---- 3. display geometry ---- */
  if (O.screen !== false && P.screen) {
    const sp = (typeof Screen !== 'undefined') ? Screen.prototype : null;
    const sc = P.screen;
    if (sp) {
      define(sp, 'width', sc.width);
      define(sp, 'height', sc.height);
      define(sp, 'availWidth', sc.availWidth);
      define(sp, 'availHeight', sc.availHeight);
      define(sp, 'colorDepth', P.colorDepth || 24);
      define(sp, 'pixelDepth', P.colorDepth || 24);
    }
    if (P.dpr) define(window, 'devicePixelRatio', P.dpr);
    if (P.viewport) {
      define(window, 'innerWidth', P.viewport.width);
      define(window, 'innerHeight', P.viewport.height);
      define(window, 'outerWidth', P.viewport.width);
      define(window, 'outerHeight', P.viewport.height + 86);
    }
  }

  /* ---- 4. timezone ---- */
  if (O.timezone !== false && P.timezone) {
    const OrigDTF = Intl.DateTimeFormat;
    const WrappedDTF = function (locales, options) {
      const o = options ? Object.assign({}, options) : {};
      if (!o.timeZone) o.timeZone = P.timezone;
      return new OrigDTF(locales, o);
    };
    WrappedDTF.prototype = OrigDTF.prototype;
    WrappedDTF.supportedLocalesOf = OrigDTF.supportedLocalesOf;
    try { Object.defineProperty(WrappedDTF, 'name', { value: 'DateTimeFormat' }); } catch (e) {}
    Intl.DateTimeFormat = WrappedDTF;
    restores.push(function () { Intl.DateTimeFormat = OrigDTF; });

    wrap(Intl.DateTimeFormat.prototype, 'resolvedOptions', function (orig) {
      return function () {
        const r = orig.call(this);
        try { r.timeZone = P.timezone; } catch (e) {}
        return r;
      };
    });
    wrap(Date.prototype, 'getTimezoneOffset', function () {
      return function () { return P.tzOffsetMinutes; };
    });
  }

  /* ---- 5. canvas export noise ---- */
  if (O.canvas !== false && O.canvasNoise !== 0) {
    const amp = (O.canvasNoise === undefined) ? 2 : O.canvasNoise;
    const d0 = function (x, y) { return (nrand(x, y, 0) % (amp * 2 + 1)) - amp; };
    const d1 = function (x, y) { return (nrand(x, y, 1) % (amp * 2 + 1)) - amp; };
    const d2 = function (x, y) { return (nrand(x, y, 2) % (amp * 2 + 1)) - amp; };
    const d3 = function (x, y) { return (nrand(x, y, 3) % (amp * 2 + 1)) - amp; };
    const clamp = function (v) { return v < 0 ? 0 : (v > 255 ? 255 : v); };

    const C2D = (typeof CanvasRenderingContext2D !== 'undefined') ? CanvasRenderingContext2D.prototype : null;
    const HC = (typeof HTMLCanvasElement !== 'undefined') ? HTMLCanvasElement.prototype : null;
    const origGID = C2D ? C2D.getImageData : null;

    if (C2D) {
      wrap(C2D, 'getImageData', function (orig) {
        return function (x, y, w, h) {
          const img = orig.call(this, x, y, w, h);
          try {
            const d = img.data;
            for (let j = 0; j < img.height; j++) {
              for (let i = 0; i < img.width; i++) {
                const o = (j * img.width + i) * 4;
                d[o] = clamp(d[o] + d0(x + i, y + j));
                d[o + 1] = clamp(d[o + 1] + d1(x + i, y + j));
                d[o + 2] = clamp(d[o + 2] + d2(x + i, y + j));
                d[o + 3] = clamp(d[o + 3] + d3(x + i, y + j));
              }
            }
          } catch (e) {}
          return img;
        };
      });
    }

    if (HC && origGID) {
      const noiseCopy = function (src) {
        const copy = document.createElement('canvas');
        copy.width = src.width; copy.height = src.height;
        const ctx = copy.getContext('2d');
        ctx.drawImage(src, 0, 0);
        const img = origGID.call(ctx, 0, 0, copy.width, copy.height);
        const d = img.data;
        for (let j = 0; j < img.height; j++) {
          for (let i = 0; i < img.width; i++) {
            const o = (j * img.width + i) * 4;
            d[o] = clamp(d[o] + d0(i, j));
            d[o + 1] = clamp(d[o + 1] + d1(i, j));
            d[o + 2] = clamp(d[o + 2] + d2(i, j));
            d[o + 3] = clamp(d[o + 3] + d3(i, j));
          }
        }
        ctx.putImageData(img, 0, 0);
        return copy;
      };
      wrap(HC, 'toDataURL', function (orig) {
        return function () {
          try { return orig.call(noiseCopy(this), arguments[0], arguments[1]); }
          catch (e) { return orig.apply(this, arguments); }
        };
      });
      wrap(HC, 'toBlob', function (orig) {
        return function (callback, type, quality) {
          try { return orig.call(noiseCopy(this), callback, type, quality); }
          catch (e) { return orig.call(this, callback, type, quality); }
        };
      });
    }
  }

  /* ---- 6. webgl identity ---- */
  if (O.webgl !== false && P.webgl) {
    const patch = function (proto) {
      if (!proto) return;
      wrap(proto, 'getParameter', function (orig) {
        return function (pname) {
          if (pname === 0x1F00 || pname === 0x9245) return P.webgl.vendor;
          if (pname === 0x1F01 || pname === 0x9246) return P.webgl.renderer;
          return orig.call(this, pname);
        };
      });
      wrap(proto, 'getShaderPrecisionFormat', function (orig) {
        return function (type, precision) {
          const r = orig.call(this, type, precision);
          try {
            if (precision === 0x8DF0 || precision === 0x8DF1 || precision === 0x8DF2) {
              r.rangeMin = 127; r.rangeMax = 127; r.precision = 23;
            }
          } catch (e) {}
          return r;
        };
      });
    };
    if (typeof WebGLRenderingContext !== 'undefined') patch(WebGLRenderingContext.prototype);
    if (typeof WebGL2RenderingContext !== 'undefined') patch(WebGL2RenderingContext.prototype);
  }

  /* ---- 7. audio noise ---- */
  if (O.audio !== false) {
    const fnoise = function (i, c) { return ((nrand(i, c, 7) % 2001) - 1000) * 1e-9; };
    if (typeof AudioBuffer !== 'undefined') {
      wrap(AudioBuffer.prototype, 'getChannelData', function (orig) {
        return function (channel) {
          const data = orig.call(this, channel);
          try { for (let i = 0; i < data.length; i++) data[i] = data[i] + fnoise(i, channel); }
          catch (e) {}
          return data;
        };
      });
    }
    if (typeof AnalyserNode !== 'undefined') {
      wrap(AnalyserNode.prototype, 'getFloatFrequencyData', function (orig) {
        return function (arr) {
          orig.call(this, arr);
          try { for (let i = 0; i < arr.length; i++) arr[i] = arr[i] + fnoise(i, 11) * 1e3; } catch (e) {}
        };
      });
      wrap(AnalyserNode.prototype, 'getByteFrequencyData', function (orig) {
        return function (arr) {
          orig.call(this, arr);
          try { for (let i = 0; i < arr.length; i++) arr[i] = (arr[i] + (nrand(i, 13, 9) % 3) - 1) & 0xFF; } catch (e) {}
        };
      });
    }
  }

  /* ---- 8. font stack ---- */
  if (O.fonts !== false && P.fonts && P.fonts.length) {
    const allowed = P.fonts.map(function (f) { return String(f).toLowerCase(); });
    const fallback = P.fontFallback || 'sans-serif';
    const famOf = function (font) {
      const m = /(\d*\.?\d+(?:px|pt|pc|in|cm|mm|em|rem|%|ex|ch|vh|vw|vmin|vmax))(?:\s*\/\s*[\d.]+)?\s+(.+)$/i.exec(font || '');
      return m ? m[2].split(',')[0].replace(/["']/g, '').trim() : '';
    };
    const ok = function (fam) { return allowed.indexOf(String(fam).toLowerCase()) >= 0; };
    const C2D = (typeof CanvasRenderingContext2D !== 'undefined') ? CanvasRenderingContext2D.prototype : null;
    const withFont = function (ctx, run) {
      const prev = ctx.font;
      const fam = famOf(prev);
      if (!fam || ok(fam)) return run();
      const m = /(\d*\.?\d+(?:px|pt|pc|in|cm|mm|em|rem|%|ex|ch|vh|vw|vmin|vmax))(?:\s*\/\s*[\d.]+)?\s+.+$/i.exec(prev);
      try {
        if (m) ctx.font = prev.slice(0, prev.length - m[0].length + m[1].length) + ' ' + fallback;
        else ctx.font = '12px ' + fallback;
        return run();
      } finally { try { ctx.font = prev; } catch (e) {} }
    };
    if (C2D) {
      wrap(C2D, 'measureText', function (orig) {
        return function (text) { const self = this; return withFont(self, function () { return orig.call(self, text); }); };
      });
      wrap(C2D, 'fillText', function (orig) {
        return function () { const self = this, a = arguments; return withFont(self, function () { return orig.apply(self, a); }); };
      });
      wrap(C2D, 'strokeText', function (orig) {
        return function () { const self = this, a = arguments; return withFont(self, function () { return orig.apply(self, a); }); };
      });
    }
    if (document.fonts && document.fonts.check) {
      wrap(document.fonts, 'check', function (orig) {
        return function (font, text) {
          const fam = famOf(font);
          if (fam && !ok(fam)) return false;
          return orig.call(document.fonts, font, text);
        };
      });
    }
  }

  /* ---- 9. webrtc leak surface ---- */
  if (O.webrtc !== false) {
    ['RTCPeerConnection', 'webkitRTCPeerConnection', 'mozRTCPeerConnection',
     'RTCIceCandidate', 'RTCSessionDescription', 'MediaStream'].forEach(function (k) {
      if (window[k]) define(window, k, undefined);
    });
    if (navigator.mediaDevices) {
      wrap(navigator.mediaDevices, 'getUserMedia', function () {
        return function () { return Promise.reject(new DOMException('Permission denied', 'NotAllowedError')); };
      });
      wrap(navigator.mediaDevices, 'enumerateDevices', function () {
        return function () { return Promise.resolve([]); };
      });
    }
  }

  /* ---- 10. device apis ---- */
  if (O.deviceApis !== false) {
    const np = (typeof Navigator !== 'undefined') ? Navigator.prototype : null;
    if (np) {
      wrap(np, 'getBattery', function () {
        return function () {
          return Promise.resolve({
            charging: true, chargingTime: 0, dischargingTime: Infinity, level: 1,
            onchargingchange: null, onchargingtimechange: null, ondischargingtimechange: null, onlevelchange: null,
            addEventListener: function () {}, removeEventListener: function () {}, dispatchEvent: function () { return true; }
          });
        };
      });
    }
    if (navigator.permissions && navigator.permissions.query) {
      wrap(navigator.permissions, 'query', function () {
        return function (desc) {
          const name = desc && desc.name;
          const denied = ['geolocation', 'camera', 'microphone', 'notifications', 'persistent-storage', 'push'];
          const state = denied.indexOf(name) >= 0 ? 'denied' : 'granted';
          return Promise.resolve({
            name: name, state: state, status: state, onchange: null,
            addEventListener: function () {}, removeEventListener: function () {}
          });
        };
      });
    }
  }

  const api = {
    name: P.name || 'custom',
    appliedAt: Date.now(),
    restore: function () {
      while (restores.length) { try { restores.pop()(); } catch (e) {} }
      try { delete window.__nullprintActive; } catch (e) { window.__nullprintActive = null; }
    }
  };
  window.__nullprintActive = api;
  return api;
}"""


# ------------------------------------------------------------------
# collector — runs inside the browser, returns a fingerprint snapshot
# ------------------------------------------------------------------
COLLECT_JS = r"""async () => {
  function fnv1a(t) {
    let h = 0x811c9dc5;
    for (let i = 0; i < t.length; i++) { h ^= t.charCodeAt(i); h = Math.imul(h, 0x01000193); }
    return (h >>> 0).toString(16).padStart(8, '0').toUpperCase();
  }
  function hashLong(t) {
    const r = t.split('').reverse().join('');
    return (fnv1a(t) + fnv1a(t + '|b') + fnv1a('|c' + r) + fnv1a(r + '|d')).toUpperCase();
  }

  const nav = navigator, s = screen;
  const c = document.createElement('canvas');
  c.width = 320; c.height = 90;
  const ctx = c.getContext('2d');
  ctx.fillStyle = '#101418'; ctx.fillRect(0, 0, 320, 90);
  ctx.fillStyle = '#ffb020'; ctx.font = '700 26px sans-serif';
  ctx.fillText('NULLPRINT', 16, 40);
  ctx.fillStyle = '#e9e4d9'; ctx.font = '400 13px monospace';
  ctx.fillText('ABCDabcd0123 ∑∫√ ≈ 曲线', 16, 68);
  let canvasHash = 'n/a';
  try { canvasHash = hashLong(c.toDataURL()); } catch (e) {}

  let glVendor = 'n/a', glRenderer = 'n/a';
  try {
    const gc = document.createElement('canvas');
    const gl = gc.getContext('webgl') || gc.getContext('experimental-webgl');
    if (gl) {
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      glVendor = dbg ? String(gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL)) : String(gl.getParameter(gl.VENDOR));
      glRenderer = dbg ? String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL)) : String(gl.getParameter(gl.RENDERER));
    }
  } catch (e) {}

  let audioHash = 'n/a', audioSum = 0;
  try {
    const Ctx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
    if (Ctx) {
      const actx = new Ctx(1, 5000, 44100);
      const osc = actx.createOscillator();
      osc.type = 'triangle'; osc.frequency.value = 10000;
      const comp = actx.createDynamicsCompressor();
      if (comp.threshold) {
        comp.threshold.value = -50; comp.knee.value = 40; comp.ratio.value = 12;
        comp.attack.value = 0; comp.release.value = 0.25;
      }
      osc.connect(comp); comp.connect(actx.destination); osc.start(0);
      const buf = await actx.startRendering();
      const d = buf.getChannelData(0);
      let sum = 0;
      for (let i = 0; i < d.length; i++) sum += Math.abs(d[i]);
      audioSum = sum;
      audioHash = hashLong(sum.toFixed(10));
    }
  } catch (e) {}

  const probes = ['Arial','Calibri','Cambria','Comic Sans MS','Consolas','Courier New','Georgia',
    'Impact','Lucida Console','Menlo','Monaco','Noto Sans','Palatino','Roboto','Segoe UI','Tahoma',
    'Times New Roman','Trebuchet MS','Ubuntu','Verdana','DejaVu Sans','Liberation Sans','Helvetica',
    'Helvetica Neue','Geneva','Avenir','Cantarell','Marker Felt','Ubuntu Mono','FreeSans','Baskerville'];
  const span = document.createElement('span');
  span.style.cssText = 'position:absolute;left:-9999px;font-size:72px;white-space:nowrap;';
  span.textContent = 'mmmmmmmmmmlli WwMm 0123';
  document.body ? document.body.appendChild(span) : document.documentElement.appendChild(span);
  const base = {};
  ['monospace','serif','sans-serif'].forEach(f => { span.style.fontFamily = f; base[f] = span.offsetWidth; });
  const fonts = [];
  probes.forEach(name => {
    for (const f of ['monospace','serif','sans-serif']) {
      span.style.fontFamily = "'" + name + "', " + f;
      if (span.offsetWidth !== base[f]) { fonts.push(name); break; }
    }
  });
  span.remove();

  const uad = nav.userAgentData;
  const uadText = uad
    ? (uad.platform || '?') + ' · mobile:' + (!!uad.mobile) +
      ' · ' + (uad.brands || []).map(b => b.brand + ' ' + b.version).join(' / ')
    : 'not exposed';

  let tz = 'n/a';
  try {
    const ro = Intl.DateTimeFormat().resolvedOptions();
    const off = -new Date().getTimezoneOffset();
    const sign = off >= 0 ? '+' : '-';
    const abs = Math.abs(off);
    tz = (ro.timeZone || 'unknown') + ' · UTC' + sign +
         String(Math.floor(abs / 60)).padStart(2, '0') + ':' + String(abs % 60).padStart(2, '0');
  } catch (e) {}

  return {
    userAgent: nav.userAgent, platform: nav.platform, vendor: nav.vendor || '(empty)',
    languages: (nav.languages ? Array.prototype.slice.call(nav.languages).join(', ') : '-'),
    cores: String(nav.hardwareConcurrency), memory: (nav.deviceMemory != null ? nav.deviceMemory + ' GB' : 'not exposed'),
    touch: String(nav.maxTouchPoints), webdriver: String(!!nav.webdriver), clientHints: uadText,
    screen: s.width + ' x ' + s.height,
    avail: s.availWidth + ' x ' + s.availHeight,
    colorDepth: s.colorDepth + '-bit',
    dpr: String(window.devicePixelRatio),
    viewport: window.innerWidth + ' x ' + window.innerHeight,
    glVendor: glVendor, glRenderer: glRenderer,
    canvasHash: canvasHash, audioHash: audioHash,
    audioSum: Number(audioSum).toFixed(4),
    timezone: tz,
    fonts: fonts.join(', ') + (fonts.length ? ' (+' + fonts.length + ')' : ''),
    cookies: String(!!nav.cookieEnabled),
    dnt: (nav.doNotTrack == null ? 'unset' : String(nav.doNotTrack))
  };
}"""


# ==================================================================
#  PRESETS
# ==================================================================
FONTS_WIN = ["Arial", "Calibri", "Cambria", "Comic Sans MS", "Consolas", "Courier New",
             "Franklin Gothic Medium", "Georgia", "Impact", "Lucida Console", "Malgun Gothic",
             "Segoe UI", "Tahoma", "Times New Roman", "Trebuchet MS", "Verdana"]
FONTS_MAC = ["American Typewriter", "Arial", "Avenir", "Baskerville", "Courier New", "Geneva",
             "Georgia", "Helvetica", "Helvetica Neue", "Menlo", "Monaco", "Palatino",
             "Times New Roman", "Verdana"]
FONTS_LIN = ["Cantarell", "DejaVu Sans", "DejaVu Serif", "FreeSans", "Liberation Mono",
             "Liberation Sans", "Liberation Serif", "Noto Sans", "Noto Serif", "Ubuntu", "Ubuntu Mono"]
FONTS_AND = ["Droid Sans Mono", "Noto Color Emoji", "Noto Sans", "Noto Serif", "Roboto", "sans-serif"]
FONTS_IOS = ["Arial", "Courier New", "Georgia", "Helvetica", "Helvetica Neue", "Marker Felt",
             "Times New Roman", "Verdana"]


def _base(pid: str, name: str, tag: str) -> Dict[str, Any]:
    return {
        "id": pid, "name": name, "tag": tag,
        "userAgent": "Mozilla/5.0", "appVersion": "5.0",
        "platform": "Win32", "vendor": "Google Inc.",
        "language": "en-US", "languages": ["en-US", "en"],
        "hardwareConcurrency": 8, "deviceMemory": 8, "maxTouchPoints": 0,
        "colorDepth": 24, "dpr": 1.0,
        "screen": {"width": 1920, "height": 1080, "availWidth": 1920, "availHeight": 1040},
        "viewport": {"width": 1920, "height": 969},
        "timezone": "America/New_York", "tzOffsetMinutes": 240,
        "webgl": {"vendor": "Google Inc.", "renderer": "ANGLE"},
        "brands": None, "mobile": False, "platformLabel": "Windows",
        "platformVersion": "15.0.0", "architecture": "x86", "bitness": "64", "model": "",
        "uaFullVersion": "126.0.6478.127",
        "fonts": list(FONTS_WIN), "fontFallback": "Arial", "seed": 104529,
    }


def build_presets() -> List[Dict[str, Any]]:
    presets: List[Dict[str, Any]] = []

    p = _base("chr-win", "Chrome 126 · Windows 11", "CHR")
    p.update({
        "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                     "Chrome/126.0.0.0 Safari/537.36",
        "appVersion": "5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/126.0.0.0 Safari/537.36",
        "platform": "Win32", "vendor": "Google Inc.",
        "hardwareConcurrency": 8, "deviceMemory": 8, "colorDepth": 24, "dpr": 1.0,
        "webgl": {"vendor": "Google Inc. (NVIDIA)",
                  "renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
        "brands": [{"brand": "Chromium", "version": "126"},
                   {"brand": "Google Chrome", "version": "126"},
                   {"brand": "Not-A.Brand", "version": "24"}],
        "uaFullVersion": "126.0.6478.127", "fonts": list(FONTS_WIN),
        "fontFallback": "Arial", "seed": 104529,
    })
    presets.append(p)

    p = _base("saf-mac", "Safari 17 · macOS Sonoma", "SAF")
    p.update({
        "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
                     "(KHTML, like Gecko) Version/17.5 Safari/605.1.15",
        "appVersion": "5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
                      "(KHTML, like Gecko) Version/17.5 Safari/605.1.15",
        "platform": "MacIntel", "vendor": "Apple Inc.",
        "hardwareConcurrency": 10, "deviceMemory": 8, "colorDepth": 30, "dpr": 2.0,
        "screen": {"width": 1512, "height": 982, "availWidth": 1512, "availHeight": 945},
        "viewport": {"width": 1512, "height": 823},
        "timezone": "America/Los_Angeles", "tzOffsetMinutes": 480,
        "webgl": {"vendor": "Apple Inc.", "renderer": "Apple M2 Pro"},
        "brands": None, "platformLabel": "macOS", "platformVersion": "14.5.0",
        "architecture": "arm", "uaFullVersion": "17.5",
        "fonts": list(FONTS_MAC), "fontFallback": "Helvetica", "seed": 220871,
    })
    presets.append(p)

    p = _base("chr-and", "Chrome 125 · Android 14", "AND")
    p.update({
        "userAgent": "Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 "
                     "(KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36",
        "appVersion": "5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36",
        "platform": "Linux armv8l", "vendor": "Google Inc.",
        "hardwareConcurrency": 8, "deviceMemory": 8, "maxTouchPoints": 5, "dpr": 2.625,
        "screen": {"width": 412, "height": 915, "availWidth": 412, "availHeight": 892},
        "viewport": {"width": 412, "height": 839},
        "timezone": "America/Chicago", "tzOffsetMinutes": 300,
        "webgl": {"vendor": "Qualcomm", "renderer": "Adreno (TM) 740"},
        "brands": [{"brand": "Chromium", "version": "125"},
                   {"brand": "Google Chrome", "version": "125"},
                   {"brand": "Not-A.Brand", "version": "24"}],
        "mobile": True, "platformLabel": "Android", "platformVersion": "14.0.0",
        "architecture": "arm", "model": "Pixel 8 Pro", "uaFullVersion": "125.0.6422.165",
        "fonts": list(FONTS_AND), "fontFallback": "Roboto", "seed": 338210,
    })
    presets.append(p)

    p = _base("ff-lin", "Firefox 127 · Ubuntu 22.04", "FF")
    p.update({
        "userAgent": "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
        "appVersion": "5.0 (X11; Ubuntu; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
        "platform": "Linux x86_64", "vendor": "",
        "language": "de-DE", "languages": ["de-DE", "de", "en-US", "en"],
        "hardwareConcurrency": 12, "deviceMemory": 8,
        "timezone": "Europe/Berlin", "tzOffsetMinutes": -120,
        "webgl": {"vendor": "Intel", "renderer": "Mesa Intel UHD Graphics 630 (CFL GT2)"},
        "brands": None, "platformLabel": "Linux", "platformVersion": "6.5.0",
        "architecture": "x86", "uaFullVersion": "127.0",
        "fonts": list(FONTS_LIN), "fontFallback": "Ubuntu", "seed": 471003,
    })
    presets.append(p)

    p = _base("edg-win", "Edge 126 · Windows 11", "EDG")
    p.update({
        "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                     "Chrome/126.0.0.0 Safari/537.36 Edg/126.0.2592.87",
        "appVersion": "5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/126.0.0.0 Safari/537.36 Edg/126.0.2592.87",
        "language": "en-GB", "languages": ["en-GB", "en"],
        "hardwareConcurrency": 16, "deviceMemory": 16, "dpr": 2.0,
        "screen": {"width": 2880, "height": 1800, "availWidth": 2880, "availHeight": 1746},
        "viewport": {"width": 1440, "height": 857},
        "timezone": "Europe/London", "tzOffsetMinutes": -60,
        "webgl": {"vendor": "Google Inc. (Intel)",
                  "renderer": "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"},
        "brands": [{"brand": "Chromium", "version": "126"},
                   {"brand": "Microsoft Edge", "version": "126"},
                   {"brand": "Not-A.Brand", "version": "24"}],
        "uaFullVersion": "126.0.2592.87", "fontFallback": "Segoe UI", "seed": 512994,
    })
    presets.append(p)

    p = _base("saf-ios", "Safari 17 · iPhone 15 Pro", "IOS")
    p.update({
        "userAgent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 "
                     "(KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
        "appVersion": "5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 "
                      "(KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
        "platform": "iPhone", "vendor": "Apple Inc.",
        "hardwareConcurrency": 6, "deviceMemory": 8, "maxTouchPoints": 5, "dpr": 3.0,
        "screen": {"width": 393, "height": 852, "availWidth": 393, "availHeight": 852},
        "viewport": {"width": 393, "height": 660},
        "timezone": "Asia/Tokyo", "tzOffsetMinutes": -540,
        "webgl": {"vendor": "Apple Inc.", "renderer": "Apple A17 Pro"},
        "brands": None, "mobile": True, "platformLabel": "iOS", "platformVersion": "17.5.0",
        "architecture": "arm", "model": "iPhone16,1", "uaFullVersion": "17.5",
        "fonts": list(FONTS_IOS), "fontFallback": "Helvetica", "seed": 640772,
    })
    presets.append(p)
    return presets


# ==================================================================
#  engine export
# ==================================================================
def build_engine(profile: Dict[str, Any], opts: Dict[str, Any], style: str = "plain") -> str:
    payload = (
        "const PROFILE = " + json.dumps(profile, indent=2) + ";\n\n"
        "const OPTIONS = " + json.dumps(opts, indent=2) + ";\n"
    )
    core = "(" + ENGINE_JS + ")(PROFILE, OPTIONS);"
    name = profile.get("name", "custom")
    seed = profile.get("seed", 0)

    if style == "userscript":
        lines = [
            "// ==UserScript==",
            "// @name         NULLPRINT — " + name,
            "// @namespace    nullprint.bench",
            "// @version      1.0.0",
            "// @description  Deterministic multi-fingerprint identity mask (QA / privacy research)",
            "// @match        *://*/*",
            "// @run-at       document-start",
            "// @grant        none",
            "// ==/UserScript==",
            "",
            '(function () {',
            '  "use strict";',
            "",
        ]
        lines += ["  " + l for l in payload.strip("\n").split("\n")]
        lines += ["", "  " + core, "})();"]
        return "\n".join(lines)

    if style == "puppeteer":
        return "\n".join([
            "# NULLPRINT engine — Puppeteer (Python)",
            "# Identity: " + name + "  ·  seed " + str(seed),
            "",
            "MASK_SCRIPT = r'''",
            payload.strip("\n"),
            "",
            core,
            "'''",
            "",
            "page.evaluate_on_new_document(MASK_SCRIPT)",
            "# seen = page.evaluate('navigator.userAgent')",
        ])

    if style == "playwright":
        return "\n".join([
            "# NULLPRINT engine — Playwright (Python)",
            "# Identity: " + name + "  ·  seed " + str(seed),
            "",
            "MASK_SCRIPT = r'''",
            payload.strip("\n"),
            "",
            core,
            "'''",
            "",
            "context.add_init_script(MASK_SCRIPT)",
            "# data = page.evaluate(COLLECT_JS)",
        ])

    return "\n".join([
        "// ==================================================",
        "// NULLPRINT engine — " + name,
        "// Deterministic fingerprint mask · seed " + str(seed),
        "// ==================================================",
        "",
        '(function () {',
        '  "use strict";',
        "",
    ] + ["  " + l for l in payload.strip("\n").split("\n")] + [
        "",
        "  " + core,
        "})();",
    ])


# ==================================================================
#  storage
# ==================================================================
def load_profiles() -> List[Dict[str, Any]]:
    os.makedirs(APP_DIR, exist_ok=True)
    if os.path.exists(STORE):
        try:
            with open(STORE, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, list) and data:
                return data
        except Exception:
            pass
    return build_presets()


def save_profiles(profiles: List[Dict[str, Any]]) -> None:
    os.makedirs(APP_DIR, exist_ok=True)
    with open(STORE, "w", encoding="utf-8") as fh:
        json.dump(profiles, fh, indent=2, ensure_ascii=False)


# ==================================================================
#  Playwright bridge (optional dependency)
# ==================================================================
def _require_playwright():
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
        return True
    except Exception:
        return False


def run_capture(mask_script: Optional[str], headless: bool = True) -> Dict[str, Any]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=headless)
        context = browser.new_context()
        if mask_script:
            context.add_init_script(mask_script)
        page = context.new_page()
        page.goto("about:blank")
        data = page.evaluate("() => (" + COLLECT_JS + ")()")
        browser.close()
    return data


def launch_masked_browser(profile: Dict[str, Any], opts: Dict[str, Any]) -> None:
    from playwright.sync_api import sync_playwright

    mask = build_engine(profile, opts, "plain")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=False)
        context = browser.new_context()
        context.add_init_script(mask)
        page = context.new_page()
        page.goto("about:blank")
        data = page.evaluate("() => (" + COLLECT_JS + ")()")
        page.set_content(report_html(profile, data))
        while browser.is_connected():
            time.sleep(0.6)


def report_html(profile: Dict[str, Any], data: Dict[str, Any]) -> str:
    rows = "".join(
        "<tr><td>{}</td><td>{}</td></tr>".format(k, str(v).replace("<", "&lt;"))
        for k, v in data.items() if k != "fonts"
    )
    return """<!DOCTYPE html><html><head><meta charset="utf-8">
<style>
body{background:#0b0d10;color:#e9e4d9;font-family:Consolas,monospace;margin:0;padding:42px;}
h1{font-size:26px;letter-spacing:.22em;color:#ffb020;margin:0 0 6px;}
.sub{color:#5c646e;letter-spacing:.22em;font-size:11px;text-transform:uppercase;margin-bottom:28px;}
.hash{font-size:22px;color:#ffb020;letter-spacing:.14em;margin:18px 0 26px;}
table{border-collapse:collapse;width:100%;font-size:12px;}
td{border-bottom:1px solid #1a222b;padding:9px 12px;}
td:first-child{color:#8d8779;width:220px;letter-spacing:.12em;text-transform:uppercase;font-size:10px;}
.tag{display:inline-block;border:1px solid #ffb020;color:#ffb020;padding:5px 12px;font-size:10px;letter-spacing:.22em;}
</style></head><body>
<div class="tag">MASK ACTIVE</div>
<h1>NULLPRINT</h1>
<div class="sub">Identity &nbsp;·&nbsp; __NAME__ &nbsp;·&nbsp; seed __SEED__</div>
<div class="hash">__HASH__</div>
<table>__ROWS__</table>
</body></html>""".replace("__NAME__", str(profile.get("name", "custom"))) \
        .replace("__SEED__", str(profile.get("seed", 0))) \
        .replace("__HASH__", hash_long(json.dumps(data, sort_keys=True))) \
        .replace("__ROWS__", rows)


# ==================================================================
#  ledger computation (host vs. masked declaration)
# ==================================================================
def flatten(d: Dict[str, Any], prefix: str = "") -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(flatten(v, key + "."))
        else:
            out[key] = v
    return out


def unflatten(d: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in d.items():
        parts = k.split(".")
        node = out
        for p in parts[:-1]:
            node = node.setdefault(p, {})
        node[parts[-1]] = v
    return out


def host_snapshot(root: tk.Tk) -> Dict[str, str]:
    sw = root.winfo_screenwidth()
    sh = root.winfo_screenheight()
    return {
        "ua": "browser-dependent (raw UA shown after live capture)",
        "platform": sys.platform,
        "vendor": "(runtime dependent)",
        "languages": ",".join(getattr(sys, "locale", None) and [sys.locale] or ["en"]),
        "cores": str(os.cpu_count() or 0),
        "memory": "not exposed by Python",
        "touch": "browser-dependent",
        "webdriver": "browser-dependent",
        "clientHints": "browser-dependent",
        "screen": f"{sw} x {sh}",
        "avail": f"{sw} x {sh - 40}",
        "colorDepth": "24-bit (windowed)",
        "dpr": "1.0",
        "viewport": f"{sw} x {sh - 120}",
        "glVendor": "in-browser only",
        "glRenderer": "in-browser only",
        "canvasHash": "in-browser only",
        "audioHash": "in-browser only",
        "timezone": time.strftime("%Z", time.localtime()) or "UTC",
        "fonts": "not enumerated",
        "cookies": "browser-dependent",
        "dnt": "unset",
    }


LEDGER_SPEC = [
    ("NAVIGATOR", "User-Agent", "ua", "navigator", "userAgent"),
    ("NAVIGATOR", "Platform", "platform", "navigator", "platform"),
    ("NAVIGATOR", "Vendor", "vendor", "navigator", "vendor"),
    ("NAVIGATOR", "Languages", "languages", "navigator", "languages"),
    ("NAVIGATOR", "CPU threads", "cores", "navigator", "hardwareConcurrency"),
    ("NAVIGATOR", "Device memory", "memory", "navigator", "deviceMemory"),
    ("NAVIGATOR", "Touch points", "touch", "navigator", "maxTouchPoints"),
    ("NAVIGATOR", "Webdriver flag", "webdriver", "navigator", "webdriver"),
    ("NAVIGATOR", "Client hints", "clientHints", "clientHints", "uaFullVersion"),
    ("DISPLAY", "Screen", "screen", "screen", "screen"),
    ("DISPLAY", "Available area", "avail", "screen", "screen"),
    ("DISPLAY", "Color depth", "colorDepth", "screen", "colorDepth"),
    ("DISPLAY", "Pixel ratio", "dpr", "screen", "dpr"),
    ("DISPLAY", "Viewport", "viewport", "screen", "viewport"),
    ("GRAPHICS", "GL vendor", "glVendor", "webgl", "webgl.vendor"),
    ("GRAPHICS", "GL renderer", "glRenderer", "webgl", "webgl.renderer"),
    ("HASHES", "Canvas specimen", "canvasHash", "canvas", "canvasHash"),
    ("HASHES", "Audio fingerprint", "audioHash", "audio", "audioHash"),
    ("ENVIRONMENT", "Timezone", "timezone", "timezone", "timezone"),
    ("ENVIRONMENT", "Font stack", "fonts", "fonts", "fonts"),
    ("ENVIRONMENT", "Cookies enabled", "cookies", "navigator", "cookies"),
    ("ENVIRONMENT", "Do not track", "dnt", "navigator", "dnt"),
]


# ==================================================================
#  GUI
# ==================================================================
class NullprintApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        root.title("NULLPRINT — Multi-Fingerprint Bench")
        root.geometry("1360x880")
        root.minsize(1100, 720)
        root.configure(bg=BG)

        self.profiles: List[Dict[str, Any]] = load_profiles()
        self.active_id: str = self.profiles[0]["id"]
        self.opts: Dict[str, Any] = dict(DEFAULT_OPTS)
        self.applied: bool = False
        self.captured: Optional[Dict[str, Any]] = None
        self.captured_masked: Optional[Dict[str, Any]] = None
        self.busy: bool = False

        self._style()
        self._build()
        self.refresh_all()

    # ---------- styling ----------
    def _style(self) -> None:
        s = ttk.Style(self.root)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=TEXT, fieldbackground=PANEL, bordercolor=LINE)
        s.configure("TFrame", background=BG)
        s.configure("Panel.TFrame", background=PANEL)
        s.configure("TLabel", background=BG, foreground=TEXT, font=MONO_S)
        s.configure("Head.TLabel", background=BG, foreground=ACCENT, font=HEAD)
        s.configure("Dim.TLabel", background=BG, foreground=DIM, font=MONO_S)
        s.configure("TButton", background=PANEL_2, foreground=TEXT, font=HEAD,
                     borderwidth=1, focusthickness=1, padding=(14, 9))
        s.map("TButton",
              background=[("active", "#222b34")],
              foreground=[("active", ACCENT)])
        s.configure("Accent.TButton", background=ACCENT, foreground="#141007", font=HEAD, padding=(16, 9))
        s.map("Accent.TButton", background=[("active", "#ffc44d")], foreground=[("active", "#141007")])
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT,
                     borderwidth=0, font=MONO_S, rowheight=26)
        s.configure("Treeview.Heading", background=PANEL_2, foreground=DIM, font=HEAD, relief="flat")
        s.map("Treeview", background=[("selected", ACCENT_SF)], foreground=[("selected", ACCENT)])
        s.configure("TCheckbutton", background=PANEL, foreground=TEXT, font=MONO_S)
        s.map("TCheckbutton", background=[("active", PANEL)], foreground=[("active", ACCENT)])
        s.configure("TEntry", insertcolor=TEXT)
        s.configure("TCombobox", arrowcolor=ACCENT)

    # ---------- layout ----------
    def _build(self) -> None:
        # top bar
        top = tk.Frame(self.root, bg=BG, height=72, highlightbackground=LINE, highlightthickness=1)
        top.pack(fill="x")
        brand = tk.Frame(top, bg=BG)
        brand.pack(side="left", padx=22, pady=12)
        mark = tk.Frame(brand, bg=BG, width=34, height=34, highlightbackground=ACCENT, highlightthickness=1)
        mark.pack(side="left", padx=(0, 12))
        for i, w in enumerate((18, 11, 6)):
            tk.Frame(mark, bg=ACCENT, height=2, width=w).place(x=6, y=8 + i * 7)
        tk.Label(brand, text="NULLPRINT", font=("Segoe UI", 13, "bold"), bg=BG,
                 fg=TEXT).pack(anchor="w")
        tk.Label(brand, text="MULTI-FINGERPRINT BENCH · PYTHON", font=MONO_S, bg=BG,
                 fg=DIM).pack(anchor="w")

        self.readout = tk.Label(top, text="ENGINE READY", font=MONO_S, bg=BG, fg=MUTED)
        self.readout.pack(side="left", padx=30)

        tk.Button(top, text="RANDOMIZE", font=HEAD, bg=PANEL_2, fg=TEXT, bd=0,
                  activebackground="#222b34", activeforeground=ACCENT, padx=16, pady=9,
                  command=self.randomize).pack(side="right", padx=(6, 12), pady=16)
        tk.Button(top, text="EXPORT ENGINE", font=HEAD, bg=ACCENT, fg="#141007", bd=0,
                  activebackground="#ffc44d", activeforeground="#141007", padx=16, pady=9,
                  command=self.focus_export).pack(side="right", padx=6, pady=16)

        # body grid
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        # rail
        rail = tk.Frame(body, bg=BG_ALT, highlightbackground=LINE, highlightthickness=1)
        rail.grid(row=0, column=0, sticky="nsw")
        tk.Label(rail, text="PROFILE RACK", font=HEAD, bg=BG_ALT, fg=ACCENT).pack(anchor="w", padx=18, pady=(18, 10))
        self.pf_list = tk.Listbox(rail, bg=BG_ALT, fg=TEXT, font=MONO, bd=0, highlightthickness=0,
                                  selectbackground=ACCENT_SF, selectforeground=ACCENT,
                                  activestyle="none", width=34, exportselection=False)
        self.pf_list.pack(fill="both", expand=True, padx=14)
        self.pf_list.bind("<<ListboxSelect>>", self.on_select_profile)
        btns = tk.Frame(rail, bg=BG_ALT)
        btns.pack(fill="x", padx=14, pady=16)
        for label, cmd in (
            ("+ NEW IDENTITY", self.new_profile),
            ("EDIT SELECTED", self.edit_profile),
            ("NEW NOISE SEED", self.new_seed),
            ("DUPLICATE", self.duplicate_profile),
            ("DELETE", self.delete_profile),
        ):
            tk.Button(btns, text=label, font=HEAD, bg=PANEL_2, fg=TEXT, bd=0,
                      activebackground="#222b34", activeforeground=ACCENT, pady=8,
                      command=cmd).pack(fill="x", pady=4)

        # main canvas with scroll
        wrap = tk.Frame(body, bg=BG)
        wrap.grid(row=0, column=1, sticky="nsew")
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=1)
        canvas = tk.Canvas(wrap, bg=BG, bd=0, highlightthickness=0)
        vbar = ttk.Scrollbar(wrap, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vbar.set)
        canvas.grid(row=0, column=0, sticky="nsew")
        vbar.grid(row=0, column=1, sticky="ns")
        self.main = tk.Frame(canvas, bg=BG)
        self.main_window = canvas.create_window((0, 0), window=self.main, anchor="nw")
        self.main.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(self.main_window, width=e.width))
        self._canvas = canvas

        self._section(self.main, "01", "IDENTITY READOUT")
        self.identity = tk.Frame(self.main, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        self.identity.pack(fill="x", padx=2, pady=(0, 22))

        self._section(self.main, "02", "MASK MODULES")
        modwrap = tk.Frame(self.main, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        modwrap.pack(fill="x", padx=2, pady=(0, 22))
        self.mod_vars: Dict[str, tk.BooleanVar] = {}
        grid = tk.Frame(modwrap, bg=PANEL)
        grid.pack(fill="x", padx=16, pady=16)
        for i, (key, label, desc) in enumerate(MODULES):
            cell = tk.Frame(grid, bg="#1b242d", highlightbackground=LINE_SOFT, highlightthickness=1)
            cell.grid(row=i // 3, column=i % 3, sticky="ew", padx=4, pady=4)
            grid.columnconfigure(i % 3, weight=1)
            var = tk.BooleanVar(value=self.opts.get(key, True))
            self.mod_vars[key] = var
            cb = ttk.Checkbutton(cell, text=" " + label, variable=var,
                                 command=lambda k=key: self.toggle_module(k))
            cb.pack(anchor="w", padx=12, pady=(10, 0))
            tk.Label(cell, text=desc, font=MONO_S, bg="#1b242d", fg=DIM).pack(anchor="w", padx=12, pady=(2, 10))

        nrow = tk.Frame(modwrap, bg=PANEL)
        nrow.pack(fill="x", padx=16, pady=(0, 16))
        tk.Label(nrow, text="CANVAS NOISE AMPLITUDE", font=HEAD, bg=PANEL, fg=DIM).pack(side="left")
        self.noise_var = tk.IntVar(value=int(self.opts.get("canvasNoise", 2)))
        tk.Scale(nrow, from_=0, to=3, orient="horizontal", variable=self.noise_var, showvalue=True,
                 bg=PANEL, fg=TEXT, troughcolor="#242e38", highlightthickness=0, bd=0,
                 activebackground=ACCENT, length=220, font=MONO_S,
                 command=lambda _v: self.set_noise()).pack(side="left", padx=16)
        tk.Label(nrow, text="DETERMINISTIC PER SEED — HASH STABLE ACROSS SESSIONS",
                 font=MONO_S, bg=PANEL, fg=DIM).pack(side="right")

        self._section(self.main, "03", "COMPARISON LEDGER")
        led = tk.Frame(self.main, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        led.pack(fill="both", padx=2, pady=(0, 22))
        cols = ("param", "raw", "mask", "delta")
        self.tree = ttk.Treeview(led, columns=cols, show="headings", height=14)
        self.tree.heading("param", text="PARAMETER")
        self.tree.heading("raw", text="HOST / RAW")
        self.tree.heading("mask", text="AS SEEN BY SITES")
        self.tree.heading("delta", text="DELTA")
        self.tree.column("param", width=170, anchor="w")
        self.tree.column("raw", width=340, anchor="w")
        self.tree.column("mask", width=340, anchor="w")
        self.tree.column("delta", width=110, anchor="w")
        self.tree.tag_configure("group", background="#1b242d", foreground=ACCENT)
        self.tree.tag_configure("changed", background="#241c0c")
        self.tree.pack(fill="both", expand=True, padx=1, pady=1)

        cap = tk.Frame(led, bg=PANEL)
        cap.pack(fill="x", padx=12, pady=12)
        tk.Button(cap, text="CAPTURE LIVE (PLAYWRIGHT)", font=HEAD, bg=PANEL_2, fg=TEXT, bd=0,
                  activebackground="#222b34", activeforeground=ACCENT, padx=14, pady=8,
                  command=self.capture_live).pack(side="left")
        tk.Button(cap, text="LAUNCH MASKED BROWSER", font=HEAD, bg=ACCENT, fg="#141007", bd=0,
                  activebackground="#ffc44d", activeforeground="#141007", padx=14, pady=8,
                  command=self.launch_browser).pack(side="left", padx=10)
        tk.Label(cap, text="RAW VS MASKED · LIVE CAPTURE OPENS A REAL CHROMIUM SESSION",
                 font=MONO_S, bg=PANEL, fg=DIM).pack(side="right")

        self._section(self.main, "04", "ENGINE EXPORT")
        ex = tk.Frame(self.main, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        ex.pack(fill="both", padx=2, pady=(0, 26))
        head = tk.Frame(ex, bg=PANEL)
        head.pack(fill="x", padx=16, pady=(16, 10))
        tk.Label(head, text="EXPORT STYLE", font=HEAD, bg=PANEL, fg=DIM).pack(side="left")
        self.fmt = tk.StringVar(value="plain")
        for value, label in (("plain", "PLAIN JS"), ("userscript", "USERSCRIPT"),
                             ("puppeteer", "PUPPETEER PY"), ("playwright", "PLAYWRIGHT PY")):
            tk.Radiobutton(head, text=label, variable=self.fmt, value=value, font=HEAD,
                           bg=PANEL, fg=TEXT, selectcolor="#242e38", activebackground=PANEL,
                           activeforeground=ACCENT,
                           command=self.render_export).pack(side="left", padx=10)
        self.code = tk.Text(ex, height=20, bg="#090c0f", fg="#c8d3c0", font=MONO,
                            insertbackground=TEXT, bd=0, highlightthickness=1,
                            highlightbackground=LINE, wrap="none", undo=True)
        self.code.pack(fill="both", expand=True, padx=16, pady=(0, 12))
        ebtns = tk.Frame(ex, bg=PANEL)
        ebtns.pack(fill="x", padx=16, pady=(0, 16))
        tk.Button(ebtns, text="COPY TO CLIPBOARD", font=HEAD, bg=ACCENT, fg="#141007", bd=0,
                  activebackground="#ffc44d", activeforeground="#141007", padx=14, pady=8,
                  command=self.copy_engine).pack(side="left")
        tk.Button(ebtns, text="SAVE .JS", font=HEAD, bg=PANEL_2, fg=TEXT, bd=0,
                  activebackground="#222b34", activeforeground=ACCENT, padx=14, pady=8,
                  command=self.save_engine).pack(side="left", padx=10)
        tk.Button(ebtns, text="REGENERATE", font=HEAD, bg=PANEL_2, fg=TEXT, bd=0,
                  activebackground="#222b34", activeforeground=ACCENT, padx=14, pady=8,
                  command=self.render_export).pack(side="left")

        foot = tk.Frame(self.main, bg=BG)
        foot.pack(fill="x", pady=(0, 18))
        tk.Label(foot, text="NULLPRINT BENCH · FINGERPRINT MASKING FOR PRIVACY RESEARCH, QA & CROSS-ENVIRONMENT TESTING",
                 font=MONO_S, bg=BG, fg=DIM).pack(side="left")
        tk.Label(foot, text="USE ONLY ON SYSTEMS YOU ARE AUTHORISED TO TEST",
                 font=MONO_S, bg=BG, fg=ACCENT).pack(side="right")

        # status toast
        self.status = tk.Label(self.root, text="", font=HEAD, bg=PANEL_2, fg=ACCENT,
                               highlightbackground=ACCENT, highlightthickness=1, padx=18, pady=9)
        self.status.place(relx=1.0, rely=1.0, anchor="se", x=-18, y=-18)

    def _section(self, parent: tk.Frame, idx: str, title: str) -> None:
        row = tk.Frame(parent, bg=BG)
        row.pack(fill="x", pady=(22, 10), padx=2)
        tk.Label(row, text=idx, font=HEAD, bg=BG, fg=ACCENT).pack(side="left", padx=(0, 12))
        tk.Label(row, text=title, font=HEAD, bg=BG, fg=TEXT).pack(side="left")
        tk.Frame(row, bg=LINE, height=1).pack(side="left", fill="x", expand=True, padx=14)

    # ---------- helpers ----------
    def active(self) -> Dict[str, Any]:
        for p in self.profiles:
            if p["id"] == self.active_id:
                return p
        return self.profiles[0]

    def toast(self, msg: str, ms: int = 2600) -> None:
        self.status.configure(text=msg.upper())
        self.status.after(ms, lambda: self.status.configure(text=""))

    # ---------- render ----------
    def refresh_all(self) -> None:
        self.render_profiles()
        self.render_identity()
        self.render_ledger()
        self.render_export()

    def render_profiles(self) -> None:
        self.pf_list.delete(0, "end")
        for p in self.profiles:
            self.pf_list.insert(
                "end",
                f"  {p['name']}\n"
                f"  {p['platform']}  ·  {p['screen']['width']}x{p['screen']['height']}  ·  "
                f"{p['hardwareConcurrency']}T  ·  seed {p['seed']}",
            )
        for i, p in enumerate(self.profiles):
            if p["id"] == self.active_id:
                self.pf_list.selection_clear(0, "end")
                self.pf_list.selection_set(i * 2, i * 2 + 1)
                self.pf_list.see(i * 2)

    def render_identity(self) -> None:
        for w in self.identity.winfo_children():
            w.destroy()
        p = self.active()
        left = tk.Frame(self.identity, bg=PANEL)
        left.pack(side="left", fill="both", expand=True, padx=22, pady=22)
        tk.Label(left, text="SELECTED IDENTITY", font=MONO_S, bg=PANEL, fg=DIM).pack(anchor="w")
        tk.Label(left, text=p["name"], font=DISPLAY_L, bg=PANEL, fg=TEXT).pack(anchor="w", pady=(4, 10))

        chips = tk.Frame(left, bg=PANEL)
        chips.pack(anchor="w")
        items = [
            ("UA", p.get("tag", "CUS")),
            ("OS", p.get("platformLabel", p["platform"])),
            ("THREADS", p["hardwareConcurrency"]),
            ("MEM", f"{p['deviceMemory']}GB"),
            ("SCREEN", f"{p['screen']['width']}x{p['screen']['height']}@{p['dpr']}"),
            ("TZ", p["timezone"]),
            ("SEED", str(p["seed"]).zfill(7)),
        ]
        for label, val in items:
            chip = tk.Frame(chips, bg="#1b242d", highlightbackground=LINE, highlightthickness=1)
            chip.pack(side="left", padx=(0, 6), pady=4)
            tk.Label(chip, text=f" {label} ", font=MONO_S, bg="#1b242d", fg=DIM).pack(side="left")
            tk.Label(chip, text=str(val) + " ", font=MONO_S, bg="#1b242d", fg=TEXT).pack(side="left")

        acts = tk.Frame(left, bg=PANEL)
        acts.pack(anchor="w", pady=(18, 0))
        btn = tk.Button(acts, text="RELEASE MASK" if self.applied else "APPLY MASK",
                        font=HEAD, bd=0, padx=18, pady=9,
                        bg=("#222b34" if self.applied else ACCENT),
                        fg=(ACCENT if self.applied else "#141007"),
                        activebackground="#222b34", activeforeground=ACCENT,
                        command=self.toggle_mask)
        btn.pack(side="left")
        tk.Button(acts, text="EDIT PROFILE", font=HEAD, bg=PANEL_2, fg=TEXT, bd=0, padx=16, pady=9,
                  activebackground="#222b34", activeforeground=ACCENT,
                  command=self.edit_profile).pack(side="left", padx=8)

        right = tk.Frame(self.identity, bg=PANEL)
        right.pack(side="right", fill="y", padx=22, pady=22)
        tk.Label(right, text="COMPOSITE IDENTITY HASH", font=MONO_S, bg=PANEL, fg=DIM).pack(anchor="e")
        digest = hash_long(json.dumps(p, sort_keys=True))
        tk.Label(right, text=digest, font=("Consolas", 15, "bold"), bg=PANEL, fg=ACCENT).pack(anchor="e", pady=(6, 12))

        pill_bg = "#1d2b20" if self.applied else "#2b1a17"
        pill_fg = OK if self.applied else BAD
        pill = tk.Frame(right, bg=pill_bg, highlightbackground=pill_fg, highlightthickness=1)
        pill.pack(anchor="e")
        tk.Label(pill, text="  MASK ACTIVE · STABLE" if self.applied else "  MASK IDLE · EXPOSED",
                 font=HEAD, bg=pill_bg, fg=pill_fg).pack(padx=10, pady=6)

        changed = self._changed_count()
        meter = tk.Frame(right, bg=PANEL)
        meter.pack(anchor="e", pady=(14, 0))
        tk.Canvas(meter, width=240, height=6, bg="#1c242c", bd=0, highlightthickness=0).pack(anchor="e")
        bar = tk.Canvas(meter, width=240, height=6, bg=PANEL, bd=0, highlightthickness=0)
        bar.place(in_=meter, relx=0, rely=0)
        bar.create_rectangle(0, 0, int(240 * changed / 22), 6, fill=ACCENT, width=0)
        tk.Label(meter, text=f"{changed} / 22 FIELDS ALTERED", font=MONO_S, bg=PANEL, fg=DIM).pack(anchor="e", pady=(8, 0))

        self.readout.configure(
            text=f"PROFILES {len(self.profiles)}   ·   SEED {str(p['seed']).zfill(7)}   ·   "
                 f"MASK {'ACTIVE' if self.applied else 'IDLE'}"
        )

    def _changed_count(self) -> int:
        if not self.applied:
            return 0
        return sum(1 for _, _, _, mod, _ in LEDGER_SPEC if self.opts.get(mod, True))

    def render_ledger(self) -> None:
        self.tree.delete(*self.tree.get_children())
        host = self.captured or host_snapshot(self.root)
        p = self.active()
        flat = flatten(p)
        last = ""
        for group, label, host_key, module, prof_key in LEDGER_SPEC:
            if group != last:
                last = group
                self.tree.insert("", "end", values=(group, "", "", ""), tags=("group",))
            raw = str(host.get(host_key, "—"))
            if module == "canvas" and not self.captured:
                masked = f"deterministic noise · amp {self.opts.get('canvasNoise', 0)}"
            elif module == "audio" and not self.captured:
                masked = "±1e-9 channel noise (deterministic)"
            elif prof_key == "languages":
                masked = ", ".join(p.get("languages", []))
            elif prof_key == "screen":
                masked = (f"{p['screen']['width']} x {p['screen']['height']}"
                          f"  ·  avail {p['screen']['availWidth']} x {p['screen']['availHeight']}")
            elif prof_key == "viewport":
                masked = f"{p['viewport']['width']} x {p['viewport']['height']}"
            elif prof_key == "fonts":
                masked = f"{len(p['fonts'])} families · " + ", ".join(p['fonts'][:5]) + " ..."
            elif prof_key == "colorDepth":
                masked = f"{p['colorDepth']}-bit"
            elif prof_key == "timezone":
                masked = f"{p['timezone']} · offset {p['tzOffsetMinutes']} min"
            elif prof_key == "uaFullVersion":
                brands = p.get("brands")
                masked = (f"platform {p.get('platformLabel')} · v{p.get('uaFullVersion')} · "
                          + (" / ".join(f"{b['brand']} {b['version']}" for b in brands)
                             if brands else "client hints hidden"))
            else:
                val = flat.get(prof_key, "—")
                masked = str(val)
                if prof_key == "deviceMemory":
                    masked = f"{val} GB"
                if prof_key in ("cookies", "dnt", "webdriver"):
                    masked = {"cookies": "True", "dnt": "unset", "webdriver": "False"}[prof_key]

            if not self.opts.get(module, True):
                masked = raw + "  (module off)"
            changed = "Δ SPOOFED" if (self.applied and self.opts.get(module, True)) else "·"
            tag = "changed" if changed.startswith("Δ") else ""
            self.tree.insert("", "end", values=(label, raw, masked, changed), tags=(tag,))
        self.tree.tag_configure("changed", background="#241c0c")

    def render_export(self) -> None:
        style = self.fmt.get() if hasattr(self, "fmt") else "plain"
        code = build_engine(self.active(), self.opts, style)
        self.code.delete("1.0", "end")
        self.code.insert("1.0", code)

    # ---------- actions ----------
    def on_select_profile(self, _event=None) -> None:
        sel = self.pf_list.curselection()
        if not sel:
            return
        idx = sel[0] // 2
        if idx >= len(self.profiles):
            return
        self.active_id = self.profiles[idx]["id"]
        self.applied = False
        self.captured = self.captured_masked = None
        save_profiles(self.profiles)
        self.refresh_all()

    def toggle_module(self, key: str) -> None:
        self.opts[key] = bool(self.mod_vars[key].get())
        if self.applied:
            self.toast(f"module {key} updated — mask refreshed")
        self.render_ledger()
        self.render_export()

    def set_noise(self) -> None:
        self.opts["canvasNoise"] = int(self.noise_var.get())
        self.render_ledger()
        self.render_export()

    def toggle_mask(self) -> None:
        self.applied = not self.applied
        self.render_identity()
        self.render_ledger()
        self.toast("mask active — " + self.active()["name"] if self.applied else "mask released — raw surface")

    def new_profile(self) -> None:
        presets = build_presets()
        p = json.loads(json.dumps(presets[0]))
        p["id"] = short_id()
        p["name"] = f"Custom identity {len(self.profiles) + 1}"
        p["tag"] = "CUS"
        p["seed"] = random.randint(100000, 999999)
        self.profiles.append(p)
        self.active_id = p["id"]
        save_profiles(self.profiles)
        self.refresh_all()
        self.edit_profile()

    def duplicate_profile(self) -> None:
        src = json.loads(json.dumps(self.active()))
        src["id"] = short_id()
        src["name"] = src["name"] + " copy"
        src["tag"] = "CUS"
        src["seed"] = random.randint(100000, 999999)
        self.profiles.append(src)
        self.active_id = src["id"]
        save_profiles(self.profiles)
        self.refresh_all()
        self.toast("profile duplicated")

    def delete_profile(self) -> None:
        if len(self.profiles) <= 1:
            self.toast("keep at least one profile")
            return
        self.profiles = [p for p in self.profiles if p["id"] != self.active_id]
        self.active_id = self.profiles[0]["id"]
        save_profiles(self.profiles)
        self.refresh_all()
        self.toast("profile deleted")

    def new_seed(self) -> None:
        self.active()["seed"] = random.randint(100000, 999999)
        save_profiles(self.profiles)
        self.refresh_all()
        self.toast(f"noise seed → {str(self.active()['seed']).zfill(7)}")

    def randomize(self) -> None:
        screens = [(1920, 1080, 1.0), (1536, 864, 1.25), (2560, 1440, 1.0), (1512, 982, 2.0),
                   (1728, 1117, 2.0), (1366, 768, 1.0), (2880, 1800, 2.0), (1440, 900, 1.0),
                   (1280, 800, 2.0), (3840, 2160, 1.5)]
        tzs = [("America/New_York", 240), ("Europe/Berlin", -120), ("Asia/Tokyo", -540),
               ("America/Los_Angeles", 480), ("Europe/London", -60), ("Asia/Kolkata", -330),
               ("Australia/Sydney", -600), ("America/Chicago", 300)]
        p = self.active()
        w, h, dpr = random.choice(screens)
        p["screen"] = {"width": w, "height": h, "availWidth": w, "availHeight": h - 40}
        p["viewport"] = {"width": w, "height": h - 110}
        p["dpr"] = dpr
        p["hardwareConcurrency"] = random.choice([4, 6, 8, 10, 12, 16])
        p["deviceMemory"] = random.choice([4, 8, 16, 32])
        p["timezone"], p["tzOffsetMinutes"] = random.choice(tzs)
        p["seed"] = random.randint(100000, 999999)
        save_profiles(self.profiles)
        self.refresh_all()
        self.toast(f"identity randomized — seed {str(p['seed']).zfill(7)}")

    def focus_export(self) -> None:
        self._canvas.yview_moveto(1.0)
        self.code.focus_set()
        self.render_export()
        self.toast("engine regenerated")

    def copy_engine(self) -> None:
        code = self.code.get("1.0", "end-1c")
        self.root.clipboard_clear()
        self.root.clipboard_append(code)
        self.toast("engine copied to clipboard")

    def save_engine(self) -> None:
        path = filedialog.asksaveasfilename(
            defaultextension=".js",
            initialfile=f"nullprint-engine-{self.active()['id']}.js",
            filetypes=[("JavaScript", "*.js"), ("Python", "*.py"), ("All files", "*.*")],
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(self.code.get("1.0", "end-1c"))
        self.toast("engine saved")

    # ---------- live capture ----------
    def capture_live(self) -> None:
        if self.busy:
            return
        if not _require_playwright():
            messagebox.showinfo(
                "Playwright required",
                "Live capture needs Playwright.\n\n"
                "    pip install playwright\n"
                "    playwright install chromium",
            )
            return
        self.busy = True
        self.toast("capturing raw + masked environment …")

        def work() -> None:
            try:
                raw = run_capture(None, headless=True)
                masked = run_capture(build_engine(self.active(), self.opts, "plain"), headless=True)
                self.root.after(0, lambda: self._capture_done(raw, masked))
            except Exception as exc:  # pragma: no cover
                self.root.after(0, lambda: self._capture_fail(exc))

        threading.Thread(target=work, daemon=True).start()

    def _capture_done(self, raw: Dict[str, Any], masked: Dict[str, Any]) -> None:
        self.busy = False
        self.captured, self.captured_masked = raw, masked
        self.render_ledger()
        self.toast("live capture complete — ledger refreshed")

    def _capture_fail(self, exc: Exception) -> None:
        self.busy = False
        messagebox.showerror("Capture failed", str(exc))

    def launch_browser(self) -> None:
        if self.busy:
            return
        if not _require_playwright():
            messagebox.showinfo(
                "Playwright required",
                "Launching a masked browser needs Playwright.\n\n"
                "    pip install playwright\n"
                "    playwright install chromium",
            )
            return
        self.busy = True
        profile = json.loads(json.dumps(self.active()))
        opts = dict(self.opts)
        self.toast("launching masked chromium …")

        def work() -> None:
            try:
                launch_masked_browser(profile, opts)
            except Exception as exc:  # pragma: no cover
                self.root.after(0, lambda: messagebox.showerror("Launch failed", str(exc)))
            finally:
                self.root.after(0, lambda: setattr(self, "busy", False))

        threading.Thread(target=work, daemon=True).start()

    # ---------- editor ----------
    def edit_profile(self) -> None:
        ProfileEditor(self.root, self.active(), self._on_profile_saved)

    def _on_profile_saved(self, updated: Dict[str, Any]) -> None:
        for i, p in enumerate(self.profiles):
            if p["id"] == updated["id"]:
                self.profiles[i] = updated
                break
        save_profiles(self.profiles)
        self.refresh_all()
        self.toast("profile saved")


# ==================================================================
#  profile editor dialog
# ==================================================================
FIELD_ROWS = [
    ("name", "IDENTITY NAME"),
    ("userAgent", "USER-AGENT STRING"),
    ("platform", "PLATFORM"), ("vendor", "VENDOR"),
    ("language", "LANGUAGE"), ("languages", "LANGUAGES (COMMA SEPARATED)"),
    ("hardwareConcurrency", "CPU THREADS"), ("deviceMemory", "DEVICE MEMORY (GB)"),
    ("maxTouchPoints", "TOUCH POINTS"), ("colorDepth", "COLOR DEPTH"),
    ("screen.width", "SCREEN WIDTH"), ("screen.height", "SCREEN HEIGHT"),
    ("screen.availWidth", "AVAILABLE WIDTH"), ("screen.availHeight", "AVAILABLE HEIGHT"),
    ("dpr", "DEVICE PIXEL RATIO"),
    ("viewport.width", "VIEWPORT WIDTH"), ("viewport.height", "VIEWPORT HEIGHT"),
    ("timezone", "TIMEZONE (IANA)"), ("tzOffsetMinutes", "GETTIMEZONEOFFSET (MIN)"),
    ("webgl.vendor", "WEBGL VENDOR"), ("webgl.renderer", "WEBGL RENDERER"),
    ("platformLabel", "PLATFORM LABEL"), ("platformVersion", "PLATFORM VERSION"),
    ("architecture", "ARCHITECTURE"), ("bitness", "BITNESS"), ("model", "MODEL"),
    ("uaFullVersion", "UA FULL VERSION"), ("brandName", "BRAND NAME"),
    ("fonts", "FONT FAMILIES (COMMA SEPARATED)"), ("fontFallback", "FALLBACK FONT"),
    ("seed", "NOISE SEED"),
]


class ProfileEditor(tk.Toplevel):
    def __init__(self, parent: tk.Tk, profile: Dict[str, Any], on_save) -> None:
        super().__init__(parent)
        self.title("PROFILE EDITOR")
        self.configure(bg=BG)
        self.geometry("760x780")
        self.transient(parent)
        self.grab_set()
        self.profile = json.loads(json.dumps(profile))
        self.on_save = on_save
        self.vars: Dict[str, tk.Variable] = {}

        header = tk.Frame(self, bg=BG)
        header.pack(fill="x", padx=24, pady=(22, 10))
        tk.Label(header, text="IDENTITY CONFIGURATION", font=DISPLAY, bg=BG, fg=ACCENT).pack(side="left")
        tk.Button(header, text="CLOSE", font=HEAD, bg=PANEL_2, fg=TEXT, bd=0, padx=14, pady=8,
                  activebackground="#222b34", activeforeground=ACCENT,
                  command=self.destroy).pack(side="right")

        wrap = tk.Frame(self, bg=BG)
        wrap.pack(fill="both", expand=True, padx=24, pady=(0, 10))
        canvas = tk.Canvas(wrap, bg=BG, bd=0, highlightthickness=0)
        vbar = ttk.Scrollbar(wrap, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        vbar.pack(side="right", fill="y")
        body = tk.Frame(canvas, bg=BG)
        canvas.create_window((0, 0), window=body, anchor="nw")
        body.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        flat = flatten(self.profile)
        for key, label in FIELD_ROWS:
            row = tk.Frame(body, bg=BG)
            row.pack(fill="x", pady=3)
            tk.Label(row, text=label, font=MONO_S, bg=BG, fg=DIM, width=30, anchor="w").pack(side="left")
            value = flat.get(key, "")
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value)
            if key in ("userAgent", "fonts"):
                var: tk.Variable = tk.StringVar(value=str(value))
                entry = tk.Text(row, height=2, bg=PANEL, fg=TEXT, font=MONO, insertbackground=TEXT,
                                bd=0, highlightthickness=1, highlightbackground=LINE, wrap="word")
                entry.insert("1.0", str(value))
                entry.pack(side="left", fill="x", expand=True)
                self.vars[key] = entry
                continue
            var = tk.StringVar(value=str(value))
            tk.Entry(row, textvariable=var, bg=PANEL, fg=TEXT, font=MONO, insertbackground=TEXT,
                     bd=0, highlightthickness=1, highlightbackground=LINE).pack(side="left", fill="x", expand=True)
            self.vars[key] = var

        self.mobile_var = tk.BooleanVar(value=bool(self.profile.get("mobile")))
        self.brands_var = tk.BooleanVar(value=bool(self.profile.get("brands")))
        opts = tk.Frame(self, bg=BG)
        opts.pack(fill="x", padx=24)
        tk.Checkbutton(opts, text=" MOBILE DEVICE PROFILE", variable=self.mobile_var, font=HEAD,
                       bg=BG, fg=TEXT, selectcolor=PANEL, activebackground=BG,
                       activeforeground=ACCENT).pack(side="left")
        tk.Checkbutton(opts, text=" EXPOSE USER-AGENT CLIENT HINTS", variable=self.brands_var, font=HEAD,
                       bg=BG, fg=TEXT, selectcolor=PANEL, activebackground=BG,
                       activeforeground=ACCENT).pack(side="left", padx=18)

        foot = tk.Frame(self, bg=BG)
        foot.pack(fill="x", padx=24, pady=20)
        tk.Button(foot, text="SAVE PROFILE", font=HEAD, bg=ACCENT, fg="#141007", bd=0, padx=18, pady=10,
                  activebackground="#ffc44d", activeforeground="#141007",
                  command=self.save).pack(side="left")
        tk.Button(foot, text="ROLL NEW SEED", font=HEAD, bg=PANEL_2, fg=TEXT, bd=0, padx=18, pady=10,
                  activebackground="#222b34", activeforeground=ACCENT,
                  command=self.roll_seed).pack(side="left", padx=10)

    def roll_seed(self) -> None:
        seed_var = self.vars.get("seed")
        if isinstance(seed_var, tk.StringVar):
            seed_var.set(str(random.randint(100000, 999999)))

    def save(self) -> None:
        flat: Dict[str, Any] = {}
        for key, var in self.vars.items():
            if isinstance(var, tk.Text):
                flat[key] = var.get("1.0", "end-1c").strip()
            else:
                flat[key] = var.get().strip()

        if "languages" in flat:
            flat["languages"] = [x.strip() for x in flat["languages"].split(",") if x.strip()]
        if "fonts" in flat:
            flat["fonts"] = [x.strip() for x in flat["fonts"].split(",") if x.strip()]
        for num_key in ("hardwareConcurrency", "deviceMemory", "maxTouchPoints", "colorDepth",
                        "screen.width", "screen.height", "screen.availWidth", "screen.availHeight",
                        "dpr", "viewport.width", "viewport.height", "tzOffsetMinutes", "seed"):
            if num_key in flat:
                try:
                    flat[num_key] = float(flat[num_key]) if num_key == "dpr" else int(float(flat[num_key]))
                except ValueError:
                    flat[num_key] = 0

        updated = unflatten(flat)
        merged = json.loads(json.dumps(self.profile))
        merged.update(updated)
        merged["appVersion"] = merged["userAgent"].replace("Mozilla/", "", 1)
        merged["mobile"] = bool(self.mobile_var.get())
        if self.brands_var.get():
            major = str(merged.get("uaFullVersion", "126.0.0.0")).split(".")[0]
            merged["brands"] = [
                {"brand": "Chromium", "version": major},
                {"brand": merged.get("brandName") or "Google Chrome", "version": major},
                {"brand": "Not-A.Brand", "version": "24"},
            ]
        else:
            merged["brands"] = None
        merged["tag"] = derive_tag(merged["userAgent"])
        self.on_save(merged)
        self.destroy()


def derive_tag(ua: str) -> str:
    if any(t in ua for t in ("iPhone", "iPad", "iPod")):
        return "IOS"
    if "Android" in ua:
        return "AND"
    if "Firefox" in ua:
        return "FF"
    if "Edg/" in ua:
        return "EDG"
    if "Safari" in ua and "Chrome" not in ua:
        return "SAF"
    return "CHR"


# ==================================================================
#  CLI
# ==================================================================
def run_cli(args: argparse.Namespace) -> int:
    profiles = load_profiles()

    if args.list:
        print(f"{'NAME':38} {'TAG':5} {'PLATFORM':16} {'SEED':8}")
        print("-" * 72)
        for p in profiles:
            print(f"{p['name']:38} {p.get('tag','--'):5} {p['platform']:16} {p['seed']:<8}")
        return 0

    target = None
    for p in profiles:
        if p["name"] == args.export or p["name"] == args.launch or p["id"] == (args.export or args.launch):
            target = p
            break
    if target is None:
        print("profile not found — use --list to see available identities", file=sys.stderr)
        return 1

    if args.export:
        code = build_engine(target, DEFAULT_OPTS, args.style)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(code)
            print(f"engine written to {args.out}")
        else:
            print(code)
        return 0

    if args.launch:
        if not _require_playwright():
            print("playwright not installed: pip install playwright && playwright install chromium",
                  file=sys.stderr)
            return 1
        print(f"launching masked chromium as: {target['name']}")
        launch_masked_browser(target, DEFAULT_OPTS)
        return 0

    return 0


# ==================================================================
#  entry point
# ==================================================================
def main() -> int:
    parser = argparse.ArgumentParser(description="NULLPRINT — multi-fingerprint bench")
    parser.add_argument("--list", action="store_true", help="list saved identities")
    parser.add_argument("--export", metavar="NAME", help="export engine for an identity")
    parser.add_argument("--launch", metavar="NAME", help="launch a masked Chromium session")
    parser.add_argument("--style", default="plain",
                        choices=["plain", "userscript", "puppeteer", "playwright"],
                        help="export style")
    parser.add_argument("-o", "--out", help="write export to a file")
    args = parser.parse_args()

    if args.list or args.export or args.launch:
        return run_cli(args)

    root = tk.Tk()
    try:
        root.tk.call("tk", "scaling", root.winfo_fpixels("1i") / 72.0)
    except Exception:
        pass
    NullprintApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())