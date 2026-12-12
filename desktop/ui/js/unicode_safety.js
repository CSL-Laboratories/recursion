// S0 Unicode safety mirror of core/recursion_core/approvals/unicode_safety.py.
// Pure ASCII, zero markup sinks, zero network calls, zero external dependencies.

export const UNICODE_SAFETY_PROFILE = "csl-s0-unicode-safety/v1";

const BIDI_POINTS = new Set([
  0x061c, 0x200e, 0x200f,
  0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
  0x2066, 0x2067, 0x2068, 0x2069,
]);

const IGNORABLE_RANGES = [
  [0x0000, 0x001f], [0x007f, 0x009f], [0x00ad, 0x00ad], [0x034f, 0x034f],
  [0x061c, 0x061c], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180b, 0x180f],
  [0x200b, 0x200f], [0x2028, 0x202e], [0x2060, 0x206f], [0x3164, 0x3164],
  [0xfe00, 0xfe0f], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xfff0, 0xfff8],
  [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0xe0000, 0xe007f], [0xe0100, 0xe01ef],
];

const CONFUSABLE_TO_LATIN = new Map([
  [0x0430, "a"], [0x0435, "e"], [0x043e, "o"], [0x0440, "p"], [0x0441, "c"],
  [0x0443, "y"], [0x0445, "x"], [0x0455, "s"], [0x0456, "i"], [0x0458, "j"],
  [0x04bb, "h"], [0x0501, "d"], [0x051b, "q"], [0x051d, "w"],
  [0x0410, "A"], [0x0412, "B"], [0x0415, "E"], [0x041a, "K"], [0x041c, "M"],
  [0x041d, "H"], [0x041e, "O"], [0x0420, "P"], [0x0421, "C"], [0x0422, "T"],
  [0x0425, "X"], [0x0405, "S"], [0x0406, "I"], [0x0408, "J"],
  [0x03b1, "a"], [0x03b5, "e"], [0x03b9, "i"], [0x03ba, "k"], [0x03bd, "v"],
  [0x03bf, "o"], [0x03c1, "p"], [0x03c5, "u"], [0x03c7, "x"],
  [0x0391, "A"], [0x0392, "B"], [0x0395, "E"], [0x0396, "Z"], [0x0397, "H"],
  [0x0399, "I"], [0x039a, "K"], [0x039c, "M"], [0x039d, "N"], [0x039f, "O"],
  [0x03a1, "P"], [0x03a4, "T"], [0x03a5, "Y"], [0x03a7, "X"],
]);

const TAG_TOKEN = /^<U\+([0-9A-F]{4,6})>/;
const ASCII_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const COMMON_CAT = /^[\p{P}\p{S}\p{N}\p{Z}\p{C}]$/u;

export function isUnicodeTag(o) {
  return o >= 0xe0000 && o <= 0xe007f;
}

export function isBidiControl(o) {
  return BIDI_POINTS.has(o);
}

export function isLoneSurrogate(o) {
  return o >= 0xd800 && o <= 0xdfff;
}

export function isInvisibleIgnorable(o) {
  for (const [first, last] of IGNORABLE_RANGES) {
    if (o >= first && o <= last) return true;
  }
  return false;
}

function hexPoint(o) {
  return o.toString(16).toUpperCase().padStart(4, "0");
}

export function canonicalAuthorityLine(text) {
  if (typeof text !== "string") throw new TypeError("text must be string");
  let out = "";
  for (const ch of text) {
    const o = ch.codePointAt(0);
    if (o >= 0x21 && o <= 0x7e && ch !== "<" && ch !== ">" && ch !== "\\") {
      out += ch;
    } else {
      out += "<U+" + hexPoint(o) + ">";
    }
  }
  return out;
}

export function decodeCanonicalAuthorityLine(encoded) {
  if (typeof encoded !== "string") throw new TypeError("encoded must be string");
  let out = "";
  let i = 0;
  while (i < encoded.length) {
    const ch = encoded[i];
    const o = ch.charCodeAt(0);
    if (ch === "<") {
      const m = TAG_TOKEN.exec(encoded.slice(i));
      if (!m) throw new Error("malformed canonical tag at offset " + i);
      const point = parseInt(m[1], 16);
      if (point > 0x10ffff) throw new Error("code point out of range at offset " + i);
      if (m[0] !== "<U+" + hexPoint(point) + ">") throw new Error("non-canonical tag spelling at offset " + i);
      if (point >= 0x21 && point <= 0x7e && point !== 0x3c && point !== 0x3e && point !== 0x5c) {
        throw new Error("unnecessarily escaped ASCII at offset " + i);
      }
      out += (point >= 0xd800 && point <= 0xdfff) ? String.fromCharCode(point) : String.fromCodePoint(point);
      i += m[0].length;
    } else if (o >= 0x21 && o <= 0x7e && ch !== "<" && ch !== ">" && ch !== "\\") {
      out += ch;
      i += 1;
    } else {
      throw new Error("unexpected raw character at offset " + i);
    }
  }
  return out;
}

export function scriptOf(ch) {
  const o = ch.codePointAt(0);
  if ((o >= 0x0041 && o <= 0x005a) || (o >= 0x0061 && o <= 0x007a)
      || (o >= 0x00c0 && o <= 0x024f) || (o >= 0x1e00 && o <= 0x1eff)) return "Latin";
  if ((o >= 0x0400 && o <= 0x052f) || (o >= 0x2de0 && o <= 0x2dff) || (o >= 0xa640 && o <= 0xa69f)) return "Cyrillic";
  if ((o >= 0x0370 && o <= 0x03ff) || (o >= 0x1f00 && o <= 0x1fff)) return "Greek";
  if (o >= 0x3040 && o <= 0x309f) return "Hiragana";
  if ((o >= 0x30a0 && o <= 0x30ff) || (o >= 0x31f0 && o <= 0x31ff)) return "Katakana";
  if ((o >= 0xac00 && o <= 0xd7af) || (o >= 0x1100 && o <= 0x11ff) || (o >= 0x3130 && o <= 0x318f)) return "Hangul";
  if ((o >= 0x4e00 && o <= 0x9fff) || (o >= 0x3400 && o <= 0x4dbf) || (o >= 0x20000 && o <= 0x2ebef)) return "Han";
  if ((o >= 0x0600 && o <= 0x06ff) || (o >= 0x0750 && o <= 0x077f) || (o >= 0x08a0 && o <= 0x08ff)) return "Arabic";
  if (o >= 0x0590 && o <= 0x05ff) return "Hebrew";
  if (o >= 0x0900 && o <= 0x097f) return "Devanagari";
  if (isLoneSurrogate(o) || isInvisibleIgnorable(o) || o < 0x80) return "Common";
  if (COMMON_CAT.test(ch)) return "Common";
  return "Other";
}

export function isHighlyRestrictiveScripts(scripts) {
  const resolved = [...scripts].filter((s) => s !== "Common");
  if (resolved.length <= 1) return true;
  const jp = new Set(["Latin", "Han", "Hiragana", "Katakana"]);
  if (resolved.every((s) => jp.has(s))) return true;
  const kr = new Set(["Latin", "Han", "Hangul"]);
  if (resolved.every((s) => kr.has(s))) return true;
  return false;
}

export function uts39Skeleton(text) {
  let out = "";
  for (const ch of text) {
    const o = ch.codePointAt(0);
    if (isLoneSurrogate(o) || isInvisibleIgnorable(o)) continue;
    if (CONFUSABLE_TO_LATIN.has(o)) out += CONFUSABLE_TO_LATIN.get(o);
    else if (o >= 0xff01 && o <= 0xff5e) out += String.fromCharCode(o - 0xfee0);
    else out += ch;
  }
  return out;
}

export function inspectUnicodeSafety(text) {
  if (typeof text !== "string") throw new TypeError("text must be string");
  const flags = new Set();
  const scripts = new Set();
  for (const ch of text) {
    const o = ch.codePointAt(0);
    if (o > 0x7f) flags.add("non_ascii");
    if (isLoneSurrogate(o)) {
      flags.add("lone_surrogate");
      continue;
    }
    if (isUnicodeTag(o)) flags.add("unicode_tag");
    if (isBidiControl(o)) flags.add("bidi_control");
    if (isInvisibleIgnorable(o)) flags.add("invisible_ignorable");
    if (CONFUSABLE_TO_LATIN.has(o) || (o >= 0xff01 && o <= 0xff5e)) flags.add("confusable_latin");
    const sc = scriptOf(ch);
    if (sc !== "Common") scripts.add(sc);
  }
  if (!isHighlyRestrictiveScripts(scripts)) flags.add("mixed_script");
  const canonical = canonicalAuthorityLine(text);
  const sortedFlags = [...flags].sort();
  return {
    canonical_line: canonical,
    flags: sortedFlags,
    profile: UNICODE_SAFETY_PROFILE,
    requires_authority_line: sortedFlags.length > 0 || canonical !== text,
    scripts: [...scripts].sort(),
    skeleton: uts39Skeleton(text),
  };
}

// RFC 3492 Punycode Bootstring encoder (ASCII-only output for non-ASCII domain labels).
function adaptBias(delta, numPoints, firstTime) {
  let d = firstTime ? Math.floor(delta / 700) : Math.floor(delta / 2);
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > 455) {
    d = Math.floor(d / 35);
    k += 36;
  }
  return k + Math.floor((36 * d) / (d + 38));
}

function encodeDigit(d) {
  return String.fromCharCode(d < 26 ? d + 97 : d + 22);
}

export function encodePunycode(input) {
  const points = [...input].map((c) => c.codePointAt(0));
  const out = [];
  for (const cp of points) {
    if (cp < 0x80) out.push(String.fromCharCode(cp));
  }
  let handled = out.length;
  const basic = handled;
  if (basic > 0) out.push("-");
  let n = 128;
  let delta = 0;
  let bias = 72;
  while (handled < points.length) {
    let m = 0x110000;
    for (const cp of points) {
      if (cp >= n && cp < m) m = cp;
    }
    delta += (m - n) * (handled + 1);
    n = m;
    for (const cp of points) {
      if (cp < n) delta += 1;
      if (cp === n) {
        let q = delta;
        for (let k = 36; ; k += 36) {
          const t = k <= bias ? 1 : (k >= bias + 26 ? 26 : k - bias);
          if (q < t) break;
          out.push(encodeDigit(t + ((q - t) % (36 - t))));
          q = Math.floor((q - t) / (36 - t));
        }
        out.push(encodeDigit(q));
        bias = adaptBias(delta, handled + 1, handled === basic);
        delta = 0;
        handled += 1;
      }
    }
    delta += 1;
    n += 1;
  }
  return out.join("");
}

function punycodeLabel(label) {
  if (!label) throw new Error("invalid_authority_host: empty label");
  let isAscii = true;
  for (const ch of label) {
    const o = ch.codePointAt(0);
    if (o > 0x7f) isAscii = false;
    if (isLoneSurrogate(o) || isInvisibleIgnorable(o) || isBidiControl(o) || isUnicodeTag(o)) {
      throw new Error("invalid_authority_host: forbidden invisible or control character");
    }
    if (/\s/.test(ch) || "/\\:@?#[]".includes(ch)) {
      throw new Error("invalid_authority_host: forbidden delimiter in host");
    }
  }
  const lowered = label.toLowerCase();
  if (isAscii) {
    if (!ASCII_LABEL.test(lowered)) throw new Error("invalid_authority_host: invalid ASCII label");
    return lowered;
  }
  if (lowered.startsWith("-") || lowered.endsWith("-")) {
    throw new Error("invalid_authority_host: label starts or ends with hyphen");
  }
  const aLabel = "xn--" + encodePunycode(lowered);
  if (aLabel.length > 63 || !ASCII_LABEL.test(aLabel)) {
    throw new Error("invalid_authority_host: encoded label exceeds bounds");
  }
  return aLabel;
}

export function formatAuthorityHost(host) {
  if (typeof host !== "string" || !host) throw new Error("invalid_authority_host: empty host");
  if (host.includes("/") || host.includes("\\") || host.includes(":") || host.includes("@")) {
    throw new Error("invalid_authority_host: path or URL delimiter not allowed");
  }
  const raw = host.endsWith(".") ? host.slice(0, -1) : host;
  if (!raw || raw.startsWith(".") || raw.includes("..")) {
    throw new Error("invalid_authority_host: empty label");
  }
  const asciiHost = raw.split(".").map(punycodeLabel).join(".");
  if (asciiHost.length > 253) throw new Error("invalid_authority_host: host exceeds 253 octets");
  const info = inspectUnicodeSafety(host);
  return {
    ascii_host: asciiHost,
    canonical_host: info.canonical_line,
    flags: info.flags,
    profile: UNICODE_SAFETY_PROFILE,
    scripts: info.scripts,
    skeleton_host: info.skeleton,
  };
}
