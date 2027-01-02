// What cannot be seen is shown as its number, such as [U+202E]. Commands also mark every blank that is not a space.
// The server marks the same characters in visible.py. Keep the two alike.
(() => {
  'use strict';
  const unseen = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2065\u2800\u3164\ufe00-\ufe0f\uffa0\ufff0-\ufff8\u{16fe4}\u{1d159}\u{e0000}-\u{e0fff}]/u;
  const ordinary = ' \n\t', inSentences = '\u200c\u200d\ufe0e\ufe0f';
  window.visibleText = (value, command = false) => Array.from(command ? String(value ?? '') : String(value ?? '').replaceAll('\r\n', '\n'), char =>
    !ordinary.includes(char) && (command ? unseen.test(char) || /\p{Zs}/u.test(char) : unseen.test(char) && !inSentences.includes(char))
      ? '[U+' + char.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') + ']' : char).join('');
  // The caution below a text with such codes, or nothing. `no` is the button that refuses.
  window.hiddenCaution = (text, no) => /\[U\+[0-9A-F]{4,6}\]/i.test(visibleText(text)) ?
    'Hidden characters in the text above are shown as codes, such as [U+202E]. They can make a text look different from what it says. ' +
    'If you are not sure why they are there, choose ' + no + '.' : '';
})();
