// labelcache.js: a text field in a view without a window, saved as a picture: plain, or with the named text effects (labelcache.js [EFFECT...]). Dark points counted.
ObjC.import('AppKit');
function run(a) { const ARGS = a.length ? a : ['']; const app = $.NSApplication.sharedApplication; app.setActivationPolicy(0); const o = [];
  for (const fx of ARGS) for (const color of [false, true]) {
    const v = $.NSView.alloc.initWithFrame($.NSMakeRect(0, 0, 128, 128)), f = $.NSTextField.labelWithString('30'); f.frame = $.NSMakeRect(0, 20, 128, 80);
    const d = $.NSMutableDictionary.dictionary; d.setObjectForKey($.NSFont.systemFontOfSize(64), $('NSFont')); if (fx) d.setObjectForKey($(fx), $('NSTextEffect')); if (color) d.setObjectForKey($.NSColor.redColor, $('NSColor'));
    const as = $.NSMutableAttributedString.alloc.init; as.replaceCharactersInRangeWithString($.NSMakeRange(0, 0), '30'); as.setAttributesRange(d, $.NSMakeRange(0, 2)); f.attributedStringValue = as; v.addSubview(f);
    const r = v.bitmapImageRepForCachingDisplayInRect(v.bounds); v.cacheDisplayInRectToBitmapImageRep(v.bounds, r); let n = 0;
    for (let x = 0; x < 128; x += 2) for (let y = 0; y < 128; y += 2) { const c = r.colorAtXY(x, y); if (c.alphaComponent > 0.5) n++; }
    o.push((n > 50 ? 'PASS' : 'FAIL') + ' effect "' + fx + '" colour ' + color + ': ' + n + ' points'); }
  return o.join('\n'); }
