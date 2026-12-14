// Explicit special-key mapping table: DOM KeyboardEvent.key -> CDP Input.dispatchKeyEvent fields.
// windowsVirtualKeyCode / nativeVirtualKeyCode use Windows VK codes (what Chromium expects on Linux too).
// `text` is only set for keys that must generate a character/edit action in the remote page.
(function (root) {
  'use strict';
  const SPECIAL = {
    ArrowUp:    { code: 'ArrowUp',    keyCode: 38 },
    ArrowDown:  { code: 'ArrowDown',  keyCode: 40 },
    ArrowLeft:  { code: 'ArrowLeft',  keyCode: 37 },
    ArrowRight: { code: 'ArrowRight', keyCode: 39 },
    Home:       { code: 'Home',       keyCode: 36 },
    End:        { code: 'End',        keyCode: 35 },
    PageUp:     { code: 'PageUp',     keyCode: 33 },
    PageDown:   { code: 'PageDown',   keyCode: 34 },
    Escape:     { code: 'Escape',     keyCode: 27 },
    Tab:        { code: 'Tab',        keyCode: 9 },
    Enter:      { code: 'Enter',      keyCode: 13, text: '\r' },
    Backspace:  { code: 'Backspace',  keyCode: 8 },
    Delete:     { code: 'Delete',     keyCode: 46 },
    Insert:     { code: 'Insert',     keyCode: 45 },
    ContextMenu:{ code: 'ContextMenu',keyCode: 93 },
    // Modifier-only presses
    Shift:      { code: 'ShiftLeft',   keyCode: 16, modifierOnly: true },
    Control:    { code: 'ControlLeft', keyCode: 17, modifierOnly: true },
    Alt:        { code: 'AltLeft',     keyCode: 18, modifierOnly: true },
    Meta:       { code: 'MetaLeft',    keyCode: 91, modifierOnly: true },
    CapsLock:   { code: 'CapsLock',    keyCode: 20, modifierOnly: true },
  };
  for (let i = 1; i <= 12; i++) SPECIAL['F' + i] = { code: 'F' + i, keyCode: 111 + i };
  // Safari legacy key names
  const ALIAS = { Up: 'ArrowUp', Down: 'ArrowDown', Left: 'ArrowLeft', Right: 'ArrowRight', Esc: 'Escape', Del: 'Delete',
    UIKeyInputUpArrow: 'ArrowUp', UIKeyInputDownArrow: 'ArrowDown', UIKeyInputLeftArrow: 'ArrowLeft',
    UIKeyInputRightArrow: 'ArrowRight', UIKeyInputEscape: 'Escape', UIKeyInputPageUp: 'PageUp', UIKeyInputPageDown: 'PageDown',
    UIKeyInputHome: 'Home', UIKeyInputEnd: 'End' };
  // Right-side modifier codes
  const RIGHT_VK = { ShiftRight: 16, ControlRight: 17, AltRight: 18, MetaRight: 92 };

  // CDP modifiers bitmask
  const MOD = { Alt: 1, Control: 2, Meta: 4, Shift: 8 };

  // macOS-style editing shortcuts. The remote is Linux Chromium, where ⌘/⌥ combos have no editing meaning, so we keep
  // forwarding the faithful Meta/Alt key event (the page sees metaKey/altKey) and additionally attach CDP `commands`
  // so the editing action a Mac user expects actually happens. Keys: "<mods>+<key>" with mods in order Alt,Meta,Shift.
  const MAC_COMMANDS = {
    'Meta+a': ['selectAll'], 'Meta+c': ['copy'], 'Meta+x': ['cut'], 'Meta+z': ['undo'], 'Meta+Shift+z': ['redo'],
    'Meta+ArrowLeft': ['moveToBeginningOfLine'], 'Meta+ArrowRight': ['moveToEndOfLine'],
    'Meta+ArrowUp': ['moveToBeginningOfDocument'], 'Meta+ArrowDown': ['moveToEndOfDocument'],
    'Meta+Shift+ArrowLeft': ['moveToBeginningOfLineAndModifySelection'], 'Meta+Shift+ArrowRight': ['moveToEndOfLineAndModifySelection'],
    'Meta+Shift+ArrowUp': ['moveToBeginningOfDocumentAndModifySelection'], 'Meta+Shift+ArrowDown': ['moveToEndOfDocumentAndModifySelection'],
    'Alt+ArrowLeft': ['moveWordLeft'], 'Alt+ArrowRight': ['moveWordRight'],
    'Alt+Shift+ArrowLeft': ['moveWordLeftAndModifySelection'], 'Alt+Shift+ArrowRight': ['moveWordRightAndModifySelection'],
    'Alt+Backspace': ['deleteWordBackward'], 'Alt+Delete': ['deleteWordForward'], 'Meta+Backspace': ['deleteToBeginningOfLine'],
  };
  function macCommands(key, modifiers) {
    if (modifiers & 2) return null; // Ctrl held: Linux shortcuts already work natively
    const parts = [];
    if (modifiers & 1) parts.push('Alt');
    if (modifiers & 4) parts.push('Meta');
    if (!parts.length) return null;
    if (modifiers & 8) parts.push('Shift');
    parts.push(key.length === 1 ? key.toLowerCase() : key);
    return MAC_COMMANDS[parts.join('+')] || null;
  }

  function normKey(key) { return ALIAS[key] || key; }

  function modifiersOf(e, extra) {
    let m = 0;
    if (e.altKey) m |= 1;
    if (e.ctrlKey) m |= 2;
    if (e.metaKey) m |= 4;
    if (e.shiftKey) m |= 8;
    return m | (extra || 0);
  }

  // Code + VK for a printable key (used when combined with Ctrl/Alt/Meta).
  function printableInfo(key, code, keyCode) {
    const k = key.length === 1 ? key : '';
    if (/^[a-z]$/i.test(k)) return { code: code || 'Key' + k.toUpperCase(), keyCode: k.toUpperCase().charCodeAt(0) };
    if (/^[0-9]$/.test(k)) return { code: code || 'Digit' + k, keyCode: k.charCodeAt(0) };
    if (k === ' ') return { code: 'Space', keyCode: 32 };
    // Derive from physical code when key is a symbol (e.g. Alt/Option produced a special char)
    let m = /^Key([A-Z])$/.exec(code || '');
    if (m) return { code, keyCode: m[1].charCodeAt(0) };
    m = /^Digit([0-9])$/.exec(code || '');
    if (m) return { code, keyCode: m[1].charCodeAt(0) };
    return { code: code || '', keyCode: keyCode || 0 };
  }

  // Build CDP Input.dispatchKeyEvent params.
  // type: 'down' | 'up'. Returns null if this key isn't one we forward as a raw key.
  function toCdp(type, key, code, keyCode, modifiers, location, mac) {
    key = normKey(key);
    const sp = SPECIAL[key];
    let info;
    if (sp) {
      info = { code: sp.code, keyCode: sp.keyCode, text: sp.text };
      if (sp.modifierOnly && code && RIGHT_VK[code]) info = { code, keyCode: RIGHT_VK[code] };
      else if (sp.modifierOnly && code) info.code = code;
    } else if (key.length === 1) {
      info = printableInfo(key, code, keyCode);
    } else {
      return null;
    }
    const ev = {
      type: type === 'up' ? 'keyUp' : (info.text && !(modifiers & (MOD.Control | MOD.Meta | MOD.Alt)) ? 'keyDown' : 'rawKeyDown'),
      key, code: info.code, windowsVirtualKeyCode: info.keyCode, nativeVirtualKeyCode: info.keyCode,
      modifiers,
    };
    if (ev.type === 'keyDown') { ev.text = info.text; ev.unmodifiedText = info.text; }
    if (location) ev.location = location;
    if (mac && type !== 'up') { const c = macCommands(key, modifiers); if (c) ev.commands = c; }
    return ev;
  }

  const api = { SPECIAL, MOD, MAC_COMMANDS, macCommands, normKey, modifiersOf, toCdp, isSpecial: (k) => !!SPECIAL[normKey(k)] };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.KeyMap = api;
})(this);
