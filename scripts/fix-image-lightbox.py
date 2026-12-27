#!/usr/bin/env python3
"""Add an accessible full-screen viewer for decrypted chat image attachments."""
from pathlib import Path

matches = list(Path("source").glob("**/assets/chat.js"))
if len(matches) != 1:
    raise SystemExit(f"Expected exactly one assets/chat.js, found {len(matches)}")
js = matches[0]
s = js.read_text()
old = """const pictures = new Map();
function picture(info) {
  const img = document.createElement('img');
  img.alt = info.attachment.name;
  let url = pictures.get(info.attachmentId);
  if (!url) {
    url = e2.downloadEncryptedAttachment(info.attachmentId).then((c) => e2.decryptAttachment(c, info.attachment)).then((b) => URL.createObjectURL(b));
    pictures.set(info.attachmentId, url);
  }
  url.then((u) => { img.src = u; img.onload = () => { $('log').scrollTop = $('log').scrollHeight; }; }, () => { img.alt = 'Bilden kunde inte öppnas'; });
  return img;
}"""
new = """const pictures = new Map();
let imageViewer;
function closeImageViewer() {
  if (!imageViewer) return;
  imageViewer.hidden = true;
  imageViewer.querySelector('img').removeAttribute('src');
  document.body.style.overflow = '';
}
function showImageViewer(src, alt) {
  if (!imageViewer) {
    imageViewer = document.createElement('div');
    imageViewer.className = 'mc-image-viewer';
    imageViewer.hidden = true;
    imageViewer.setAttribute('role', 'dialog');
    imageViewer.setAttribute('aria-modal', 'true');
    imageViewer.setAttribute('aria-label', 'Bildvisare');
    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'mc-image-viewer-close';
    close.textContent = '×';
    close.setAttribute('aria-label', 'Stäng bild');
    const full = document.createElement('img');
    full.alt = '';
    imageViewer.append(close, full);
    close.addEventListener('click', closeImageViewer);
    imageViewer.addEventListener('click', (event) => {
      if (event.target === imageViewer) closeImageViewer();
    });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && !imageViewer.hidden) closeImageViewer();
    });
    root.append(imageViewer);
  }
  const full = imageViewer.querySelector('img');
  full.src = src;
  full.alt = alt || 'Bilaga';
  imageViewer.hidden = false;
  document.body.style.overflow = 'hidden';
  imageViewer.querySelector('button').focus();
}
function picture(info) {
  const wrap = document.createElement('button');
  wrap.type = 'button';
  wrap.className = 'mc-image-thumb';
  wrap.setAttribute('aria-label', 'Öppna bild: ' + info.attachment.name);
  const img = document.createElement('img');
  img.alt = info.attachment.name;
  let url = pictures.get(info.attachmentId);
  if (!url) {
    url = e2.downloadEncryptedAttachment(info.attachmentId)
      .then((c) => e2.decryptAttachment(c, info.attachment))
      .then((b) => URL.createObjectURL(b));
    pictures.set(info.attachmentId, url);
  }
  url.then((u) => {
    img.src = u;
    wrap.addEventListener('click', () => showImageViewer(u, info.attachment.name));
    img.onload = () => { $('log').scrollTop = $('log').scrollHeight; };
  }, () => {
    img.alt = 'Bilden kunde inte öppnas';
    wrap.disabled = true;
  });
  wrap.append(img);
  return wrap;
}"""
if old not in s:
    if "function showImageViewer(src, alt)" in s:
        print("Image viewer already present; no JS changes needed.")
    else:
        raise SystemExit("Could not find expected image rendering block; refusing unsafe patch.")
else:
    js.write_text(s.replace(old, new, 1))
css = js.with_name("chat.css")
c = css.read_text()
addition = """
/* Tillgänglig bildvisare för krypterade bilagor */
#mc .mc-image-thumb{display:block;min-width:0;min-height:0;width:100%;padding:0;border:0;background:transparent;text-align:left;cursor:zoom-in}
#mc .mc-image-thumb img{display:block;max-width:100%;max-height:320px;border-radius:12px;object-fit:contain}
#mc .mc-image-viewer[hidden]{display:none}
#mc .mc-image-viewer{position:fixed;inset:0;z-index:1000000;display:flex;align-items:center;justify-content:center;padding:56px 12px 24px;background:rgba(0,0,0,.96);touch-action:pan-x pan-y}
#mc .mc-image-viewer>img{display:block;max-width:100%;max-height:100%;width:auto;height:auto;object-fit:contain;border-radius:8px}
#mc .mc-image-viewer .mc-image-viewer-close{position:absolute;top:calc(12px + env(safe-area-inset-top));right:12px;z-index:1;width:48px;height:48px;min-width:48px;min-height:48px;border-radius:50%;background:#101827;color:#fff;font-size:30px;line-height:1}
#mc .mc-image-thumb:focus-visible,#mc .mc-image-viewer button:focus-visible{outline:3px solid #8ab4ff;outline-offset:3px}
"""
if ".mc-image-viewer{" not in c:
    css.write_text(c.rstrip() + "\n" + addition)
print("Image attachment lightbox patch applied.")
