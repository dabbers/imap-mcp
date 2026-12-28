import assert from "node:assert/strict";
import { bodyText, looksLikeHtml, parseMailBody, sanitizeBody } from "../dist/mail-body.js";
import { scoreMessage } from "../dist/sensitivity.js";

const LIMIT = 3 * 1024 * 1024;
const maxBody = 20_000;
const check = (name, fn) => {
  fn();
  console.log("PASS mail-body: " + name);
};
function mime(type, body) {
  return [
    "From: Sender <sender@example.test>",
    "To: reader@example.test",
    "Subject: Synthetic message fixture",
    "MIME-Version: 1.0",
    `Content-Type: ${type}; charset=utf-8`,
    "Content-Transfer-Encoding: 8bit",
    "",
    body,
  ].join("\r\n");
}
function multipart(subtype, parts) {
  return [
    "From: sender@example.test",
    "To: reader@example.test",
    "Subject: Synthetic multipart fixture",
    "MIME-Version: 1.0",
    `Content-Type: multipart/${subtype}; boundary="test-boundary"`,
    "",
    ...parts.flatMap((part) => ["--test-boundary", part]),
    "--test-boundary--",
    "",
  ].join("\r\n");
}

const notificationHtml = `<html lang="en"><head><title>DO NOT RETURN TITLE</title>
<style>body{color:red} .secret{display:none}</style></head><body>
<script>DO NOT RETURN SCRIPT</script><h1>Preferences updated</h1>
<p>Your notification preferences &amp; settings were saved.</p>
<table><tr><th>Status</th><td>Enabled</td></tr></table>
<p><a href="https://example.test/private-token">Review settings</a></p>
<img alt="DO NOT RETURN IMAGE ALT" src="https://example.test/beacon.png">
<svg><text>DO NOT RETURN SVG</text></svg>
<template>DO NOT RETURN TEMPLATE</template>
</body></html>`;

for (const type of ["text/plain", "text/html"]) {
  const parsed = await parseMailBody(mime(type, notificationHtml), LIMIT);
  check(`${type} HTML flattens through actual MIME parser`, () => {
    assert.match(parsed.body, /PREFERENCES UPDATED/i);
    assert.match(parsed.body, /notification preferences & settings were saved/);
    assert.match(parsed.body, /Enabled/);
    assert.match(parsed.body, /Review settings/);
    assert.doesNotMatch(parsed.body, /<html|<table|color:red|DO NOT RETURN|private-token|beacon\.png/i);
    assert.equal(parsed.attachments.length, 0);
  });
}

// Regression: a long stylesheet in a mislabeled full HTML document used to
// consume the raw-text output budget and leave the visible notification truncated.
// Also exercise the old HTML-only pre-conversion maxBodyChars*10 ceiling.
const largeCss = ".filler { margin: 0; padding: 0; color: navy; }\r\n".repeat(5100);
const heavyHtml = `<html><head><style>${largeCss}</style></head><body><p>Settings saved; reference SAMPLE.</p></body></html>`;
assert.ok(heavyHtml.length > maxBody * 10 && heavyHtml.length < LIMIT);
for (const type of ["text/plain", "text/html"]) {
  const parsed = await parseMailBody(mime(type, heavyHtml), LIMIT);
  check(`${type} stylesheet exceeding old input budget does not hide visible notification`, () => {
    assert.equal(sanitizeBody(parsed.body, maxBody, true), "Settings saved; reference SAMPLE.");
  });
}

const plain = "Compare 2 < 3; the <div> tag, XML <note> and code snippets stay literal.\n\nThanks.";
const textOnly = await parseMailBody(mime("text/plain", plain), LIMIT);
check("genuine text/plain and inline angle brackets are preserved", () => {
  assert.equal(textOnly.body, plain);
  assert.equal(bodyText({text:"<div> is a block element.",html:false}, LIMIT), "<div> is a block element.");
  assert.equal(bodyText({text:"<note>Example XML</note>",html:false}, LIMIT), "<note>Example XML</note>");
  assert.equal(looksLikeHtml("Here is HTML source:\n<html><body>Code</body></html>"), false);
});
const alternative = await parseMailBody(multipart("alternative", [
  ["Content-Type: text/plain; charset=utf-8", "", "Preferred plain version"].join("\r\n"),
  ["Content-Type: text/html; charset=utf-8", "", "<html><body>Alternative markup version</body></html>"].join("\r\n"),
]), LIMIT);
check("multipart/alternative still prefers genuine plain text", () => assert.equal(alternative.body, "Preferred plain version"));

for (const fragment of [
  "\uFEFF  <!DOCTYPE HTML><HTML><BODY><p>Confirmation &amp; details</p></BODY></HTML>",
  "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!-- generator --><html><body>Confirmation &amp; details</body></html>",
  "<!-- generated --><div><p>Confirmation &amp; details</p></div>",
  "<style>.unused{color:red}</style><p>Confirmation &amp; details</p>",
  "<html><body><p>Confirmation &amp; details", // malformed/truncated HTML document
]) {
  check("recognizable HTML document/fragment with prologue or missing end tags", () => {
    assert.equal(bodyText({text:fragment,html:false}, LIMIT), "Confirmation & details");
  });
}
check("empty invisible HTML never falls back to raw source", () => {
  assert.equal(bodyText({text:"<html><head><style>.unused{color:red}</style></head><body><script>ignored</script></body></html>", html:false}, LIMIT), "");
});
check("when mislabeled part is empty after conversion, use real HTML alternative", () => {
  assert.equal(bodyText({text:"<html><body><img src='https://example.test/private'></body></html>", html:"<p>Alternative content</p>"}, LIMIT), "Alternative content");
});
check("cap malformed oversized HTML input and indicate truncation without leaking markup", () => {
  const text = bodyText({text:"<html><body><p>Useful context</p>" + "a".repeat(400),html:false}, 80);
  assert.match(text, /Useful context/);
  assert.match(text, /\[truncated\]$/);
  assert.doesNotMatch(text, /<html|<body|<p>/);
});
check("deep HTML is bounded and still returns text without throwing", () => {
  const text = bodyText({text:"<html><body><p>First paragraph</p>" + "<div>".repeat(1000) + "nested" + "</div>".repeat(1000) + "</body></html>",html:false}, LIMIT);
  assert.match(text, /First paragraph/);
  assert.match(text, /\[truncated\]/);
});
check("large numbers of tiny tags are bounded with a truncation marker", () => {
  const text = bodyText({text:"<html><body><p>Start</p>" + "<b>x</b>".repeat(25_000) + "end sentinel</body></html>",html:false}, LIMIT);
  assert.match(text, /Start/);
  assert.match(text, /\[truncated\]$/);
  assert.doesNotMatch(text, /end sentinel/);
});
check("visible text alone determines MAX_BODY_CHARS truncation", () => {
  const normal = bodyText({text:"<html><body><p>" + "normal text ".repeat(100) + "</p></body></html>",html:false}, LIMIT);
  assert.match(sanitizeBody(normal, 80, true), /\[truncated\]$/);
  assert.doesNotMatch(sanitizeBody(normal, 80, true), /<html|<body|<p>/);
});

const sensitive = await parseMailBody(mime("text/plain",
  "<html><head><style>" + largeCss + "</style></head><body><p>Your verification code is &#49;&#50;&#51;&#52;&#53;&#54;</p></body></html>"), LIMIT);
check("decoded visible OTP remains subject to the existing sensitivity gate", () => {
  assert.match(sensitive.body, /verification code is 123456/);
  assert.equal(scoreMessage({subject:"Update",fromAddress:"sender@example.test",body:sensitive.body.slice(0,maxBody)}, {threshold:5,senders:[]}).sensitive, true);
  assert.doesNotMatch(sanitizeBody(sensitive.body,maxBody,true), /123456/);
});
check("visible plain URLs remain stripped according to configured policy", () => {
  const text = bodyText({text:"<html><body><p>Visit https://example.test/page</p></body></html>",html:false}, LIMIT);
  assert.match(sanitizeBody(text, maxBody, true), /\[link removed\]/);
  assert.match(sanitizeBody(text, maxBody, false), /https:\/\/example\.test\/page/);
});
const withAttachment = await parseMailBody(multipart("mixed", [
  ["Content-Type: text/plain; charset=utf-8", "", "<html><body>Visible message</body></html>"].join("\r\n"),
  ["Content-Type: application/pdf; name=sample.pdf", "Content-Disposition: attachment; filename=sample.pdf", "Content-Transfer-Encoding: base64", "", "UERGIGZpeHR1cmU="].join("\r\n"),
]), LIMIT);
check("attached files remain separate from normalized body", () => {
  assert.equal(withAttachment.body, "Visible message");
  assert.equal(withAttachment.attachments.length, 1);
  assert.equal(withAttachment.attachments[0].filename, "sample.pdf");
  assert.equal(withAttachment.attachments[0].contentType, "application/pdf");
});
