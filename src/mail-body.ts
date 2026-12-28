import { simpleParser, type ParsedMail } from "mailparser";
import { convert } from "html-to-text";
import { redactInline } from "./sensitivity.js";

// Some senders label an HTML document text/plain. Only classify recognizable
// leading HTML rather than treating arbitrary angle brackets in prose, log
// messages or code samples as HTML. The prefix probe is deliberately bounded.
export function looksLikeHtml(text: string): boolean {
  let prefix = text.slice(0, 8192).trimStart();
  // Optional XML declaration and leading comments (e.g. Outlook generators).
  if (/^<\?xml\s/i.test(prefix)) {
    const end = prefix.indexOf("?>");
    if (end !== -1) prefix = prefix.slice(end + 2).trimStart();
  }
  while (prefix.startsWith("<!--")) {
    const end = prefix.indexOf("-->");
    if (end === -1) return false;
    prefix = prefix.slice(end + 3).trimStart();
  }
  if (/^(?:<!doctype\s+html\b|<(?:html|head|body)(?=[\s/>]))/i.test(prefix)) return true;
  // HTML fragments need stronger evidence than a single opening tag. Search
  // the bounded decoded body for the corresponding closing tag; prose that
  // starts with something like "<div> is a block element" stays plain text.
  const fragment = /^<(div|p|table|section|article|main|h[1-6]|ul|ol|blockquote|center|span|style|script)(?=[\s/>])/i.exec(prefix);
  return !!fragment && new RegExp(`</${fragment[1]}\\s*>`, "i").test(text);
}

// Bound potential DOM complexity independently of byte length: a few megabytes
// of tiny nested/adjacent tags can allocate far more memory than their size.
// Counting "<" is a conservative upper bound on markup starts (including
// malformed tags and literal less-than signs) and requires no second parser.
const MAX_HTML_MARKUP_STARTS = 40_000;
function boundHtml(html: string, maxInputChars: number): string {
  let end = Math.min(html.length, maxInputChars);
  let pos = -1;
  for (let n = 0; n <= MAX_HTML_MARKUP_STARTS; n++) {
    pos = html.indexOf("<", pos + 1);
    if (pos < 0 || pos >= end) break;
    if (n === MAX_HTML_MARKUP_STARTS) { end = pos; break; }
  }
  return html.slice(0, end);
}

function flattenHtml(html: string, maxInputChars: number): string {
  // maxInputChars comes from the independently enforced message-size limit,
  // not MAX_BODY_CHARS: large stylesheet/header blocks must not consume the
  // much smaller *visible-text* budget. Never feed unbounded input to the DOM
  // parser or fall back to raw markup if the rendered body is empty.
  const input = boundHtml(html, maxInputChars);
  const rendered = convert(input, {
    wordwrap: false,
    limits: { maxInputLength: maxInputChars, maxDepth: 128, ellipsis: "[truncated]" },
    selectors: [
      ...["head", "title", "style", "script", "template", "img", "picture", "svg", "iframe", "object", "embed"]
        .map((selector) => ({ selector, format: "skip" })),
      { selector: "a", options: { ignoreHref: true } },
    ],
  }).trim();
  return html.length > input.length ? (rendered ? rendered + "\n\n[truncated]" : "[truncated]") : rendered;
}

export function bodyText(parsed: Pick<ParsedMail, "text" | "html">, maxInputChars: number): string {
  const plain = parsed.text?.trim() ?? "";
  if (plain && !looksLikeHtml(plain)) return plain;
  // Preserve the existing preference for a genuine text/plain MIME part; if
  // that part is actually markup, flatten it or use the real HTML alternative
  // when the mislabeled part contains no visible text.
  if (plain) {
    const rendered = flattenHtml(plain, maxInputChars);
    if (rendered) return rendered;
  }
  if (parsed.html) return flattenHtml(String(parsed.html), maxInputChars);
  return "";
}

export async function parseMailBody(source: Buffer | string, maxInputChars: number) {
  const parsed = await simpleParser(source, {
    skipImageLinks: true, skipTextLinks: true, skipTextToHtml: true, skipHtmlToText: true,
  });
  return { body: bodyText(parsed, maxInputChars), attachments: parsed.attachments };
}

/** Preserve existing output limits and redaction on the normalized visible text. */
export function sanitizeBody(body: string, maxBodyChars: number, stripUrls: boolean): string {
  let text = redactInline(body.slice(0, maxBodyChars)).replace(/\n{3,}/g, "\n\n").trim();
  if (stripUrls) text = text.replace(/\bhttps?:\/\/\S+/gi, "[link removed]");
  if (body.length > maxBodyChars) text += "\n\n[truncated]";
  return text;
}
