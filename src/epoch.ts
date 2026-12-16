// Revocation epoch persistence. Tokens embed the epoch they were issued under; the server only
// accepts tokens whose epoch matches the current one. A tripwire trip moves the epoch to
// "<TOKEN_EPOCH>.<ms>", which revokes every token issued before it.
//
// The current epoch must survive restarts in BOTH directions:
// - a restart must not fall back to the base epoch, or a token revoked by the tripwire becomes
//   valid again;
// - a restart must not drop the post-trip epoch, or the token you just made with a fresh TOTP
//   (which carries the post-trip epoch) stops working and Claude asks you to reconnect.
// So it lives on a real volume (EPOCH_FILE, default /data/epoch), not tmpfs.

import fs from "node:fs";
import path from "node:path";

/** Returns the stored epoch if it belongs to the configured base epoch, else the base epoch.
 *  Bumping TOKEN_EPOCH in the environment therefore still revokes everything. */
export function loadEpoch(file: string, base: string): string {
  try {
    const e = fs.readFileSync(file, "utf8").trim();
    if (e.startsWith(base + ".")) return e;
  } catch { /* missing file: never tripped */ }
  return base;
}

/** Atomic write (temp file + rename) so a crash mid-write can't leave a truncated epoch.
 *  Returns false if the write failed, so the caller can log it loudly. */
export function saveEpoch(file: string, epoch: string): boolean {
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${process.pid}.tmp`);
  try {
    fs.writeFileSync(tmp, epoch, { mode: 0o600 });
    fs.renameSync(tmp, file);
    return true;
  } catch {
    try { fs.unlinkSync(tmp); } catch {}
    return false;
  }
}

/** Startup check: is the epoch directory writable? A tripwire trip on an unwritable path
 *  would revoke tokens in memory only, then un-revoke them on the next restart. */
export function epochWritable(file: string): boolean {
  try { fs.accessSync(path.dirname(file), fs.constants.W_OK); return true; } catch { return false; }
}
