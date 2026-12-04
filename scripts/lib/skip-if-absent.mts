// Operator-only gates. A gate that needs a signing key, a key-service token or a vault credential cannot run where
// those are deliberately absent (CI holds only an RPC address). The live-gates runner reads a `⊘ skipped:` line plus
// exit 0 as SKIPPED: its own status, never a pass. Only ABSENCE skips: when the files are present the gate runs and a
// failure stays a failure. A gate that is run on purpose at the operator's desk will have its files.
import { existsSync } from 'node:fs';

export function skipIfOperatorFilesAbsent(gate: string, files: string[]): void {
  const absent = files.filter((f) => !existsSync(f));
  if (!absent.length) return;
  console.log(`⊘ skipped: ${gate} is operator-only — ${absent.join(', ')} not present on this machine (secrets stay out of CI)`);
  process.exit(0);
}
