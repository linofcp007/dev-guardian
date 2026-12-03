/**
 * vitest `globalSetup`, first of the list: the run starts without the
 * dev-guardian settings the shell carries (`test/helpers/inheritedEnv.ts`).
 * Runs in the main process before any worker starts, so workers and every
 * process a test spawns inherit the cleaned environment; the other global
 * setups (`GUARDIAN_DATA_DIR`) and the config's own `env` are applied after it.
 */

import { dropInheritedProductVariables } from '../helpers/inheritedEnv.js';

export default function setup(): void {
  const dropped = dropInheritedProductVariables(process.env);
  if (dropped.length > 0) {
    process.stderr.write(
      `[test setup] not inherited from the shell: ${dropped.join(', ')} (dev-guardian's own settings; a test that needs one sets it)\n`,
    );
  }
}
