/**
 * `GUARDIAN_PULL_REQUESTS` (`fixpr/policy.ts`): which values turn pull
 * requests off. The spelling dev-guardian's other switches accept — `off`,
 * `0`, `false`, `no` in any case, trimmed — and nothing wider: a value that
 * only starts like one of them is not one.
 */
import { describe, expect, it } from 'vitest';
import { PULL_REQUESTS_ENV, pullRequestsOff } from '../../../src/fixpr/policy.js';

describe('pullRequestsOff', () => {
  it.each(['off', 'OFF', ' off ', '0', 'false', 'False', 'no', 'No', '\toff\n'])('%j turns pull requests off', (value) => {
    expect(pullRequestsOff({ [PULL_REQUESTS_ENV]: value })).toBe(value.trim());
  });

  it.each(['', '  ', 'on', '1', 'true', 'yes', 'offline', 'nope', 'of f', 'falsey'])('%j leaves them on', (value) => {
    expect(pullRequestsOff({ [PULL_REQUESTS_ENV]: value })).toBeNull();
  });

  it('unset leaves them on, and another variable has no say', () => {
    expect(pullRequestsOff({})).toBeNull();
    expect(pullRequestsOff({ GUARDIAN_HOOKS: 'off' })).toBeNull();
  });

  it('reads the process environment on every call', () => {
    const before = process.env[PULL_REQUESTS_ENV];
    try {
      process.env[PULL_REQUESTS_ENV] = 'off';
      expect(pullRequestsOff()).toBe('off');
      delete process.env[PULL_REQUESTS_ENV];
      expect(pullRequestsOff()).toBeNull();
    } finally {
      if (before === undefined) delete process.env[PULL_REQUESTS_ENV];
      else process.env[PULL_REQUESTS_ENV] = before;
    }
  });
});
