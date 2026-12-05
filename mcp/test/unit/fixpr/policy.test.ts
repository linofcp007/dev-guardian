/**
 * `GUARDIAN_PULL_REQUESTS` and `GUARDIAN_CI_PIPELINES` (`fixpr/policy.ts`):
 * which values turn a policy off. The spelling dev-guardian's other switches
 * accept — `off`, `0`, `false`, `no` in any case, trimmed — and nothing wider:
 * a value that only starts like one of them is not one. One reader of the
 * spelling, two variables: neither answers for the other.
 */
import { describe, expect, it } from 'vitest';
import { CI_PIPELINES_ENV, ciPipelinesOff, PULL_REQUESTS_ENV, pullRequestsOff } from '../../../src/fixpr/policy.js';

const OFF = ['off', 'OFF', ' off ', '0', 'false', 'False', 'no', 'No', '\toff\n'];
const NOT_OFF = ['', '  ', 'on', '1', 'true', 'yes', 'offline', 'nope', 'of f', 'falsey'];

describe('pullRequestsOff', () => {
  it.each(OFF)('%j turns pull requests off', (value) => {
    expect(pullRequestsOff({ [PULL_REQUESTS_ENV]: value })).toBe(value.trim());
  });

  it.each(NOT_OFF)('%j leaves them on', (value) => {
    expect(pullRequestsOff({ [PULL_REQUESTS_ENV]: value })).toBeNull();
  });

  it('unset leaves them on, and another variable has no say', () => {
    expect(pullRequestsOff({})).toBeNull();
    expect(pullRequestsOff({ GUARDIAN_HOOKS: 'off' })).toBeNull();
    expect(pullRequestsOff({ [CI_PIPELINES_ENV]: 'off' })).toBeNull();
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

// 3.22.0: the no-CI policy `ci-init` reads (cli/dev-guardian.mjs) — the same spelling, its own variable.
describe('ciPipelinesOff', () => {
  it('is GUARDIAN_CI_PIPELINES', () => {
    expect(CI_PIPELINES_ENV).toBe('GUARDIAN_CI_PIPELINES');
  });

  it.each(OFF)('%j turns CI pipelines off', (value) => {
    expect(ciPipelinesOff({ [CI_PIPELINES_ENV]: value })).toBe(value.trim());
  });

  it.each(NOT_OFF)('%j leaves them on', (value) => {
    expect(ciPipelinesOff({ [CI_PIPELINES_ENV]: value })).toBeNull();
  });

  it('unset leaves them on, and GUARDIAN_PULL_REQUESTS has no say (two rules)', () => {
    expect(ciPipelinesOff({})).toBeNull();
    expect(ciPipelinesOff({ [PULL_REQUESTS_ENV]: 'off' })).toBeNull();
  });

  it('reads the process environment on every call', () => {
    const before = process.env[CI_PIPELINES_ENV];
    try {
      process.env[CI_PIPELINES_ENV] = 'off';
      expect(ciPipelinesOff()).toBe('off');
      delete process.env[CI_PIPELINES_ENV];
      expect(ciPipelinesOff()).toBeNull();
    } finally {
      if (before === undefined) delete process.env[CI_PIPELINES_ENV];
      else process.env[CI_PIPELINES_ENV] = before;
    }
  });
});
