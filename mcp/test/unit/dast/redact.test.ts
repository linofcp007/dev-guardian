/**
 * `redactHeaderCredentials` — the credentials a target sends back never
 * reach a DAST evidence file: a cookie's value goes, its name and the
 * attributes that say how it is protected stay.
 */
import { describe, expect, it } from 'vitest';
import { collectSecrets, credentialHeader, makeRedactor, redactHeaderCredentials } from '../../../src/dast/redact.js';

describe('credentialHeader', () => {
  it('sends a Cookie credential as a cookie and any other as Authorization', () => {
    expect(credentialHeader('Cookie: session=abc; theme=dark')).toEqual({ cookie: 'session=abc; theme=dark' });
    expect(credentialHeader('  cookie:sid=1 ')).toEqual({ cookie: 'sid=1' });
    expect(credentialHeader('Bearer abc')).toEqual({ authorization: 'Bearer abc' });
    // No name before the colon but "cookie": a token that only starts like one is a token.
    expect(credentialHeader('CookieToken abc')).toEqual({ authorization: 'CookieToken abc' });
  });
});

describe('collectSecrets — a Cookie credential', () => {
  const redact = makeRedactor(collectSecrets('Cookie: session=s3cr3t-session; theme=dark'));

  it("removes the session's value where the target echoes it alone", () => {
    expect(redact('{"sid":"s3cr3t-session"}')).toBe('{"sid":"«redacted»"}');
    expect(redact('session=s3cr3t-session; theme=dark')).not.toContain('s3cr3t-session');
  });

  it('leaves a short value, which is a preference and an ordinary word', () => {
    expect(redact('the dark theme')).toBe('the dark theme');
  });

  it('removes a session sent percent-encoded where the target echoes it decoded, and takes one that decodes to nothing', () => {
    const both = makeRedactor(collectSecrets('Cookie: sid=s%3Aabcdef.gh%2F1; bad=%E0%A4%A-broken'));
    expect(both('{"a":"s%3Aabcdef.gh%2F1","b":"s:abcdef.gh/1","c":"%E0%A4%A-broken"}')).toBe('{"a":"«redacted»","b":"«redacted»","c":"«redacted»"}');
  });

  it("two users' credentials are both removed", () => {
    const both = makeRedactor(collectSecrets('Bearer token-of-a', 'Bearer token-of-b'));
    expect(both('token-of-a token-of-b')).toBe('«redacted» «redacted»');
  });
});

describe('redactHeaderCredentials', () => {
  it("removes a Set-Cookie's values and keeps its names and attributes", () => {
    const out = redactHeaderCredentials({
      'set-cookie': 'sid=abc==; Path=/; Expires=Wed, 21 Oct 2037 07:28:00 GMT; HttpOnly; Secure; SameSite=Lax',
    });
    expect(out['set-cookie']).toBe('sid=«redacted»; Path=/; Expires=Wed, 21 Oct 2037 07:28:00 GMT; HttpOnly; Secure; SameSite=Lax');
  });

  it('removes every cookie of a combined line', () => {
    const out = redactHeaderCredentials({ 'set-cookie': 'a=1; Path=/, b=2; Max-Age=60' });
    expect(out['set-cookie']).toBe('a=«redacted»; Path=/, b=«redacted»; Max-Age=60');
  });

  it('removes an Authorization, Proxy-Authorization or Cookie value whole, and leaves the rest', () => {
    expect(redactHeaderCredentials({
      authorization: 'Bearer t', 'proxy-authorization': 'Basic x', cookie: 'sid=1', 'content-type': 'text/html',
    })).toEqual({
      authorization: '«redacted»', 'proxy-authorization': '«redacted»', cookie: '«redacted»', 'content-type': 'text/html',
    });
  });
});
