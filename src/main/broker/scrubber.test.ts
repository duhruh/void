import { describe, it, expect } from 'vitest';
import {
  createSecretScrubberTransform,
  REDACTED_PLACEHOLDER,
  SecretScrubber,
} from './scrubber';

async function runTransform(
  secrets: string[],
  chunks: Array<string | Buffer>,
  options?: { minLength?: number }
): Promise<{ output: string; totalScrubbed: number }> {
  let totalScrubbed = 0;
  const transform = createSecretScrubberTransform(secrets, {
    ...options,
    onScrub: (count) => {
      totalScrubbed += count;
    },
  });

  const collected: string[] = [];
  const done = new Promise<void>((resolve, reject) => {
    transform.on('data', (chunk) => {
      collected.push(chunk.toString('utf8'));
    });
    transform.on('end', resolve);
    transform.on('error', reject);
  });

  for (const chunk of chunks) {
    transform.write(chunk);
  }
  transform.end();
  await done;

  return { output: collected.join(''), totalScrubbed };
}

describe('SecretScrubber', () => {
  it('redacts raw, encodeURIComponent, base64, and base64url variants', () => {
    const secret = 'sk-proj+abc/def=12345';
    const urlEncoded = encodeURIComponent(secret);
    const b64 = Buffer.from(secret, 'utf8').toString('base64');
    const b64Url = b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

    const scrubber = new SecretScrubber([secret]);
    const input = `raw=${secret} url=${urlEncoded} b64=${b64} b64u=${b64Url}`;
    const result = scrubber.scrubString(input);

    expect(result.replacements).toBe(4);
    expect(result.text).toBe(
      `raw=${REDACTED_PLACEHOLDER} url=${REDACTED_PLACEHOLDER} b64=${REDACTED_PLACEHOLDER} b64u=${REDACTED_PLACEHOLDER}`
    );
  });

  it('respects minLength threshold to avoid corrupting short common words', () => {
    const scrubber = new SecretScrubber(['abc', 'supersecret123']);
    const result = scrubber.scrubString('abc and supersecret123');
    expect(result.replacements).toBe(1);
    expect(result.text).toBe(`abc and ${REDACTED_PLACEHOLDER}`);
  });

  it('scrubs HTTP headers including array values', () => {
    const secret = 'my-secret-token-999';
    const scrubber = new SecretScrubber([secret]);
    const { headers, replacements } = scrubber.scrubHeaders({
      authorization: `Bearer ${secret}`,
      'set-cookie': [`sid=${secret}`, 'theme=dark'],
      'x-safe': 'ok',
      'x-empty': undefined,
    });

    expect(replacements).toBe(2);
    expect(headers).toEqual({
      authorization: `Bearer ${REDACTED_PLACEHOLDER}`,
      'set-cookie': `sid=${REDACTED_PLACEHOLDER}, theme=dark`,
      'x-safe': 'ok',
    });
  });

  it('does not double-redact when a secret is a substring of the placeholder token', () => {
    const scrubber = new SecretScrubber(['REDACTED']);
    const result = scrubber.scrubString('before REDACTED after');
    expect(result.replacements).toBe(1);
    expect(result.text).toBe(`before ${REDACTED_PLACEHOLDER} after`);
  });
});

describe('createSecretScrubberTransform', () => {
  it('scrubs secrets split across arbitrary 1-byte chunk boundaries', async () => {
    const secret = 'sk-stream-boundary-token-42!';
    const b64 = Buffer.from(secret, 'utf8').toString('base64');
    const payload = `start:${secret}:mid:${b64}:end`;
    const byteChunks = Array.from(Buffer.from(payload, 'utf8')).map((b) => Buffer.from([b]));

    const { output, totalScrubbed } = await runTransform([secret], byteChunks);
    expect(totalScrubbed).toBe(2);
    expect(output).toBe(`start:${REDACTED_PLACEHOLDER}:mid:${REDACTED_PLACEHOLDER}:end`);
  });

  it('handles secrets at stream start, end, and overlapping REDACTED substring safely', async () => {
    const { output, totalScrubbed } = await runTransform(
      ['REDACTED', 'tailsecret'],
      ['REDA', 'CTED middle tail', 'sec', 'ret']
    );
    expect(totalScrubbed).toBe(2);
    expect(output).toBe(`${REDACTED_PLACEHOLDER} middle ${REDACTED_PLACEHOLDER}`);
  });

  it('preserves multi-byte UTF-8 characters when no secret matches', async () => {
    const text = 'hello 🚀 world — café';
    const buf = Buffer.from(text, 'utf8');
    const chunks = Array.from(buf).map((b) => Buffer.from([b]));
    const { output, totalScrubbed } = await runTransform(['nonexistent-secret'], chunks);
    expect(totalScrubbed).toBe(0);
    expect(output).toBe(text);
  });
});
