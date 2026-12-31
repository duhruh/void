if (typeof window !== 'undefined') {
  const { configure } = await import('@testing-library/react');
  configure({ asyncUtilTimeout: 5000 });
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '::1' || lower === '[::1]';
}

function isSignalingHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return (
    lower === 'signal.void.duhruh.dev' ||
    lower.endsWith('.firebaseio.com') ||
    lower.endsWith('.firebasedatabase.app')
  );
}

function extractUrl(input: RequestInfo | URL): URL | null {
  let raw: string;
  if (typeof input === 'string') {
    raw = input;
  } else if (input instanceof URL) {
    return input;
  } else if (input && typeof input.url === 'string') {
    raw = input.url;
  } else {
    return null;
  }

  try {
    return new URL(raw);
  } catch {
    if (typeof window !== 'undefined' && window.location?.href) {
      try {
        return new URL(raw, window.location.href);
      } catch {
        return null;
      }
    }
    return null;
  }
}

const originalFetch =
  typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined;

if (originalFetch) {
  const guardedFetch = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const parsed = extractUrl(input);
    if (parsed && isLoopbackHost(parsed.hostname)) {
      return originalFetch(input, init);
    }
    if (parsed && isSignalingHost(parsed.hostname)) {
      return Promise.resolve(
        new Response('null', {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'X-Void-Test-Mock': 'signaling',
          },
        })
      );
    }
    return Promise.reject(
      new Error(
        `Blocked real external fetch in unit test: ${parsed ? parsed.toString() : String(input)}. Mock fetch or use a loopback server.`
      )
    );
  };

  globalThis.fetch = guardedFetch as typeof fetch;
  if (typeof window !== 'undefined') {
    window.fetch = guardedFetch as typeof fetch;
  }
}
