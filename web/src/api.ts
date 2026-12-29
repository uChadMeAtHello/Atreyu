const CSRF_STORAGE_KEY = 'atreyu_csrf_token';

export function setCSRFToken(token: string): void {
  if (token) {
    localStorage.setItem(CSRF_STORAGE_KEY, token);
  } else {
    localStorage.removeItem(CSRF_STORAGE_KEY);
  }
}

export function getCSRFToken(): string {
  return localStorage.getItem(CSRF_STORAGE_KEY) || '';
}

export async function apiJSON<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has('Accept')) {
    headers.set('Accept', 'application/json');
  }
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const method = (options.method || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    const csrf = getCSRFToken();
    if (csrf) {
      headers.set('X-CSRF-Token', csrf);
    }
  }
  const res = await fetch(path, {
    ...options,
    credentials: 'same-origin',
    headers
  });
  if (!res.ok) {
    let errMsg = 'HTTP ' + String(res.status);
    try {
      const errBody = await res.json();
      if (errBody && errBody.error) {
        errMsg = errBody.error;
      }
    } catch {
      // ignore non-json error body
    }
    throw new Error(errMsg);
  }
  if (path === '/api/v1/auth/me' && !getCSRFToken()) {
    throw new Error('CSRF token sync required; please sign in');
  }
  return (await res.json()) as T;
}

export async function apiText(path: string): Promise<string> {
  const res = await fetch(path, { credentials: 'same-origin' });
  if (!res.ok) {
    throw new Error('HTTP ' + String(res.status));
  }
  return await res.text();
}
