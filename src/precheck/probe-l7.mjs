export async function probeJsonEndpoint(url, timeoutMs = 600) {
  if (typeof fetch !== 'function') {
    return { ok: false, reason: 'fetch_unavailable' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { Accept: 'application/json' }
    });
    return { ok: res.ok, status: res.status };
  } catch (err) {
    return {
      ok: false,
      reason: err?.name === 'AbortError' ? 'timeout' : 'network_error'
    };
  } finally {
    clearTimeout(timer);
  }
}
