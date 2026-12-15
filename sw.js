const CACHE_NAME = 'lsbus-shell-v10';
const OPTIONAL_ASSETS = [
    './manifest.json',
    './favicon.png',
    './icon-192.png',
];

/**
 * Safari/WebKit rejects Responses with `redirected === true` for navigation
 * ("Response served by service worker has redirections"). Reconstructing a
 * fresh Response cleanly strips the `redirected` flag.
 */
async function cleanResponse(res) {
    if (!res || !res.redirected) {
        return res;
    }
    const body = await res.blob();
    return new Response(body, {
        status: res.status,
        statusText: res.statusText,
        headers: res.headers,
    });
}

async function fetchWithTimeout(target, options, timeoutMs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        return await fetch(target, { ...(options || {}), signal: controller.signal });
    } finally {
        clearTimeout(timer);
    }
}

async function cacheEntry(cache, canonicalUrl, timeoutMs) {
    const res = await fetchWithTimeout(canonicalUrl, { cache: 'reload' }, timeoutMs);
    if (res && res.ok) {
        const cleaned = await cleanResponse(res);
        await cache.put(canonicalUrl, cleaned);
        return true;
    }
    return false;
}

self.addEventListener('install', (event) => {
    const entryUrl = new URL('./', self.location.href).href;
    event.waitUntil(
        caches
            .open(CACHE_NAME)
            .then(async (cache) => {
                // Only the single self-contained HTML entry is required for install to succeed
                await cacheEntry(cache, entryUrl, 12000);
                // Cache icon & manifest best-effort so a slow icon never aborts SW install
                await Promise.allSettled(
                    OPTIONAL_ASSETS.map((asset) => {
                        const u = new URL(asset, self.location.href).href;
                        return cacheEntry(cache, u, 8000);
                    })
                );
            })
            .then(() => self.skipWaiting())
    );
});

self.addEventListener('activate', (event) => {
    event.waitUntil(
        caches
            .keys()
            .then((keys) =>
                Promise.all(
                    keys
                        .filter((key) => key !== CACHE_NAME)
                        .map((key) => caches.delete(key))
                )
            )
            .then(() => self.clients.claim())
    );
});

// Deferred background refresh triggered by the app AFTER cold launch has already painted
self.addEventListener('message', (event) => {
    if (!event.data || event.data.type !== 'REFRESH_SHELL') {
        return;
    }
    const entryUrl = new URL('./', self.location.href).href;
    event.waitUntil(
        caches
            .open(CACHE_NAME)
            .then((cache) => cacheEntry(cache, entryUrl, 6000))
            .catch(() => {})
    );
});

self.addEventListener('fetch', (event) => {
    const req = event.request;
    if (req.method !== 'GET') {
        return;
    }

    const url = new URL(req.url);
    if (
        url.origin !== self.location.origin ||
        url.pathname.endsWith('/sw.js') ||
        url.searchParams.has('__check')
    ) {
        return;
    }

    const isNavigation = req.mode === 'navigate' || url.pathname.endsWith('/index.html');
    const canonicalEntryUrl = new URL('./', self.location.href).href;
    const cacheKey = isNavigation ? canonicalEntryUrl : (url.origin + url.pathname);
    const fetchTarget = isNavigation ? canonicalEntryUrl : req;

    // Pure Cache-First on startup: ZERO overseas network calls when cached!
    // Background updates are triggered later by the page via REFRESH_SHELL message.
    event.respondWith(
        caches.open(CACHE_NAME).then(async (cache) => {
            const cached = await cache.match(cacheKey);
            if (cached) {
                return cleanResponse(cached);
            }

            try {
                const res = await fetchWithTimeout(fetchTarget, null, 12000);
                if (res && res.ok && res.type === 'basic') {
                    const cleaned = await cleanResponse(res);
                    await cache.put(cacheKey, cleaned.clone());
                    return cleaned;
                }
                return cleanResponse(res);
            } catch (_) {
                if (isNavigation) {
                    const fallback = await cache.match(canonicalEntryUrl);
                    if (fallback) {
                        return cleanResponse(fallback);
                    }
                }
                return new Response('Offline', { status: 503 });
            }
        })
    );
});
