const CACHE_NAME = 'lsbus-shell-v4';
const SHELL_ASSETS = [
    './',
    './styles.css',
    './index.js',
    './manifest.json',
    './favicon.png',
];

/**
 * Safari/WebKit rejects cached or fetched Responses with `redirected === true`
 * when serving navigation requests ("Response served by service worker has redirections").
 * Reconstructing a Response strips the `redirected` flag cleanly.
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

self.addEventListener('install', (event) => {
    event.waitUntil(
        caches
            .open(CACHE_NAME)
            .then(async (cache) => {
                await Promise.all(
                    SHELL_ASSETS.map(async (asset) => {
                        const assetUrl = new URL(asset, self.location.href).href;
                        const res = await fetch(assetUrl, { cache: 'reload' });
                        if (res && res.ok) {
                            const cleaned = await cleanResponse(res);
                            await cache.put(assetUrl, cleaned);
                        }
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

self.addEventListener('fetch', (event) => {
    const req = event.request;
    if (req.method !== 'GET') {
        return;
    }

    const url = new URL(req.url);
    if (url.origin !== self.location.origin || url.pathname.endsWith('/sw.js')) {
        return;
    }

    const isNavigation = req.mode === 'navigate' || url.pathname.endsWith('/index.html');
    const canonicalEntryUrl = new URL('./', self.location.href).href;
    const cacheKey = isNavigation ? canonicalEntryUrl : (url.origin + url.pathname);
    const fetchTarget = isNavigation ? canonicalEntryUrl : req;

    // Start background network update synchronously so event.waitUntil is spec-compliant
    const networkUpdate = fetch(fetchTarget)
        .then(async (res) => {
            if (res && res.ok && res.type === 'basic') {
                const cleaned = await cleanResponse(res);
                const clone = cleaned.clone();
                const cache = await caches.open(CACHE_NAME);
                await cache.put(cacheKey, clone);
                return cleaned;
            }
            return cleanResponse(res);
        })
        .catch(() => null);

    event.waitUntil(networkUpdate);

    // Stale-While-Revalidate: return clean local cache instantly (0ms), refresh in background
    event.respondWith(
        caches.open(CACHE_NAME).then(async (cache) => {
            const cached = await cache.match(cacheKey);
            if (cached) {
                return cleanResponse(cached);
            }

            const networkRes = await networkUpdate;
            if (networkRes) {
                return cleanResponse(networkRes);
            }

            if (isNavigation) {
                const fallback = await cache.match(canonicalEntryUrl);
                if (fallback) {
                    return cleanResponse(fallback);
                }
            }
            return new Response('Offline', { status: 503 });
        })
    );
});
