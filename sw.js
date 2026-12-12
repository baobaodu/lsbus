const CACHE_NAME = 'lsbus-shell-v3';
const SHELL_ASSETS = [
    './',
    './index.html',
    './styles.css',
    './index.js',
    './manifest.json',
    './favicon.png',
];

self.addEventListener('install', (event) => {
    event.waitUntil(
        caches
            .open(CACHE_NAME)
            .then((cache) => cache.addAll(SHELL_ASSETS))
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

    const cacheKey = url.origin + url.pathname;

    // Start background network update synchronously so event.waitUntil is spec-compliant
    const networkUpdate = fetch(req)
        .then((res) => {
            if (res && res.ok && res.type === 'basic') {
                const clone = res.clone();
                return caches
                    .open(CACHE_NAME)
                    .then((cache) => cache.put(cacheKey, clone))
                    .then(() => res);
            }
            return res;
        })
        .catch(() => null);

    event.waitUntil(networkUpdate);

    // Stale-While-Revalidate: return local cache instantly (0ms), refresh in background
    event.respondWith(
        caches.open(CACHE_NAME).then(async (cache) => {
            const cached = await cache.match(cacheKey);
            if (cached) {
                return cached;
            }

            const networkRes = await networkUpdate;
            if (networkRes) {
                return networkRes;
            }

            if (req.mode === 'navigate') {
                const fallback = await cache.match('./index.html');
                if (fallback) {
                    return fallback;
                }
            }
            return new Response('Offline', { status: 503 });
        })
    );
});
