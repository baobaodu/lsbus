(function () {
    'use strict';

    // ---- Built-in SHA-256 & HMAC-SHA256 (zero external dependencies) ----
    const SHA256_K = new Uint32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]);

    function utf8ToBytes(str) {
        if (typeof TextEncoder !== 'undefined') {
            return new TextEncoder().encode(str);
        }
        const utf8 = unescape(encodeURIComponent(str));
        const bytes = new Uint8Array(utf8.length);
        for (let i = 0; i < utf8.length; i++) {
            bytes[i] = utf8.charCodeAt(i);
        }
        return bytes;
    }

    function sha256Bytes(data) {
        const len = data.length;
        const paddedLen = (((len + 9) + 63) >> 6) << 6;
        const buf = new Uint8Array(paddedLen);
        buf.set(data);
        buf[len] = 0x80;

        const view = new DataView(buf.buffer);
        const bitLenHigh = Math.floor(len / 0x20000000);
        const bitLenLow = (len << 3) >>> 0;
        view.setUint32(paddedLen - 8, bitLenHigh, false);
        view.setUint32(paddedLen - 4, bitLenLow, false);

        let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
        let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
        const w = new Uint32Array(64);

        for (let offset = 0; offset < paddedLen; offset += 64) {
            for (let i = 0; i < 16; i++) {
                w[i] = view.getUint32(offset + i * 4, false);
            }
            for (let i = 16; i < 64; i++) {
                const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^
                    ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
                const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^
                    ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
            }

            let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
            for (let i = 0; i < 64; i++) {
                const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
                const ch = (e & f) ^ (~e & g);
                const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
                const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const temp2 = (S0 + maj) >>> 0;

                h = g; g = f; f = e; e = (d + temp1) >>> 0;
                d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
            }

            h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
            h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
        }

        const out = new Uint8Array(32);
        const outView = new DataView(out.buffer);
        outView.setUint32(0, h0, false); outView.setUint32(4, h1, false);
        outView.setUint32(8, h2, false); outView.setUint32(12, h3, false);
        outView.setUint32(16, h4, false); outView.setUint32(20, h5, false);
        outView.setUint32(24, h6, false); outView.setUint32(28, h7, false);
        return out;
    }

    function hmacSha256Hex(key, message) {
        let keyBytes = utf8ToBytes(key);
        if (keyBytes.length > 64) {
            keyBytes = sha256Bytes(keyBytes);
        }
        const msgBytes = utf8ToBytes(message);
        const inner = new Uint8Array(64 + msgBytes.length);
        const outer = new Uint8Array(64 + 32);

        for (let i = 0; i < 64; i++) {
            const k = i < keyBytes.length ? keyBytes[i] : 0;
            inner[i] = k ^ 0x36;
            outer[i] = k ^ 0x5c;
        }
        inner.set(msgBytes, 64);
        outer.set(sha256Bytes(inner), 64);

        const digest = sha256Bytes(outer);
        let hex = '';
        for (let i = 0; i < digest.length; i++) {
            hex += digest[i].toString(16).padStart(2, '0');
        }
        return hex;
    }

    // ---- App configuration & state ----
    const CONFIG = {
        stationUrlTemplate: 'http://223.111.7.137:2001/BusService/Query_RouteStatData/?RouteID=${RouteID}&timeStamp=${timestamp}&Random=${random}&SignKey=${signKey}',
        carUrlTemplate: 'http://223.111.7.137:2001/BusService/Query_ByStationIDReturnAll/?RouteID=${RouteID}&IsmainsubCombine=1&StationID=${StationID}&timeStamp=${timestamp}&Random=${random}&SignKey=${signKey}',
        fetchKey: 'f7b2914081174a55bf563056fb25d3ae',
        lineList: [
            {
                code: 'line230',
                name: '230路',
                routeId: '203001',
                stationId1: '2016',
                stationId2: '166',
            },
            {
                code: 'line225',
                name: '225路',
                routeId: '202501',
                stationId1: '2016',
                stationId2: '166',
            },
            {
                code: 'lineNanLin',
                name: '南林大快线',
                routeId: '603201',
                stationId1: '84210430080027015000',
                stationId2: '08210430080106370000',
            },
            {
                code: 'line106',
                name: '106路',
                routeId: '100601',
                stationId1: '57201129075811296000', // 秋湖嘉苑
                stationId2: '289', // 城南站
            },
        ],
        importantStations: new Set(['市民之家', '康居路', '农科站', '金谷佳苑', '秀园西苑', '水岸康城东']),
    };

    const state = {
        refreshTime: null,
        refreshLocalTime: null,
        currentLineLocalCode: 'line230',
        segmentList: [],
        currentSegmentId: null,
        segmentListCache: {},
        initializing: true,
        errorMessage: '',
        lineSeq: 0,
    };

    // ---- DOM references ----
    const els = {
        refreshTime: document.getElementById('refreshTime'),
        refreshBtn: document.getElementById('refreshBtn'),
        lineTabs: document.getElementById('lineTabs'),
        loadingAlert: document.getElementById('loadingAlert'),
        infoAlert: document.getElementById('infoAlert'),
        stationTable: document.getElementById('stationTable'),
        segmentGroup: document.getElementById('segmentGroup'),
        stationBody: document.getElementById('stationBody'),
    };

    // ---- Utilities ----
    function dateFormat(fmt, date) {
        const o = {
            'M+': date.getMonth() + 1,
            'd+': date.getDate(),
            'h+': date.getHours(),
            'm+': date.getMinutes(),
            's+': date.getSeconds(),
            'q+': Math.floor((date.getMonth() + 3) / 3),
            'S': date.getMilliseconds(),
        };
        if (/(y+)/.test(fmt)) {
            fmt = fmt.replace(RegExp.$1, (date.getFullYear() + '').substr(4 - RegExp.$1.length));
        }
        for (const k in o) {
            if (new RegExp('(' + k + ')').test(fmt)) {
                fmt = fmt.replace(
                    RegExp.$1,
                    RegExp.$1.length === 1 ? o[k] : ('00' + o[k]).substr(('' + o[k]).length)
                );
            }
        }
        return fmt;
    }

    function encryptCode(code) {
        const now = new Date();
        let num = now.getDate() - now.getDay();
        if (num <= 10) {
            num += 7;
        }
        let encoded = '';
        for (let i = 0; i < code.length; i++) {
            encoded += String.fromCharCode(code[i].charCodeAt(0) + num);
        }
        return encoded;
    }

    function fetchSignPart() {
        const timestamp = dateFormat('yyyyMMddhhmmss', new Date());
        const random = parseInt(100 + Math.random() * 900, 10);
        const signKey = hmacSha256Hex(CONFIG.fetchKey, timestamp + random);
        return { timestamp, random, signKey };
    }

    function getCurrentLine() {
        return CONFIG.lineList.find((item) => item.code === state.currentLineLocalCode);
    }

    function getCurrentSegment() {
        return state.segmentList.find((seg) => seg.id === state.currentSegmentId);
    }

    function findSegmentByStationId(stationId) {
        return state.segmentList.find((seg) => seg.stationList.some((st) => st.id === stationId));
    }

    function getStationCarDesc(stationId, carList) {
        if (!stationId || !carList) {
            return '';
        }
        return carList
            .filter((o) => o.stationId === stationId)
            .map((o) => {
                const timePart = o.arriveTime ? (o.arriveTime.split(' ')[1] || o.arriveTime) : '';
                return '🚌 ' + o.name + ' ' + timePart;
            })
            .join('、');
    }

    async function doPost(serviceUrl) {
        const token = dateFormat('yyyyMMddhhmmss', new Date()) + '999999';
        const random = Math.random();
        const url =
            'https://www.njlsgj.com/mobile/service/httpget?token=' +
            token +
            '&_random=' +
            random +
            '&is_app_login=0';

        const resp = await fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
            },
            body: 'url=' + encodeURIComponent(serviceUrl),
        });
        if (!resp.ok) {
            throw new Error('HTTP ' + resp.status);
        }
        const text = await resp.text();
        return JSON.parse(text);
    }

    // ---- Rendering ----
    function renderTabs() {
        els.lineTabs.textContent = '';
        for (const line of CONFIG.lineList) {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'tab-item' + (line.code === state.currentLineLocalCode ? ' active' : '');
            btn.textContent = line.name;
            btn.setAttribute('role', 'tab');
            btn.setAttribute('aria-selected', String(line.code === state.currentLineLocalCode));
            btn.addEventListener('click', () => {
                if (state.currentLineLocalCode !== line.code) {
                    state.currentLineLocalCode = line.code;
                    renderTabs();
                    refreshLine();
                }
            });
            els.lineTabs.appendChild(btn);
        }
    }

    function renderSegments() {
        els.segmentGroup.textContent = '';
        for (const seg of state.segmentList) {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'radio-btn' + (seg.id === state.currentSegmentId ? ' active' : '');
            btn.textContent = seg.name;
            btn.setAttribute('role', 'radio');
            btn.setAttribute('aria-checked', String(seg.id === state.currentSegmentId));
            btn.addEventListener('click', () => {
                if (state.currentSegmentId !== seg.id) {
                    state.currentSegmentId = seg.id;
                    render();
                }
            });
            els.segmentGroup.appendChild(btn);
        }
    }

    function renderStations() {
        const segment = getCurrentSegment();
        const stations = segment ? segment.stationList : [];
        const carList = segment ? segment.carList : [];

        els.stationBody.textContent = '';
        const frag = document.createDocumentFragment();
        for (const st of stations) {
            const tr = document.createElement('tr');

            const tdName = document.createElement('td');
            const nameSpan = document.createElement('span');
            nameSpan.className = 'station-name' + (CONFIG.importantStations.has(st.name) ? ' important' : '');
            nameSpan.textContent = st.name;
            tdName.appendChild(nameSpan);

            const tdCar = document.createElement('td');
            const carSpan = document.createElement('span');
            carSpan.className = 'car-desc';
            carSpan.textContent = getStationCarDesc(st.id, carList);
            tdCar.appendChild(carSpan);

            tr.appendChild(tdName);
            tr.appendChild(tdCar);
            frag.appendChild(tr);
        }
        els.stationBody.appendChild(frag);
    }

    function render() {
        els.refreshTime.textContent = state.refreshTime ? state.refreshTime.toLocaleTimeString() : '';

        if (state.initializing) {
            els.loadingAlert.textContent = state.errorMessage || '加载中...';
            els.loadingAlert.classList.remove('hidden');
            els.infoAlert.classList.add('hidden');
            els.stationTable.classList.add('hidden');
            return;
        }

        const segment = getCurrentSegment();
        els.loadingAlert.classList.add('hidden');
        els.infoAlert.textContent = (segment && segment.firstLastTimeStr) || '首末班：';
        els.infoAlert.classList.remove('hidden');
        els.stationTable.classList.remove('hidden');

        renderSegments();
        renderStations();
    }

    // ---- Data fetching ----
    async function refreshLine() {
        const seq = ++state.lineSeq;
        const line = getCurrentLine();
        state.initializing = true;
        state.errorMessage = '';
        state.segmentList = [];
        state.currentSegmentId = null;
        render();

        const cached = state.segmentListCache[line.code];
        if (cached && cached.length > 0) {
            state.segmentList = cached.map((seg) => ({
                id: seg.id,
                name: seg.name,
                stationList: seg.stationList,
                carList: [],
                firstLastTimeStr: seg.firstLastTimeStr || '',
            }));
            state.currentSegmentId = state.segmentList[0].id;
            refreshCar(seq);
            return;
        }

        const signData = fetchSignPart();
        const url = CONFIG.stationUrlTemplate
            .replace('${timestamp}', signData.timestamp)
            .replace('${random}', signData.random)
            .replace('${signKey}', signData.signKey)
            .replace('${RouteID}', encryptCode(line.routeId));

        try {
            const res = await doPost(url);
            if (seq !== state.lineSeq) {
                return;
            }
            const route = res && res.result && res.result[0];
            if (!route || !route.SegmentList) {
                throw new Error('无效线路数据');
            }
            const segments = route.SegmentList.map((segment) => ({
                id: segment.SegmentID,
                name: segment.SegmentName,
                stationList: segment.StationList.map((o) => ({
                    id: o.StationID,
                    name: o.StationName,
                })),
                carList: [],
                firstLastTimeStr: '',
            }));
            state.segmentListCache[line.code] = segments;
            state.segmentList = segments;
            state.currentSegmentId = segments.length > 0 ? segments[0].id : null;
            refreshCar(seq);
        } catch (err) {
            if (seq !== state.lineSeq) {
                return;
            }
            state.errorMessage = '加载失败，点击右上角刷新重试';
            render();
        }
    }

    function refreshCar(expectedSeq) {
        const seq = typeof expectedSeq === 'number' ? expectedSeq : state.lineSeq;
        const line = getCurrentLine();
        if (!line || state.segmentList.length === 0) {
            return;
        }
        const signData = fetchSignPart();
        const stationIds = [line.stationId1, line.stationId2];

        stationIds.forEach(async (stationId) => {
            const carUrl = CONFIG.carUrlTemplate
                .replace('${timestamp}', signData.timestamp)
                .replace('${random}', signData.random)
                .replace('${signKey}', signData.signKey)
                .replace('${RouteID}', encryptCode(line.routeId))
                .replace('${StationID}', encryptCode(stationId));

            try {
                const res = await doPost(carUrl);
                if (seq !== state.lineSeq) {
                    return;
                }
                const realtime = res && res.result && res.result[0];
                if (!realtime) {
                    return;
                }
                const segment = findSegmentByStationId(realtime.StationID);
                if (!segment) {
                    return;
                }
                segment.carList = (realtime.RealtimeInfoList || []).map((o) => ({
                    id: o.BusID,
                    name: o.BusName,
                    stationId: o.StationID,
                    stationName: o.ArriveStaName,
                    arriveTime: o.ArriveTime,
                }));
                segment.firstLastTimeStr = realtime.FirtLastShiftInfo || '';
                state.refreshTime = realtime.ServerTime ? new Date(realtime.ServerTime) : new Date();
                state.refreshLocalTime = new Date();
                state.initializing = false;
                state.errorMessage = '';
                render();
            } catch (err) {
                if (seq !== state.lineSeq) {
                    return;
                }
                if (state.initializing) {
                    state.errorMessage = '车辆数据加载失败，稍后自动重试';
                    render();
                }
            }
        });
    }

    // ---- Bootstrap ----
    function init() {
        renderTabs();
        refreshLine();

        els.refreshBtn.addEventListener('click', () => {
            state.initializing = true;
            state.errorMessage = '';
            render();
            if (state.segmentList.length > 0) {
                refreshCar();
            } else {
                refreshLine();
            }
        });

        setInterval(() => {
            if (document.hidden) {
                return;
            }
            if (state.refreshLocalTime && Date.now() - state.refreshLocalTime.getTime() <= 3000) {
                return;
            }
            if (state.segmentList.length > 0) {
                refreshCar();
            } else {
                refreshLine();
            }
        }, 5000);

        document.addEventListener('visibilitychange', () => {
            if (document.hidden) {
                state.initializing = true;
                state.errorMessage = '';
                render();
            } else {
                state.initializing = true;
                state.errorMessage = '';
                render();
                if (state.segmentList.length > 0) {
                    refreshCar();
                } else {
                    refreshLine();
                }
            }
        });

        if ('serviceWorker' in navigator) {
            window.addEventListener('load', () => {
                navigator.serviceWorker.register('./sw.js').catch(() => {});
            });
        }
    }

    init();
})();
