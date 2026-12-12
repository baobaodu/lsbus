(function () {
    'use strict';

    // =========================================================================
    // 1. Constants & Presets (from BusModels.swift)
    // =========================================================================

    const FETCH_KEY = 'f7b2914081174a55bf563056fb25d3ae';
    const PROXY_BASE_URL = 'https://www.njlsgj.com/mobile/service/httpget';
    const ALL_ROUTES_URL_TPL = 'https://www.njlsgj.com/BusService/Query_AllRouteData/?timeStamp=${timestamp}&Random=${random}&SignKey=${signKey}';
    const STATION_URL_TPL = 'https://www.njlsgj.com/BusService/Query_RouteStatData/?RouteID=${RouteID}&timeStamp=${timestamp}&Random=${random}&SignKey=${signKey}';
    const CAR_URL_TPL = 'https://www.njlsgj.com/BusService/Query_ByStationIDReturnAll/?RouteID=${RouteID}&IsmainsubCombine=1&StationID=${StationID}&timeStamp=${timestamp}&Random=${random}&SignKey=${signKey}';
    const DISPLAN_URL_TPL = 'https://www.njlsgj.com/BusService/Query_LinemomentDisplan/?RouteID=${RouteID}&timeStamp=${timestamp}&Random=${random}&SignKey=${signKey}';

    const PRESET_LINES = [
        { code: 'line230', name: '230路', routeId: '203001', stationId1: '2016', stationId2: '166' },
        { code: 'line225', name: '225路', routeId: '202501', stationId1: '2016', stationId2: '166' },
        { code: 'lineNanLin', name: '南林大快线', routeId: '603201', stationId1: '84210430080027015000', stationId2: '08210430080106370000' },
        { code: 'line106', name: '106路', routeId: '100601', stationId1: '57201129075811296000', stationId2: '289' },
    ];

    const DEFAULT_WATCHED_STATIONS = [
        '市民之家', '康居路', '农科站', '金谷佳苑', '秀园西苑', '水岸康城东',
    ];

    const STORAGE_KEYS = {
        lastLine: 'lsbus.lastSelectedLineCode',
        lastSegmentsByLine: 'lsbus.lastSelectedSegmentsByLine',
        watchedStations: 'lsbus.watchedStationNames',
        savedLines: 'lsbus.savedLines',
    };

    const APP_VERSION = 'v2.0 (Web PWA)';

    // =========================================================================
    // 2. Built-in SHA-256 / HMAC-SHA256 & BusCrypto (Asia/Shanghai UTC+8)
    // =========================================================================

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

    // China Standard Time (Asia/Shanghai = UTC+8, no DST)
    function shanghaiParts(date) {
        const d = new Date(date.getTime() + 8 * 3600000);
        return {
            year: d.getUTCFullYear(),
            month: d.getUTCMonth() + 1,
            day: d.getUTCDate(),
            weekday: d.getUTCDay(), // 0 = Sunday .. 6 = Saturday
            hours: d.getUTCHours(),
            minutes: d.getUTCMinutes(),
            seconds: d.getUTCSeconds(),
        };
    }

    function pad2(n) {
        return n < 10 ? '0' + n : '' + n;
    }

    function formatTimestamp(date) {
        const p = shanghaiParts(date);
        return '' + p.year + pad2(p.month) + pad2(p.day) + pad2(p.hours) + pad2(p.minutes) + pad2(p.seconds);
    }

    function formatTimeHMS(date) {
        const p = shanghaiParts(date);
        return pad2(p.hours) + ':' + pad2(p.minutes) + ':' + pad2(p.seconds);
    }

    function formatTodayLabel(date) {
        const p = shanghaiParts(date);
        const weekdays = ['星期日', '星期一', '星期二', '星期三', '星期四', '星期五', '星期六'];
        return p.year + '年' + p.month + '月' + p.day + '日 ' + weekdays[p.weekday];
    }

    function shanghaiMinutesFromMidnight(date) {
        const p = shanghaiParts(date);
        return p.hours * 60 + p.minutes;
    }

    function makeSignPart(date) {
        const timestamp = formatTimestamp(date);
        const random = 100 + Math.floor(Math.random() * 900);
        const signKey = hmacSha256Hex(FETCH_KEY, timestamp + String(random));
        return { timestamp, random, signKey };
    }

    function encryptCode(code, date) {
        const p = shanghaiParts(date || new Date());
        let offset = p.day - p.weekday;
        if (offset <= 10) {
            offset += 7;
        }
        let encoded = '';
        for (let i = 0; i < code.length; i++) {
            encoded += String.fromCharCode(code.charCodeAt(i) + offset);
        }
        return encoded;
    }

    function parseServerDate(raw) {
        if (!raw || typeof raw !== 'string') return null;
        const trimmed = raw.trim();
        const m = trimmed.match(/^(\d{4})[-/](\d{1,2})[-/](\d{1,2})[T\s](\d{1,2}):(\d{1,2}):(\d{1,2})/);
        if (!m) return null;
        const iso = `${m[1]}-${pad2(+m[2])}-${pad2(+m[3])}T${pad2(+m[4])}:${pad2(+m[5])}:${pad2(+m[6])}+08:00`;
        const d = new Date(iso);
        return isNaN(d.getTime()) ? null : d;
    }

    // =========================================================================
    // 3. GeoCoordinate, PlannedDeparture & ETA Estimation Engine
    // =========================================================================

    function parseGeoCoordinate(pos) {
        if (!pos) return null;
        const lat = Number(pos.Latitude);
        const lon = Number(pos.Longitude);
        if (!Number.isFinite(lat) || !Number.isFinite(lon)) return null;
        if (lon > 117.0 && lon < 120.0 && lat > 30.0 && lat < 33.0) {
            return { latitude: lat, longitude: lon };
        }
        return null;
    }

    function haversineMeters(a, b) {
        const earthRadius = 6371000.0;
        const dLat = (b.latitude - a.latitude) * Math.PI / 180.0;
        const dLon = (b.longitude - a.longitude) * Math.PI / 180.0;
        const lat1 = a.latitude * Math.PI / 180.0;
        const lat2 = b.latitude * Math.PI / 180.0;
        const sinLat = Math.sin(dLat / 2);
        const sinLon = Math.sin(dLon / 2);
        const h = sinLat * sinLat + Math.cos(lat1) * Math.cos(lat2) * sinLon * sinLon;
        const c = 2 * Math.atan2(Math.sqrt(h), Math.sqrt(Math.max(0, 1 - h)));
        return earthRadius * c;
    }

    function parseMinutesFromMidnight(timeStr) {
        if (!timeStr) return null;
        const parts = timeStr.split(':');
        if (parts.length < 2) return null;
        const h = parseInt(parts[0], 10);
        const m = parseInt(parts[1], 10);
        if (isNaN(h) || isNaN(m) || h < 0 || h >= 24 || m < 0 || m >= 60) return null;
        return h * 60 + m;
    }

    function formatPlannedTime(timeStr) {
        const total = parseMinutesFromMidnight(timeStr);
        if (total === null) return timeStr;
        return pad2(Math.floor(total / 60)) + ':' + pad2(total % 60);
    }

    function estimateRoadDistanceMeters(stations, startIdx, endIdx, carCoordinate) {
        if (startIdx >= endIdx || startIdx < 0 || endIdx >= stations.length) return null;

        let totalStraightMeters = 0;
        let validLegs = 0;
        const totalLegs = endIdx - startIdx;

        for (let idx = startIdx; idx < endIdx; idx++) {
            const fromCoord = stations[idx].coordinate;
            const toCoord = stations[idx + 1].coordinate;
            if (!fromCoord || !toCoord) continue;

            const fullLeg = haversineMeters(fromCoord, toCoord);
            if (idx === startIdx && carCoordinate) {
                const carToNext = haversineMeters(carCoordinate, toCoord);
                totalStraightMeters += Math.min(carToNext, fullLeg);
            } else {
                totalStraightMeters += fullLeg;
            }
            validLegs += 1;
        }

        if (validLegs === 0) return null;
        const extrapolated = (totalStraightMeters * totalLegs) / validLegs;
        return extrapolated * 1.25;
    }

    function estimateTravelMinutes(stopsAway, roadMeters) {
        if (stopsAway <= 0) return 1;
        if (roadMeters !== null && roadMeters > 0) {
            const runningMinutes = roadMeters / 420.0;
            const dwellMinutes = Math.max(0, stopsAway - 1) * 0.35;
            return Math.max(1, Math.round(runningMinutes + dwellMinutes));
        }
        return Math.max(1, stopsAway * 2);
    }

    function nextPlannedDepartureIndex(segment, now) {
        if (!segment.plannedDepartures || segment.plannedDepartures.length === 0) return -1;
        const nowMin = shanghaiMinutesFromMidnight(now);
        return segment.plannedDepartures.findIndex((dep) => dep.minutesFromMidnight !== null && dep.minutesFromMidnight > nowMin);
    }

    function nextPlannedDeparture(segment, now) {
        const idx = nextPlannedDepartureIndex(segment, now);
        if (idx < 0) return null;
        const dep = segment.plannedDepartures[idx];
        const nowMin = shanghaiMinutesFromMidnight(now);
        return {
            index: idx,
            timeString: dep.formattedTime,
            waitMinutes: dep.minutesFromMidnight - nowMin,
            memo: dep.memo,
        };
    }

    function nextBusEstimate(segment, targetIndex, now) {
        const stations = segment.stations;
        if (targetIndex < 0 || targetIndex >= stations.length) return { type: 'noBus' };

        let best = null;
        for (const car of segment.cars) {
            if (car.departureState === 0) continue;
            const carIndex = stations.findIndex((st) => st.id === car.stationId);
            if (carIndex < 0) continue;

            if (carIndex === targetIndex) {
                if (car.leaveOrStop === 0) {
                    return { type: 'arrived', carName: car.name };
                }
                continue;
            }

            if (carIndex < targetIndex) {
                const stopsAway = targetIndex - carIndex;
                if (!best || stopsAway < best.stopsAway) {
                    best = { car, carIndex, stopsAway };
                }
            }
        }

        if (best) {
            const roadMeters = estimateRoadDistanceMeters(
                stations,
                best.carIndex,
                targetIndex,
                best.car.leaveOrStop === 1 ? best.car.coordinate : null
            );
            const minutes = estimateTravelMinutes(best.stopsAway, roadMeters);
            const isArrivingSoon = best.stopsAway === 1 && best.car.leaveOrStop === 1 && (roadMeters === null || roadMeters < 350);
            return {
                type: 'approaching',
                stopsAway: best.stopsAway,
                estimatedMinutes: isArrivingSoon ? 1 : minutes,
                isArrivingSoon,
                carName: best.car.name,
            };
        }

        const nextDep = nextPlannedDeparture(segment, now);
        if (nextDep) {
            const roadMeters = estimateRoadDistanceMeters(stations, 0, targetIndex, null);
            const travelMinutes = targetIndex === 0 ? 0 : estimateTravelMinutes(targetIndex, roadMeters);
            return {
                type: 'scheduled',
                departureTime: nextDep.timeString,
                stopsFromStart: targetIndex,
                estimatedMinutes: Math.max(1, nextDep.waitMinutes + travelMinutes),
            };
        }

        return { type: 'noBus' };
    }

    // =========================================================================
    // 4. BusAPIService (Ported from BusAPIService.swift)
    // =========================================================================

    function losslessStr(val) {
        if (val === null || val === undefined) return '';
        return String(val);
    }

    async function postProxy(serviceURL, now, signal) {
        const token = formatTimestamp(now) + '999999';
        const random = Math.random();
        const url = `${PROXY_BASE_URL}?token=${token}&_random=${random}&is_app_login=0`;

        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 15000);
        const onParentAbort = () => controller.abort();
        if (signal) {
            if (signal.aborted) {
                clearTimeout(timeoutId);
                throw new DOMException('Aborted', 'AbortError');
            }
            signal.addEventListener('abort', onParentAbort, { once: true });
        }

        try {
            const resp = await fetch(url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8' },
                body: 'url=' + encodeURIComponent(serviceURL),
                signal: controller.signal,
            });
            if (!resp.ok) {
                throw new Error(`网络请求失败 (HTTP ${resp.status})`);
            }
            const text = await resp.text();
            try {
                return JSON.parse(text);
            } catch (_) {
                throw new Error('服务器响应格式异常');
            }
        } catch (err) {
            if (err && err.name === 'AbortError') {
                if (signal && signal.aborted) throw err;
                throw new Error('请求超时，请检查网络后重试');
            }
            if (err instanceof TypeError) {
                throw new Error('网络连接失败，请稍后重试');
            }
            throw err;
        } finally {
            clearTimeout(timeoutId);
            if (signal) signal.removeEventListener('abort', onParentAbort);
        }
    }

    async function fetchAllRoutes() {
        const now = new Date();
        const sign = makeSignPart(now);
        const serviceURL = ALL_ROUTES_URL_TPL
            .replace('${timestamp}', sign.timestamp)
            .replace('${random}', String(sign.random))
            .replace('${signKey}', sign.signKey);

        const decoded = await postProxy(serviceURL, now);
        const rawList = (decoded && decoded.result && decoded.result.RouteList) || [];
        if (rawList.length === 0) {
            throw new Error('未获取到线路或车辆数据');
        }

        const seen = new Set();
        const items = [];
        for (const dto of rawList) {
            const trimmedId = losslessStr(dto.RouteID).trim();
            const trimmedName = losslessStr(dto.RouteName).trim();
            if (!trimmedId || !trimmedName) continue;
            const fullRouteId = trimmedId.length <= 4 ? trimmedId + '01' : trimmedId;
            if (seen.has(fullRouteId)) continue;
            seen.add(fullRouteId);
            items.push({ routeId: fullRouteId, name: trimmedName });
        }

        items.sort((a, b) => a.name.localeCompare(b.name, 'zh-CN', { numeric: true }));
        return items;
    }

    async function fetchRouteSegments(routeId, signal) {
        const now = new Date();
        const sign = makeSignPart(now);
        const encryptedRouteId = encryptCode(routeId, now);
        const serviceURL = STATION_URL_TPL
            .replace('${RouteID}', encryptedRouteId)
            .replace('${timestamp}', sign.timestamp)
            .replace('${random}', String(sign.random))
            .replace('${signKey}', sign.signKey);

        const decoded = await postProxy(serviceURL, now, signal);
        const route = decoded && decoded.result && decoded.result[0];
        if (!route || !Array.isArray(route.SegmentList)) {
            throw new Error('未获取到线路或车辆数据');
        }

        return route.SegmentList.map((seg) => ({
            id: losslessStr(seg.SegmentID),
            name: losslessStr(seg.SegmentName),
            stations: (seg.StationList || []).map((st) => ({
                id: losslessStr(st.StationID),
                name: losslessStr(st.StationName),
                coordinate: parseGeoCoordinate(st.StationPostion),
            })),
            cars: [],
            firstLastTimeStr: '',
            plannedDepartures: [],
        }));
    }

    async function fetchRealtimeCars(routeId, stationId, signal) {
        const now = new Date();
        const sign = makeSignPart(now);
        const encryptedRouteId = encryptCode(routeId, now);
        const encryptedStationId = encryptCode(stationId, now);
        const serviceURL = CAR_URL_TPL
            .replace('${RouteID}', encryptedRouteId)
            .replace('${StationID}', encryptedStationId)
            .replace('${timestamp}', sign.timestamp)
            .replace('${random}', String(sign.random))
            .replace('${signKey}', sign.signKey);

        const decoded = await postProxy(serviceURL, now, signal);
        const realtime = decoded && decoded.result && decoded.result[0];
        if (!realtime) {
            throw new Error('未获取到线路或车辆数据');
        }

        const cars = (realtime.RealtimeInfoList || []).map((bus) => {
            const arriveTime = losslessStr(bus.ArriveTime);
            const parts = arriveTime.split(' ');
            const leaveVal = parseInt(losslessStr(bus.LeaveOrStop), 10);
            const depVal = parseInt(losslessStr(bus.DepartureState), 10);
            const isLastVal = parseInt(losslessStr(bus.ISLast), 10);
            return {
                id: losslessStr(bus.BusID),
                name: losslessStr(bus.BusName),
                stationId: losslessStr(bus.StationID),
                stationName: losslessStr(bus.ArriveStaName),
                arriveTime,
                displayTime: parts.length >= 2 ? parts[1] : arriveTime,
                coordinate: parseGeoCoordinate(bus.BusPostion),
                leaveOrStop: isNaN(leaveVal) ? 1 : leaveVal,
                departureState: isNaN(depVal) ? 1 : depVal,
                forecastInfo: losslessStr(bus.ForeCastInfo1),
                isLastBus: isLastVal === 1,
            };
        });

        return {
            stationId: losslessStr(realtime.StationID),
            serverTime: parseServerDate(realtime.ServerTime),
            firstLastShiftInfo: losslessStr(realtime.FirtLastShiftInfo),
            cars,
        };
    }

    async function fetchPlannedDepartures(routeId, signal) {
        const now = new Date();
        const sign = makeSignPart(now);
        const encryptedRouteId = encryptCode(routeId, now);
        const serviceURL = DISPLAN_URL_TPL
            .replace('${RouteID}', encryptedRouteId)
            .replace('${timestamp}', sign.timestamp)
            .replace('${random}', String(sign.random))
            .replace('${signKey}', sign.signKey);

        const decoded = await postProxy(serviceURL, now, signal);
        const result = decoded && decoded.result;
        if (!result) return {};

        function parseList(items) {
            return (items || [])
                .map((item) => {
                    const rawTime = losslessStr(item.SendTime).trim();
                    if (!rawTime) return null;
                    const memo = losslessStr(item.Memo).trim();
                    return {
                        time: rawTime,
                        memo,
                        minutesFromMidnight: parseMinutesFromMidnight(rawTime),
                        formattedTime: formatPlannedTime(rawTime),
                    };
                })
                .filter(Boolean)
                .sort((a, b) => {
                    const am = a.minutesFromMidnight === null ? Infinity : a.minutesFromMidnight;
                    const bm = b.minutesFromMidnight === null ? Infinity : b.minutesFromMidnight;
                    return am - bm;
                });
        }

        const scheduleBySegmentId = {};
        if (result.SegupmID !== undefined && result.SegupmID !== null) {
            scheduleBySegmentId[losslessStr(result.SegupmID)] = parseList(result.SegupmList);
        }
        if (result.SegdownmID !== undefined && result.SegdownmID !== null) {
            scheduleBySegmentId[losslessStr(result.SegdownmID)] = parseList(result.SegdownmList);
        }
        return scheduleBySegmentId;
    }

    // =========================================================================
    // 5. Persistence Helpers (localStorage mirrors iOS UserDefaults)
    // =========================================================================

    function readJSON(key, fallback) {
        try {
            const raw = localStorage.getItem(key);
            if (!raw) return fallback;
            return JSON.parse(raw);
        } catch (_) {
            return fallback;
        }
    }

    function writeJSON(key, value) {
        try {
            localStorage.setItem(key, JSON.stringify(value));
        } catch (_) {}
    }

    function loadInitialLines() {
        const saved = readJSON(STORAGE_KEYS.savedLines, null);
        if (Array.isArray(saved) && saved.length > 0 && saved.every((x) => x && x.code && x.name && x.routeId)) {
            return saved;
        }
        return PRESET_LINES.map((l) => ({ ...l }));
    }

    function loadInitialWatched() {
        const saved = readJSON(STORAGE_KEYS.watchedStations, null);
        if (Array.isArray(saved)) {
            return new Set(saved.filter((s) => typeof s === 'string'));
        }
        return new Set(DEFAULT_WATCHED_STATIONS);
    }

    function getSavedSegmentId(lineCode) {
        const map = readJSON(STORAGE_KEYS.lastSegmentsByLine, {});
        return (map && typeof map === 'object') ? map[lineCode] || null : null;
    }

    function saveSegmentId(lineCode, segmentId) {
        if (!lineCode || !segmentId) return;
        const map = readJSON(STORAGE_KEYS.lastSegmentsByLine, {});
        if (map[lineCode] === segmentId) return;
        map[lineCode] = segmentId;
        writeJSON(STORAGE_KEYS.lastSegmentsByLine, map);
    }

    // =========================================================================
    // 6. State Store (mirrors BusViewModel.swift)
    // =========================================================================

    const initialLines = loadInitialLines();
    let initialSelectedCode = initialLines[0].code;
    try {
        const savedCode = localStorage.getItem(STORAGE_KEYS.lastLine);
        if (savedCode && initialLines.some((l) => l.code === savedCode)) {
            initialSelectedCode = savedCode;
        }
    } catch (_) {}

    const state = {
        lines: initialLines,
        selectedLineCode: initialSelectedCode,
        segments: [],
        selectedSegmentId: null,
        isLoading: true,
        isRefreshingCars: false,
        isLoadingTimetable: false,
        hasLoadedCarsForCurrentLine: false,
        errorMessage: null,
        refreshTime: null,
        refreshLocalTime: null,
        watchedStationNames: loadInitialWatched(),

        allRoutes: [],
        isLoadingAllRoutes: false,
        allRoutesError: null,

        activeSheet: null, // 'timetable' | 'addLine' | 'about' | null
        timetableSegmentId: null,
        addLineSearch: '',
        isReorderingLines: false,

        lineLoadAbort: null,
        autoRefreshTimer: null,
    };

    function getCurrentLine() {
        return state.lines.find((l) => l.code === state.selectedLineCode) || state.lines[0];
    }

    function getCurrentSegment() {
        return state.segments.find((s) => s.id === state.selectedSegmentId) || state.segments[0] || null;
    }

    function getFirstLastTimeStr() {
        const seg = getCurrentSegment();
        const info = seg ? seg.firstLastTimeStr : '';
        if (!info) return '首末班 加载中...';
        return info.replace(/--/g, ' – ').replace(/：/g, ' ');
    }

    function getRefreshTimeStr() {
        return state.refreshTime ? formatTimeHMS(state.refreshTime) : '--:--:--';
    }

    function resolveQueryStationIds(line, segments) {
        const resolved = [];
        for (let idx = 0; idx < segments.length; idx++) {
            const seg = segments[idx];
            const otherIds = new Set();
            for (let j = 0; j < segments.length; j++) {
                if (j === idx) continue;
                for (const st of segments[j].stations) {
                    otherIds.add(st.id);
                }
            }
            let picked = null;
            for (let k = seg.stations.length - 1; k >= 0; k--) {
                if (!otherIds.has(seg.stations[k].id)) {
                    picked = seg.stations[k].id;
                    break;
                }
            }
            if (!picked && seg.stations.length > 0) {
                picked = seg.stations[seg.stations.length - 1].id;
            }
            if (picked) resolved.push(picked);
        }
        if (resolved.length > 0) return resolved;
        return [line.stationId1, line.stationId2].filter(Boolean);
    }

    function saveLines() {
        writeJSON(STORAGE_KEYS.savedLines, state.lines);
    }

    function saveWatchedStations() {
        writeJSON(STORAGE_KEYS.watchedStations, Array.from(state.watchedStationNames).sort());
    }

    // =========================================================================
    // 7. Inline SVG Icon Factory (Replaces SF Symbols, zero external assets)
    // =========================================================================

    function svgIcon(name, size) {
        const s = size || 14;
        const paths = {
            plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
            refresh: '<path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/>',
            clock: '<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/>',
            timetable: '<rect x="3" y="4" width="18" height="17" rx="2.5"/><line x1="8" y1="2.5" x2="8" y2="6"/><line x1="16" y1="2.5" x2="16" y2="6"/><line x1="3" y1="9.5" x2="21" y2="9.5"/><path d="M12 13v3l2 1.5"/>',
            warning: '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" fill="currentColor" stroke="none"/><line x1="12" y1="9" x2="12" y2="13.5" stroke="#fff" stroke-width="2.2"/><circle cx="12" cy="17" r="1.1" fill="#fff" stroke="none"/>',
            busFill: '<path d="M4 6a3 3 0 0 1 3-3h10a3 3 0 0 1 3 3v10a2 2 0 0 1-2 2v1.5a1 1 0 0 1-2 0V18H8v1.5a1 1 0 0 1-2 0V18a2 2 0 0 1-2-2V6zm2.5 1v4.5h11V7h-11zM7.5 15a1.25 1.25 0 1 0 0-2.5 1.25 1.25 0 0 0 0 2.5zm9 0a1.25 1.25 0 1 0 0-2.5 1.25 1.25 0 0 0 0 2.5z" fill="currentColor" stroke="none"/>',
            busOutline: '<rect x="4" y="3" width="16" height="15" rx="3"/><line x1="4" y1="11" x2="20" y2="11"/><circle cx="8" cy="14.5" r="1" fill="currentColor"/><circle cx="16" cy="14.5" r="1" fill="currentColor"/><line x1="7" y1="18" x2="7" y2="21"/><line x1="17" y1="18" x2="17" y2="21"/>',
            xmark: '<line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/>',
            xmarkCircle: '<circle cx="12" cy="12" r="10" fill="currentColor" stroke="none"/><line x1="8.5" y1="8.5" x2="15.5" y2="15.5" stroke="var(--surface-muted)" stroke-width="2.2"/><line x1="15.5" y1="8.5" x2="8.5" y2="15.5" stroke="var(--surface-muted)" stroke-width="2.2"/>',
            search: '<circle cx="11" cy="11" r="7"/><line x1="20" y1="20" x2="16.2" y2="16.2"/>',
            check: '<polyline points="4 12.5 9.5 18 20 6.5"/>',
            star: '<polygon points="12 2.5 15.1 8.8 22 9.8 17 14.7 18.2 21.5 12 18.3 5.8 21.5 7 14.7 2 9.8 8.9 8.8 12 2.5" fill="currentColor" stroke="none"/>',
            shield: '<path d="M12 2.5 4.5 5.5v6c0 4.8 3.2 9.1 7.5 10.5 4.3-1.4 7.5-5.7 7.5-10.5v-6L12 2.5z" fill="currentColor" stroke="none"/>',
            infoCircle: '<circle cx="12" cy="12" r="10" fill="currentColor" stroke="none"/><line x1="12" y1="16.5" x2="12" y2="11" stroke="var(--surface)" stroke-width="2.2"/><circle cx="12" cy="7.8" r="1.2" fill="var(--surface)" stroke="none"/>',
            bars: '<line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/>',
            chevronUp: '<polyline points="6 15 12 9 18 15"/>',
            chevronDown: '<polyline points="6 9 12 15 18 9"/>',
            arrowDown: '<line x1="12" y1="5" x2="12" y2="19"/><polyline points="6 13 12 19 18 13"/>',
        };
        const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        svg.setAttribute('class', 'svg-icon');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('width', String(s));
        svg.setAttribute('height', String(s));
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '2.3');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('aria-hidden', 'true');
        svg.innerHTML = paths[name] || '';
        return svg;
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }

    function skeletonBlock(width, height, radius, variant) {
        const cls = 'skeleton-block' + (variant ? ' ' + variant : '');
        const b = el('div', cls);
        if (width) b.style.width = typeof width === 'number' ? width + 'px' : width;
        b.style.height = height + 'px';
        if (radius) b.style.borderRadius = radius + 'px';
        return b;
    }

    // =========================================================================
    // 8. DOM Elements & ViewModel Actions
    // =========================================================================

    const dom = {
        lineScroll: document.getElementById('lineScroll'),
        lineChips: document.getElementById('lineChips'),
        refreshBtn: document.getElementById('refreshBtn'),
        refreshBtnIcon: document.getElementById('refreshBtnIcon'),
        aboutBtn: document.getElementById('aboutBtn'),
        metaStrip: document.getElementById('metaStrip'),
        directionSwitcher: document.getElementById('directionSwitcher'),
        errorBannerSlot: document.getElementById('errorBannerSlot'),
        mainContent: document.getElementById('mainContent'),

        sheetBackdrop: document.getElementById('sheetBackdrop'),
        sheetPanel: document.getElementById('sheetPanel'),
        sheetContent: document.getElementById('sheetContent'),

        confirmBackdrop: document.getElementById('confirmBackdrop'),
        confirmTitle: document.getElementById('confirmTitle'),
        confirmMessage: document.getElementById('confirmMessage'),
        confirmCancelBtn: document.getElementById('confirmCancelBtn'),
        confirmOkBtn: document.getElementById('confirmOkBtn'),
    };

    let confirmCallback = null;

    function prefersReducedMotion() {
        return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    }

    function showConfirm(title, message, okLabel, onConfirm) {
        dom.confirmTitle.textContent = title;
        dom.confirmMessage.textContent = message;
        dom.confirmOkBtn.textContent = okLabel || '确定';
        confirmCallback = onConfirm;
        dom.confirmBackdrop.classList.remove('hidden');
        dom.confirmBackdrop.setAttribute('aria-hidden', 'false');
        requestAnimationFrame(() => {
            dom.confirmBackdrop.classList.add('open');
        });
    }

    function closeConfirm() {
        dom.confirmBackdrop.classList.remove('open');
        dom.confirmBackdrop.setAttribute('aria-hidden', 'true');
        confirmCallback = null;
        setTimeout(() => {
            if (!dom.confirmBackdrop.classList.contains('open')) {
                dom.confirmBackdrop.classList.add('hidden');
            }
        }, 200);
    }

    function selectLine(code) {
        if (code === state.selectedLineCode) return;
        state.selectedLineCode = code;
        try {
            localStorage.setItem(STORAGE_KEYS.lastLine, code);
        } catch (_) {}
        updateLineChipsActive(true);
        loadLineAndCars();
    }

    function selectSegment(segmentId, options) {
        if (!segmentId || segmentId === state.selectedSegmentId) return;
        const targetIdx = state.segments.findIndex((s) => s.id === segmentId);
        if (targetIdx < 0) return;
        state.selectedSegmentId = segmentId;
        saveSegmentId(state.selectedLineCode, segmentId);
        renderMetaStrip();
        updateDirectionSwitcherActive(targetIdx, false);

        const fromPagerScroll = options && options.fromPagerScroll;
        if (!fromPagerScroll) {
            const pager = dom.mainContent.querySelector('.route-pager');
            if (pager && pager.clientWidth > 0) {
                pager.scrollTo({
                    left: targetIdx * pager.clientWidth,
                    behavior: prefersReducedMotion() ? 'auto' : 'smooth',
                });
            }
        }
    }

    function toggleWatchedStation(name) {
        if (state.watchedStationNames.has(name)) {
            state.watchedStationNames.delete(name);
        } else {
            state.watchedStationNames.add(name);
        }
        saveWatchedStations();
        patchWatchedStationInPlace(name);
        if (state.activeSheet === 'about') {
            renderSheet();
        }
    }

    function resetWatchedStations() {
        state.watchedStationNames = new Set(DEFAULT_WATCHED_STATIONS);
        saveWatchedStations();
        renderMainContent({ preserveScroll: true });
        if (state.activeSheet === 'about') {
            renderSheet();
        }
    }

    function isLineAdded(routeId) {
        return state.lines.some((l) => l.routeId === routeId);
    }

    function addLine(item, selectImmediately) {
        const existing = state.lines.find((l) => l.routeId === item.routeId);
        if (existing) {
            if (selectImmediately) selectLine(existing.code);
            return;
        }
        const newLine = {
            code: 'route_' + item.routeId,
            name: item.name,
            routeId: item.routeId,
        };
        state.lines.push(newLine);
        saveLines();
        renderLineChips(false);
        if (selectImmediately) {
            selectLine(newLine.code);
        }
    }

    function removeLine(routeId) {
        if (state.lines.length <= 1) return;
        const idx = state.lines.findIndex((l) => l.routeId === routeId);
        if (idx < 0) return;
        const [removed] = state.lines.splice(idx, 1);
        saveLines();
        if (state.selectedLineCode === removed.code && state.lines.length > 0) {
            selectLine(state.lines[0].code);
        } else {
            renderLineChips(false);
        }
    }

    function moveLine(fromIndex, toIndex) {
        if (
            fromIndex === toIndex ||
            fromIndex < 0 ||
            toIndex < 0 ||
            fromIndex >= state.lines.length ||
            toIndex >= state.lines.length
        ) {
            return;
        }
        const [moved] = state.lines.splice(fromIndex, 1);
        state.lines.splice(toIndex, 0, moved);
        saveLines();
        renderLineChips(false);
    }

    function resetLinesToPresets() {
        state.lines = PRESET_LINES.map((l) => ({ ...l }));
        saveLines();
        if (!state.lines.some((l) => l.code === state.selectedLineCode)) {
            selectLine(state.lines[0].code);
        } else {
            renderLineChips(true);
        }
    }

    // ---- Async Data Loaders ----

    async function loadLineAndCars() {
        if (state.lineLoadAbort) {
            state.lineLoadAbort.abort();
        }
        const controller = new AbortController();
        state.lineLoadAbort = controller;

        const targetLine = getCurrentLine();
        state.isLoading = true;
        state.hasLoadedCarsForCurrentLine = false;
        state.errorMessage = null;
        state.segments = [];
        state.selectedSegmentId = null;
        renderAll();

        try {
            const fetchedSegments = await fetchRouteSegments(targetLine.routeId, controller.signal);
            if (state.selectedLineCode !== targetLine.code) return;

            state.segments = fetchedSegments;
            const savedId = getSavedSegmentId(targetLine.code);
            if (savedId && fetchedSegments.some((s) => s.id === savedId)) {
                state.selectedSegmentId = savedId;
            } else {
                state.selectedSegmentId = fetchedSegments.length > 0 ? fetchedSegments[0].id : null;
            }

            // Show station list immediately while cars & planned timetable load in parallel
            renderAll({ animateContent: true });

            const plannedPromise = fetchPlannedDepartures(targetLine.routeId, controller.signal).catch(() => null);
            await refreshCars(true, controller.signal);
            const plannedBySeg = await plannedPromise;

            if (state.selectedLineCode !== targetLine.code) return;
            if (plannedBySeg) {
                applyPlannedDepartures(plannedBySeg);
            }
            state.hasLoadedCarsForCurrentLine = true;
            state.isLoading = false;
            renderMetaStrip();
            renderErrorBanner();
            renderMainContent({ preserveScroll: true });
            if (state.activeSheet === 'timetable') {
                renderSheet();
            }
        } catch (err) {
            if (state.selectedLineCode !== targetLine.code) return;
            if (err && err.name === 'AbortError') return;
            state.isLoading = false;
            state.errorMessage = err && err.message ? err.message : '加载失败，请重试';
            renderAll();
        }
    }

    async function refreshCars(force, signal) {
        if (state.segments.length === 0) return;
        if (!force && state.refreshLocalTime && Date.now() - state.refreshLocalTime.getTime() <= 3000) {
            return;
        }

        const targetLine = getCurrentLine();
        const stationIds = resolveQueryStationIds(targetLine, state.segments);
        if (stationIds.length === 0) return;

        state.isRefreshingCars = true;
        renderRefreshButton();

        try {
            await Promise.all(
                stationIds.map(async (stationId) => {
                    const payload = await fetchRealtimeCars(targetLine.routeId, stationId, signal);
                    if (state.selectedLineCode !== targetLine.code) return;
                    applyRealtimePayload(payload);
                    renderMetaStrip();
                    renderMainContent({ preserveScroll: true });
                })
            );
            if (state.selectedLineCode === targetLine.code) {
                state.errorMessage = null;
            }
        } catch (err) {
            if (state.selectedLineCode !== targetLine.code) return;
            if (err && err.name === 'AbortError') return;
            state.errorMessage = err && err.message ? err.message : '实时车辆刷新失败';
        } finally {
            state.isRefreshingCars = false;
            renderRefreshButton();
            renderMetaStrip();
            renderErrorBanner();
            if (state.activeSheet === 'timetable') {
                renderSheet();
            }
        }
    }

    async function refreshPlannedDepartures() {
        const targetLine = getCurrentLine();
        state.isLoadingTimetable = true;
        if (state.activeSheet === 'timetable') renderSheet();

        try {
            const plannedBySeg = await fetchPlannedDepartures(targetLine.routeId);
            if (state.selectedLineCode === targetLine.code) {
                applyPlannedDepartures(plannedBySeg);
            }
        } catch (_) {
            // Keep empty state with retry button
        } finally {
            state.isLoadingTimetable = false;
            renderMainContent({ preserveScroll: true });
            if (state.activeSheet === 'timetable') renderSheet();
        }
    }

    async function loadAllRoutes(force) {
        if (!force && state.allRoutes.length > 0) return;
        state.isLoadingAllRoutes = true;
        state.allRoutesError = null;
        if (state.activeSheet === 'addLine') renderAddLineBody();

        try {
            state.allRoutes = await fetchAllRoutes();
        } catch (err) {
            state.allRoutesError = err && err.message ? err.message : '获取线路列表失败';
        } finally {
            state.isLoadingAllRoutes = false;
            if (state.activeSheet === 'addLine') {
                updateAddLineSubtitle();
                renderAddLineBody();
            }
        }
    }

    function applyPlannedDepartures(plannedBySeg) {
        for (const seg of state.segments) {
            if (plannedBySeg[seg.id]) {
                seg.plannedDepartures = plannedBySeg[seg.id];
            }
        }
    }

    function applyRealtimePayload(payload) {
        const seg = state.segments.find((s) => s.stations.some((st) => st.id === payload.stationId));
        if (seg) {
            seg.cars = payload.cars;
            seg.firstLastTimeStr = payload.firstLastShiftInfo;
        }
        if (payload.serverTime) {
            state.refreshTime = payload.serverTime;
        }
        state.refreshLocalTime = new Date();
        state.isLoading = false;
    }

    // =========================================================================
    // 9. Main View Renderers (Ported from ContentView.swift & SkeletonViews)
    // =========================================================================

    function renderAll(options) {
        renderLineChips(false);
        renderRefreshButton();
        renderMetaStrip();
        renderDirectionSwitcher();
        renderErrorBanner();
        renderMainContent(options);
    }

    function renderLineChips(scrollSelectedIntoView) {
        dom.lineChips.textContent = '';
        let activeBtn = null;

        for (const line of state.lines) {
            const isSelected = line.code === state.selectedLineCode;
            const btn = el('button', 'line-chip' + (isSelected ? ' active' : ''), line.name);
            btn.type = 'button';
            btn.dataset.lineCode = line.code;
            btn.setAttribute('role', 'tab');
            btn.setAttribute('aria-selected', String(isSelected));
            btn.addEventListener('click', () => selectLine(line.code));
            dom.lineChips.appendChild(btn);
            if (isSelected) activeBtn = btn;
        }

        const addBtn = el('button', 'line-chip add-btn');
        addBtn.type = 'button';
        addBtn.setAttribute('aria-label', '添加或管理公交线路');
        addBtn.appendChild(svgIcon('plus', 12));
        addBtn.appendChild(el('span', '', '添加'));
        addBtn.addEventListener('click', () => openSheet('addLine'));
        dom.lineChips.appendChild(addBtn);

        if (scrollSelectedIntoView && activeBtn) {
            requestAnimationFrame(() => {
                activeBtn.scrollIntoView({
                    behavior: prefersReducedMotion() ? 'auto' : 'smooth',
                    inline: 'center',
                    block: 'nearest',
                });
            });
        }
    }

    function updateLineChipsActive(scrollSelectedIntoView) {
        const chips = dom.lineChips.querySelectorAll('.line-chip[data-line-code]');
        if (chips.length !== state.lines.length) {
            renderLineChips(scrollSelectedIntoView);
            return;
        }
        let activeBtn = null;
        chips.forEach((btn) => {
            const isSelected = btn.dataset.lineCode === state.selectedLineCode;
            btn.classList.toggle('active', isSelected);
            btn.setAttribute('aria-selected', String(isSelected));
            if (isSelected) activeBtn = btn;
        });
        if (scrollSelectedIntoView && activeBtn) {
            requestAnimationFrame(() => {
                activeBtn.scrollIntoView({
                    behavior: prefersReducedMotion() ? 'auto' : 'smooth',
                    inline: 'center',
                    block: 'nearest',
                });
            });
        }
    }

    function renderRefreshButton() {
        dom.refreshBtnIcon.textContent = '';
        if (state.isRefreshingCars) {
            dom.refreshBtnIcon.appendChild(el('span', 'spinner'));
        } else {
            dom.refreshBtnIcon.appendChild(svgIcon('refresh', 14));
        }
    }

    function renderMetaStrip() {
        dom.metaStrip.textContent = '';

        if (state.isLoading && state.segments.length === 0) {
            dom.metaStrip.appendChild(skeletonBlock(126, 13, 4));
            dom.metaStrip.appendChild(skeletonBlock(56, 18, 9, 'pine'));
            dom.metaStrip.appendChild(el('div', 'meta-spacer'));
            dom.metaStrip.appendChild(skeletonBlock(68, 13, 4));
            return;
        }

        const flWrap = el('div', 'meta-first-last mono-num');
        flWrap.appendChild(svgIcon('clock', 12));
        flWrap.appendChild(el('span', 'meta-first-last-text', getFirstLastTimeStr()));
        dom.metaStrip.appendChild(flWrap);

        if (state.segments.length > 0) {
            const ttBtn = el('button', 'timetable-pill');
            ttBtn.type = 'button';
            ttBtn.appendChild(svgIcon('timetable', 11));
            ttBtn.appendChild(el('span', '', '时刻表'));
            ttBtn.addEventListener('click', () => openSheet('timetable'));
            dom.metaStrip.appendChild(ttBtn);
        }

        dom.metaStrip.appendChild(el('div', 'meta-spacer'));

        const seg = getCurrentSegment();
        if (seg) {
            const activeCount = seg.cars.filter((c) => c.departureState !== 0).length;
            if (activeCount > 0) {
                dom.metaStrip.appendChild(el('span', 'meta-active-count mono-num', activeCount + '辆在途'));
            }
        }

        const refWrap = el('div', 'meta-refresh mono-num');
        refWrap.appendChild(el('span', 'status-dot' + (state.errorMessage ? ' error' : '')));
        refWrap.appendChild(el('span', '', getRefreshTimeStr()));
        dom.metaStrip.appendChild(refWrap);
    }

    function positionSlidingRail(container, progress, tracking) {
        if (!container) return;
        const rail = container.querySelector('.dir-rail-indicator');
        const tabs = container.querySelectorAll('.dir-tab');
        if (!rail || tabs.length === 0) return;

        const maxIdx = tabs.length - 1;
        const clamped = Math.max(0, Math.min(maxIdx, progress));
        const lowIdx = Math.floor(clamped);
        const highIdx = Math.min(maxIdx, Math.ceil(clamped));
        const frac = clamped - lowIdx;

        const lowTab = tabs[lowIdx];
        const highTab = tabs[highIdx];
        const lowCenter = lowTab.offsetLeft + lowTab.offsetWidth / 2;
        const highCenter = highTab.offsetLeft + highTab.offsetWidth / 2;
        const centerX = lowCenter + (highCenter - lowCenter) * frac;
        const railWidth = rail.offsetWidth || 44;

        rail.classList.toggle('tracking', Boolean(tracking));
        rail.style.transform = `translateX(${centerX - railWidth / 2}px)`;
    }

    function updateDirectionSwitcherActive(activeIdx, tracking) {
        const tabs = dom.directionSwitcher.querySelectorAll('.dir-tab');
        tabs.forEach((tab, idx) => {
            tab.classList.toggle('active', idx === activeIdx);
        });
        positionSlidingRail(dom.directionSwitcher, activeIdx, tracking);
    }

    function renderDirectionSwitcher() {
        dom.directionSwitcher.textContent = '';

        if (state.segments.length === 0) {
            if (state.isLoading) {
                [92, 104].forEach((w) => {
                    const tab = el('div', 'dir-tab');
                    const sk = skeletonBlock(w, 15, 5);
                    sk.style.marginTop = '2px';
                    tab.appendChild(sk);
                    dom.directionSwitcher.appendChild(tab);
                });
                dom.directionSwitcher.appendChild(el('div', 'dir-rail-indicator skeleton'));
                requestAnimationFrame(() => positionSlidingRail(dom.directionSwitcher, 0, true));
            }
            return;
        }

        const selectedId = state.selectedSegmentId || state.segments[0].id;
        let selectedIdx = 0;
        state.segments.forEach((seg, idx) => {
            const isSelected = seg.id === selectedId;
            if (isSelected) selectedIdx = idx;
            const btn = el('button', 'dir-tab' + (isSelected ? ' active' : ''));
            btn.type = 'button';

            const label = el('div', 'dir-tab-label');
            label.appendChild(el('span', 'dir-prefix', '开往'));
            label.appendChild(el('span', 'dir-name', seg.name));
            btn.appendChild(label);

            btn.addEventListener('click', () => selectSegment(seg.id));
            dom.directionSwitcher.appendChild(btn);
        });

        dom.directionSwitcher.appendChild(el('div', 'dir-rail-indicator'));
        requestAnimationFrame(() => positionSlidingRail(dom.directionSwitcher, selectedIdx, true));
    }

    function renderErrorBanner() {
        dom.errorBannerSlot.textContent = '';
        if (!state.errorMessage) return;

        const banner = el('div', 'error-banner');
        const iconWrap = el('span', 'error-banner-icon');
        iconWrap.appendChild(svgIcon('warning', 14));
        banner.appendChild(iconWrap);
        banner.appendChild(el('span', 'error-banner-text', state.errorMessage));

        const retryBtn = el('button', 'error-retry-btn', '重试');
        retryBtn.type = 'button';
        retryBtn.addEventListener('click', () => {
            if (state.segments.length === 0) {
                loadLineAndCars();
            } else {
                refreshCars(true);
            }
        });
        banner.appendChild(retryBtn);
        dom.errorBannerSlot.appendChild(banner);
    }

    function buildSegmentCard(seg) {
        const card = el('div', 'route-card');
        card.dataset.segmentId = seg.id;
        const now = state.refreshTime || new Date();

        seg.stations.forEach((station, index) => {
            const isFirst = index === 0;
            const isLast = index === seg.stations.length - 1;
            const allCarsAtStation = seg.cars.filter((c) => c.stationId === station.id);
            const stoppedCars = allCarsAtStation.filter((c) => c.leaveOrStop === 0 || isLast);
            const enRouteCars = isLast ? [] : allCarsAtStation.filter((c) => c.leaveOrStop === 1);
            const isImportant = state.watchedStationNames.has(station.name);
            const estimate = isImportant ? nextBusEstimate(seg, index, now) : null;

            card.appendChild(
                buildStationRow({
                    segmentId: seg.id,
                    stationIndex: index,
                    station,
                    stoppedCars,
                    isImportant,
                    estimate,
                    isLoadingETA: !state.hasLoadedCarsForCurrentLine,
                    isFirst,
                    isLast,
                })
            );

            if (enRouteCars.length > 0) {
                card.appendChild(buildEnRouteRow(enRouteCars));
            }
        });

        return card;
    }

    function patchWatchedStationInPlace(stationName) {
        const now = state.refreshTime || new Date();
        const isImportant = state.watchedStationNames.has(stationName);

        dom.mainContent.querySelectorAll('.route-card[data-segment-id]').forEach((card) => {
            const seg = state.segments.find((s) => s.id === card.dataset.segmentId);
            if (!seg) return;

            card.querySelectorAll('.station-row').forEach((row) => {
                if (row.dataset.stationName !== stationName) return;
                const index = parseInt(row.dataset.stationIndex, 10);
                const station = seg.stations[index];
                if (!station) return;

                const isFirst = index === 0;
                const isLast = index === seg.stations.length - 1;
                const allCarsAtStation = seg.cars.filter((c) => c.stationId === station.id);
                const stoppedCars = allCarsAtStation.filter((c) => c.leaveOrStop === 0 || isLast);
                const estimate = isImportant ? nextBusEstimate(seg, index, now) : null;

                row.classList.toggle('watched', isImportant);
                row.setAttribute('aria-label', station.name + (isImportant ? '，已关注，轻点取消关注' : '，轻点关注'));

                // Update spine node smoothly
                const gutter = row.querySelector('.spine-gutter');
                if (gutter) {
                    const oldNode = gutter.querySelector('.node-bus, .node-watched, .node-terminal, .node-standard');
                    if (oldNode) oldNode.remove();
                    gutter.appendChild(buildSpineNode({ stoppedCars, isImportant, isFirst, isLast }));
                }

                // Update watched badge
                const titleRow = row.querySelector('.station-title-row');
                if (titleRow) {
                    const existingBadge = titleRow.querySelector('.watched-badge');
                    if (isImportant && !existingBadge) {
                        titleRow.appendChild(el('span', 'watched-badge', '关注'));
                    } else if (!isImportant && existingBadge) {
                        existingBadge.remove();
                    }
                }

                // Update ETA column
                const body = row.querySelector('.station-body');
                if (body) {
                    const oldEta = body.querySelector('.eta-col');
                    if (oldEta) oldEta.remove();
                    if (isImportant && !state.hasLoadedCarsForCurrentLine) {
                        body.appendChild(buildETASkeleton());
                    } else if (estimate) {
                        body.appendChild(buildETAColumn(estimate));
                    }
                }
            });
        });
    }

    function attachPullToRefresh(pageEl) {
        const ptr = el('div', 'ptr-indicator');
        const arrowSlot = el('span', 'ptr-arrow');
        arrowSlot.appendChild(svgIcon('arrowDown', 14));
        const label = el('span', '', '下拉刷新');
        ptr.appendChild(arrowSlot);
        ptr.appendChild(label);
        pageEl.prepend(ptr);

        let startY = 0;
        let startX = 0;
        let pulling = false;
        let pullDist = 0;
        let refreshing = false;

        pageEl.addEventListener('touchstart', (e) => {
            if (refreshing || e.touches.length !== 1 || pageEl.scrollTop > 0) return;
            startY = e.touches[0].clientY;
            startX = e.touches[0].clientX;
            pulling = true;
            pullDist = 0;
        }, { passive: true });

        pageEl.addEventListener('touchmove', (e) => {
            if (!pulling || refreshing || e.touches.length !== 1) return;
            const dy = e.touches[0].clientY - startY;
            const dx = Math.abs(e.touches[0].clientX - startX);
            if (dy <= 0 || dx > dy) {
                if (pullDist > 0) {
                    pullDist = 0;
                    ptr.style.height = '0px';
                    ptr.style.opacity = '0';
                }
                if (dy < -4 || dx > dy) pulling = false;
                return;
            }
            if (pageEl.scrollTop > 0) {
                pulling = false;
                return;
            }
            // Rubber-band resistance curve
            pullDist = Math.min(84, dy * 0.48);
            ptr.classList.add('pulling');
            ptr.style.height = pullDist + 'px';
            ptr.style.opacity = String(Math.min(1, pullDist / 45));
            const ready = pullDist >= 54;
            ptr.classList.toggle('ready', ready);
            label.textContent = ready ? '松开立即刷新' : '下拉刷新';
        }, { passive: true });

        const finishPull = async () => {
            if (!pulling) return;
            pulling = false;
            ptr.classList.remove('pulling');

            if (pullDist >= 54 && !refreshing) {
                refreshing = true;
                ptr.classList.remove('ready');
                ptr.style.height = '44px';
                ptr.style.opacity = '1';
                arrowSlot.textContent = '';
                arrowSlot.appendChild(el('span', 'spinner'));
                label.textContent = '正在刷新...';

                try {
                    await refreshCars(true);
                } finally {
                    refreshing = false;
                    ptr.style.height = '0px';
                    ptr.style.opacity = '0';
                    setTimeout(() => {
                        arrowSlot.textContent = '';
                        arrowSlot.appendChild(svgIcon('arrowDown', 14));
                        label.textContent = '下拉刷新';
                    }, 220);
                }
            } else {
                ptr.style.height = '0px';
                ptr.style.opacity = '0';
            }
            pullDist = 0;
        };

        pageEl.addEventListener('touchend', finishPull, { passive: true });
        pageEl.addEventListener('touchcancel', finishPull, { passive: true });
    }

    function renderMainContent(options) {
        const opts = options || {};

        if (state.isLoading && state.segments.length === 0) {
            dom.mainContent.textContent = '';
            dom.mainContent.appendChild(buildRouteSkeleton());
            return;
        }

        if (state.segments.length === 0) {
            dom.mainContent.textContent = '';
            dom.mainContent.appendChild(buildEmptyStationView());
            return;
        }

        // Preserve existing pager & scroll positions when only updating cars/ETA in place
        const existingPager = dom.mainContent.querySelector('.route-pager');
        if (
            opts.preserveScroll &&
            existingPager &&
            existingPager.dataset.lineCode === state.selectedLineCode &&
            existingPager.children.length === state.segments.length
        ) {
            state.segments.forEach((seg, idx) => {
                const page = existingPager.children[idx];
                const oldCard = page.querySelector('.route-card');
                if (seg.stations.length === 0) return;
                const newCard = buildSegmentCard(seg);
                if (oldCard) {
                    oldCard.replaceWith(newCard);
                }
            });
            return;
        }

        dom.mainContent.textContent = '';
        const pager = el('div', 'route-pager' + (opts.animateContent ? ' fade-in' : ''));
        pager.dataset.lineCode = state.selectedLineCode;

        state.segments.forEach((seg) => {
            const page = el('div', 'route-page');
            page.dataset.segmentId = seg.id;

            if (seg.stations.length === 0) {
                page.appendChild(buildEmptyStationView());
            } else {
                page.appendChild(buildSegmentCard(seg));
                page.appendChild(el('p', 'route-footer-tip', '轻点任意站点可关注 / 取消关注并显示预计到站'));
                attachPullToRefresh(page);
            }
            pager.appendChild(page);
        });

        let scrollEndTimer = null;
        pager.addEventListener('scroll', () => {
            const width = pager.clientWidth;
            if (!width || state.segments.length < 2) return;
            const progress = pager.scrollLeft / width;
            positionSlidingRail(dom.directionSwitcher, progress, true);

            const nearestIdx = Math.round(progress);
            const nearestSeg = state.segments[nearestIdx];
            if (nearestSeg && nearestSeg.id !== state.selectedSegmentId) {
                selectSegment(nearestSeg.id, { fromPagerScroll: true });
            }

            clearTimeout(scrollEndTimer);
            scrollEndTimer = setTimeout(() => {
                const finalIdx = Math.round(pager.scrollLeft / width);
                positionSlidingRail(dom.directionSwitcher, finalIdx, false);
            }, 90);
        }, { passive: true });

        dom.mainContent.appendChild(pager);

        // Jump instantly to saved/selected direction page on initial line render
        const selectedIdx = Math.max(0, state.segments.findIndex((s) => s.id === state.selectedSegmentId));
        if (selectedIdx > 0) {
            requestAnimationFrame(() => {
                pager.scrollLeft = selectedIdx * pager.clientWidth;
                positionSlidingRail(dom.directionSwitcher, selectedIdx, true);
            });
        }
    }

    function buildEmptyStationView() {
        const wrap = el('div', 'empty-state');
        const iconWrap = el('div', 'empty-icon');
        iconWrap.appendChild(svgIcon('busOutline', 38));
        wrap.appendChild(iconWrap);
        wrap.appendChild(el('p', 'empty-text', '暂未获取到该线路站点'));

        const btn = el('button', 'primary-btn', '重新加载');
        btn.type = 'button';
        btn.addEventListener('click', () => loadLineAndCars());
        wrap.appendChild(btn);
        return wrap;
    }

    function buildRouteSkeleton() {
        const specs = [
            { w: 96, watched: false },
            { w: 118, watched: false },
            { w: 82, watched: false },
            { w: 108, watched: false },
            { w: 104, watched: true },
            { w: 88, watched: true },
            { w: 126, watched: false },
            { w: 92, watched: false },
            { w: 78, watched: false },
            { w: 112, watched: false },
        ];

        const card = el('div', 'route-card');

        specs.forEach((spec, idx) => {
            const isFirst = idx === 0;
            const isLast = idx === specs.length - 1;
            const row = el('div', 'station-row' + (spec.watched ? ' watched' : ''));
            row.style.pointerEvents = 'none';

            const gutter = el('div', 'spine-gutter');
            gutter.appendChild(el('div', 'spine-line-top' + (isFirst ? ' clear' : ' skeleton-spine-line')));
            gutter.appendChild(el('div', 'spine-line-bottom' + (isLast ? ' clear' : ' skeleton-spine-line')));
            gutter.appendChild(el('div', 'skeleton-node' + (spec.watched ? ' watched' : '')));
            row.appendChild(gutter);

            const bodyWrap = el('div', 'station-body-wrap');
            const body = el('div', 'station-body');
            body.appendChild(skeletonBlock(spec.w, spec.watched ? 16 : 15, 6, spec.watched ? 'crimson' : ''));

            if (spec.watched) {
                const etaCol = el('div', 'eta-col');
                etaCol.style.gap = '5px';
                etaCol.appendChild(skeletonBlock(42, 18, 5, 'crimson'));
                etaCol.appendChild(skeletonBlock(54, 11, 4, 'crimson'));
                body.appendChild(etaCol);
            }

            bodyWrap.appendChild(body);
            row.appendChild(bodyWrap);
            card.appendChild(row);
        });

        // Gliding transit bus beacon
        const scanner = el('div', 'skeleton-scanner');
        const busHalo = el('div', 'node-bus');
        const busInner = el('div', 'node-bus-inner');
        busInner.style.width = '14px';
        busInner.style.height = '14px';
        busInner.appendChild(svgIcon('busFill', 8));
        busHalo.appendChild(busInner);
        scanner.appendChild(busHalo);
        card.appendChild(scanner);

        const scrollWrap = el('div', 'skeleton-scroll');
        scrollWrap.appendChild(card);
        return scrollWrap;
    }

    function buildSpineNode({ stoppedCars, isImportant, isFirst, isLast }) {
        if (stoppedCars.length > 0) {
            const busHalo = el('div', 'node-bus live');
            const busInner = el('div', 'node-bus-inner');
            busInner.appendChild(svgIcon('busFill', 9));
            busHalo.appendChild(busInner);
            return busHalo;
        }
        if (isImportant) return el('div', 'node-watched');
        if (isFirst || isLast) return el('div', 'node-terminal');
        return el('div', 'node-standard');
    }

    function buildETASkeleton() {
        const skCol = el('div', 'eta-col');
        skCol.style.gap = '5px';
        skCol.appendChild(skeletonBlock(44, 18, 5, 'crimson'));
        skCol.appendChild(skeletonBlock(56, 11, 4, 'crimson'));
        return skCol;
    }

    function buildStationRow({ segmentId, stationIndex, station, stoppedCars, isImportant, estimate, isLoadingETA, isFirst, isLast }) {
        const cls = 'station-row' + (isImportant ? ' watched' : '') + (isFirst || isLast ? ' terminal' : '');
        const row = el('div', cls);
        row.dataset.segmentId = segmentId || '';
        row.dataset.stationIndex = String(stationIndex);
        row.dataset.stationName = station.name;
        row.setAttribute('role', 'button');
        row.setAttribute('tabindex', '0');
        row.setAttribute('aria-label', station.name + (isImportant ? '，已关注，轻点取消关注' : '，轻点关注'));

        const toggle = () => toggleWatchedStation(station.name);
        row.addEventListener('click', toggle);
        row.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                toggle();
            }
        });

        // Spine & node
        const gutter = el('div', 'spine-gutter');
        gutter.appendChild(el('div', 'spine-line-top' + (isFirst ? ' clear' : '')));
        gutter.appendChild(el('div', 'spine-line-bottom' + (isLast ? ' clear' : '')));
        gutter.appendChild(buildSpineNode({ stoppedCars, isImportant, isFirst, isLast }));
        row.appendChild(gutter);

        // Station content
        const bodyWrap = el('div', 'station-body-wrap');
        const body = el('div', 'station-body');

        const left = el('div', 'station-left');
        const titleRow = el('div', 'station-title-row');
        titleRow.appendChild(el('span', 'station-name', station.name));
        if (isFirst) titleRow.appendChild(el('span', 'terminal-badge', '始'));
        else if (isLast) titleRow.appendChild(el('span', 'terminal-badge', '终'));
        if (isImportant) titleRow.appendChild(el('span', 'watched-badge', '关注'));
        left.appendChild(titleRow);

        if (stoppedCars.length > 0) {
            const busList = el('div', 'live-bus-list');
            for (const car of stoppedCars) {
                busList.appendChild(buildLiveBusTag(car, false));
            }
            left.appendChild(busList);
        }

        body.appendChild(left);

        if (isImportant && isLoadingETA) {
            body.appendChild(buildETASkeleton());
        } else if (estimate) {
            body.appendChild(buildETAColumn(estimate));
        }

        bodyWrap.appendChild(body);
        row.appendChild(bodyWrap);
        return row;
    }

    function buildEnRouteRow(cars) {
        const row = el('div', 'enroute-row');
        const gutter = el('div', 'spine-gutter');
        gutter.appendChild(el('div', 'spine-line-full'));

        const busHalo = el('div', 'node-bus live');
        const busInner = el('div', 'node-bus-inner');
        busInner.appendChild(svgIcon('busFill', 9));
        busHalo.appendChild(busInner);
        gutter.appendChild(busHalo);
        row.appendChild(gutter);

        const tags = el('div', 'enroute-tags');
        for (const car of cars) {
            tags.appendChild(buildLiveBusTag(car, true));
        }
        row.appendChild(tags);
        return row;
    }

    function buildLiveBusTag(car, isEnRoute) {
        const tag = el('div', 'live-bus-tag');
        tag.appendChild(el('span', 'live-bus-name', car.name));
        tag.appendChild(el('span', 'live-bus-state', isEnRoute ? '行驶中' : '已进站'));
        if (car.displayTime) {
            tag.appendChild(el('span', 'live-bus-time mono-num', car.displayTime));
        }
        return tag;
    }

    function buildETAColumn(estimate) {
        const col = el('div', 'eta-col');

        if (estimate.type === 'arrived') {
            col.appendChild(el('span', 'eta-arrived-main', '已到站'));
            col.appendChild(el('span', 'eta-sub', '可立即上车'));
        } else if (estimate.type === 'approaching') {
            if (estimate.isArrivingSoon) {
                col.appendChild(el('span', 'eta-soon-main', '即将到站'));
                col.appendChild(el('span', 'eta-soon-sub mono-num', '约 1 分钟'));
            } else {
                const stopsRow = el('div', 'eta-stops-row');
                stopsRow.appendChild(el('span', 'eta-stops-num mono-num', String(estimate.stopsAway)));
                stopsRow.appendChild(el('span', 'eta-stops-unit', '站'));
                col.appendChild(stopsRow);
                col.appendChild(el('span', 'eta-sub mono-num', '约 ' + estimate.estimatedMinutes + ' 分钟'));
            }
        } else if (estimate.type === 'scheduled') {
            const schedRow = el('div', 'eta-sched-row');
            schedRow.appendChild(el('span', 'eta-sched-time mono-num', estimate.departureTime));
            schedRow.appendChild(el('span', 'eta-sched-unit', '发车'));
            col.appendChild(schedRow);
            const subText = estimate.stopsFromStart === 0
                ? '约 ' + estimate.estimatedMinutes + ' 分钟'
                : '距始发' + estimate.stopsFromStart + '站 约' + estimate.estimatedMinutes + '分';
            col.appendChild(el('span', 'eta-sched-sub mono-num', subText));
        } else {
            col.appendChild(el('span', 'eta-nobus', '暂无车'));
        }

        return col;
    }

    // =========================================================================
    // 10. Bottom Sheets (Timetable / AddLine / About)
    // =========================================================================

    function openSheet(type) {
        state.activeSheet = type;
        if (type === 'timetable') {
            state.timetableSegmentId = state.selectedSegmentId || (state.segments[0] && state.segments[0].id) || null;
            const seg = state.segments.find((s) => s.id === state.timetableSegmentId) || state.segments[0];
            if (seg && seg.plannedDepartures.length === 0) {
                refreshPlannedDepartures();
            }
        } else if (type === 'addLine') {
            state.addLineSearch = '';
            state.isReorderingLines = false;
            loadAllRoutes(false);
        }

        dom.sheetPanel.style.transform = '';
        dom.sheetBackdrop.style.opacity = '';
        dom.sheetBackdrop.classList.remove('dragging');

        renderSheet();
        dom.sheetBackdrop.classList.remove('hidden');
        dom.sheetBackdrop.setAttribute('aria-hidden', 'false');
        requestAnimationFrame(() => {
            dom.sheetBackdrop.classList.add('open');
        });
    }

    function closeSheet() {
        if (!state.activeSheet) return;
        dom.sheetBackdrop.classList.remove('dragging');
        dom.sheetPanel.style.transform = '';
        dom.sheetBackdrop.style.opacity = '';
        dom.sheetBackdrop.classList.remove('open');
        dom.sheetBackdrop.setAttribute('aria-hidden', 'true');
        state.activeSheet = null;
        setTimeout(() => {
            if (!state.activeSheet) {
                dom.sheetBackdrop.classList.add('hidden');
                dom.sheetContent.textContent = '';
            }
        }, 300);
    }

    function setupSheetDragToDismiss() {
        let startY = 0;
        let startTime = 0;
        let dragging = false;
        let currentDy = 0;

        dom.sheetPanel.addEventListener('touchstart', (e) => {
            if (!state.activeSheet || e.touches.length !== 1) return;
            // Don't hijack drag when grabbing a reorder handle
            if (e.target.closest && e.target.closest('.reorder-handle')) return;
            const scrollEl = dom.sheetContent.querySelector('.sheet-scroll');
            const onHeaderOrGrabber = Boolean(e.target.closest && e.target.closest('.sheet-grabber-wrap, .sheet-header'));
            if (!onHeaderOrGrabber && scrollEl && scrollEl.scrollTop > 0) return;

            startY = e.touches[0].clientY;
            startTime = Date.now();
            dragging = true;
            currentDy = 0;
        }, { passive: true });

        dom.sheetPanel.addEventListener('touchmove', (e) => {
            if (!dragging || e.touches.length !== 1) return;
            const dy = e.touches[0].clientY - startY;
            if (dy <= 0) {
                if (currentDy > 0) {
                    currentDy = 0;
                    dom.sheetPanel.style.transform = 'translateY(0px)';
                    dom.sheetBackdrop.style.opacity = '1';
                }
                if (dy < -8) {
                    dragging = false;
                    dom.sheetBackdrop.classList.remove('dragging');
                }
                return;
            }
            currentDy = dy;
            dom.sheetBackdrop.classList.add('dragging');
            dom.sheetPanel.style.transform = `translateY(${dy}px)`;
            const progress = Math.min(1, dy / 340);
            dom.sheetBackdrop.style.opacity = String(Math.max(0.15, 1 - progress * 0.75));
        }, { passive: true });

        const endDrag = () => {
            if (!dragging) return;
            dragging = false;
            const elapsed = Math.max(1, Date.now() - startTime);
            const velocity = currentDy / elapsed; // px/ms

            dom.sheetBackdrop.classList.remove('dragging');
            if (currentDy > 110 || (currentDy > 40 && velocity > 0.45)) {
                closeSheet();
            } else {
                dom.sheetPanel.style.transform = '';
                dom.sheetBackdrop.style.opacity = '';
            }
            currentDy = 0;
        };

        dom.sheetPanel.addEventListener('touchend', endDrag, { passive: true });
        dom.sheetPanel.addEventListener('touchcancel', endDrag, { passive: true });
    }

    function renderSheet() {
        if (state.activeSheet === 'timetable') {
            renderTimetableSheet();
        } else if (state.activeSheet === 'addLine') {
            renderAddLineSheet();
        } else if (state.activeSheet === 'about') {
            renderAboutSheet();
        }
    }

    function buildSheetHeader(title, subtitle, rightButton) {
        const header = el('div', 'sheet-header');
        const titles = el('div', 'sheet-header-titles');
        titles.appendChild(el('h2', 'sheet-title', title));
        const sub = el('p', 'sheet-subtitle mono-num', subtitle);
        sub.id = 'sheetSubtitle';
        titles.appendChild(sub);
        header.appendChild(titles);

        if (rightButton) {
            header.appendChild(rightButton);
        } else {
            const closeBtn = el('button', 'sheet-close-btn');
            closeBtn.type = 'button';
            closeBtn.setAttribute('aria-label', '关闭');
            closeBtn.appendChild(svgIcon('xmark', 13));
            closeBtn.addEventListener('click', closeSheet);
            header.appendChild(closeBtn);
        }
        return header;
    }

    // ---- 10A. Timetable Sheet ----

    function formatWaitDuration(minutes) {
        if (minutes < 60) return minutes + '分钟后';
        const h = Math.floor(minutes / 60);
        const m = minutes % 60;
        return m === 0 ? h + '小时后' : h + '小时' + m + '分后';
    }

    function renderTimetableSheet() {
        dom.sheetContent.textContent = '';
        const line = getCurrentLine();
        const now = state.refreshTime || new Date();

        dom.sheetContent.appendChild(buildSheetHeader(line.name + ' 发车时刻表', formatTodayLabel(now)));

        const activeSeg = state.segments.find((s) => s.id === state.timetableSegmentId) || state.segments[0] || null;

        if (state.segments.length > 1) {
            const tabs = el('div', 'sheet-dir-tabs');
            let activeTabIdx = 0;
            state.segments.forEach((seg, idx) => {
                const isSelected = activeSeg && seg.id === activeSeg.id;
                if (isSelected) activeTabIdx = idx;
                const btn = el('button', 'dir-tab' + (isSelected ? ' active' : ''));
                btn.type = 'button';
                const label = el('div', 'dir-tab-label');
                label.appendChild(el('span', 'dir-prefix', '开往'));
                label.appendChild(el('span', 'dir-name', seg.name));
                btn.appendChild(label);
                btn.addEventListener('click', () => {
                    if (state.timetableSegmentId === seg.id) return;
                    state.timetableSegmentId = seg.id;
                    tabs.querySelectorAll('.dir-tab').forEach((t, i) => t.classList.toggle('active', i === idx));
                    positionSlidingRail(tabs, idx, false);
                    renderTimetableBody(seg);
                });
                tabs.appendChild(btn);
            });
            tabs.appendChild(el('div', 'dir-rail-indicator'));
            dom.sheetContent.appendChild(tabs);
            requestAnimationFrame(() => positionSlidingRail(tabs, activeTabIdx, true));
        }

        dom.sheetContent.appendChild(el('div', 'sheet-divider'));

        const bodyHost = el('div', 'sheet-content');
        bodyHost.id = 'timetableBodyHost';
        dom.sheetContent.appendChild(bodyHost);
        renderTimetableBody(activeSeg);
    }

    function renderTimetableBody(activeSeg) {
        const host = document.getElementById('timetableBodyHost');
        if (!host) return;
        host.textContent = '';
        const now = state.refreshTime || new Date();

        if (!activeSeg) {
            host.appendChild(buildTimetableEmpty());
            return;
        }

        if (state.isLoadingTimetable && activeSeg.plannedDepartures.length === 0) {
            host.appendChild(buildTimetableSkeleton());
            return;
        }

        if (activeSeg.plannedDepartures.length === 0) {
            host.appendChild(buildTimetableEmpty());
            return;
        }

        const scroll = el('div', 'sheet-scroll fade-in');
        const nextDep = nextPlannedDeparture(activeSeg, now);
        const nextIdx = nextDep ? nextDep.index : -1;
        const remainingCount = nextIdx >= 0 ? activeSeg.plannedDepartures.length - nextIdx : 0;

        // Summary card
        const summary = el('div', 'next-dep-card');
        const left = el('div');
        if (nextDep) {
            left.appendChild(el('div', 'next-dep-label', '下一班计划发车'));
            const timeRow = el('div', 'next-dep-time-row');
            timeRow.appendChild(el('span', 'next-dep-time mono-num', nextDep.timeString));
            timeRow.appendChild(el('span', 'next-dep-wait', formatWaitDuration(nextDep.waitMinutes)));
            left.appendChild(timeRow);
            if (nextDep.memo) {
                left.appendChild(el('div', 'next-dep-memo', '备注：' + nextDep.memo));
            }
        } else {
            left.appendChild(el('div', 'next-dep-label', '今日班次状态'));
            left.appendChild(el('div', 'next-dep-done', '今日计划班次已全部发车'));
        }
        summary.appendChild(left);

        const counts = el('div', 'next-dep-counts mono-num');
        counts.appendChild(el('span', 'next-dep-total', '共 ' + activeSeg.plannedDepartures.length + ' 班'));
        if (remainingCount > 0) {
            counts.appendChild(el('span', 'next-dep-rem', '剩余 ' + remainingCount + ' 班'));
        } else {
            const first = activeSeg.plannedDepartures[0].formattedTime;
            const last = activeSeg.plannedDepartures[activeSeg.plannedDepartures.length - 1].formattedTime;
            counts.appendChild(el('span', 'next-dep-rem', first + ' – ' + last));
        }
        summary.appendChild(counts);
        scroll.appendChild(summary);

        // 4-column grid
        const grid = el('div', 'timetable-grid');
        activeSeg.plannedDepartures.forEach((item, idx) => {
            let cellState = 'past';
            if (nextIdx >= 0) {
                if (idx === nextIdx) cellState = 'next';
                else if (idx > nextIdx) cellState = 'upcoming';
            }
            const cell = el('div', 'dep-cell ' + cellState);
            cell.appendChild(el('span', 'dep-cell-time mono-num', item.formattedTime));
            if (cellState === 'next') {
                cell.appendChild(el('span', 'dep-cell-memo', item.memo || '下一班'));
            } else if (item.memo) {
                cell.appendChild(el('span', 'dep-cell-memo', item.memo));
            }
            grid.appendChild(cell);
        });
        scroll.appendChild(grid);

        const note = el('p', 'sheet-hint', '发车计划来自公交调度系统，实际发车可能随路况微调。');
        note.style.textAlign = 'center';
        scroll.appendChild(note);
        host.appendChild(scroll);
    }

    function buildTimetableSkeleton() {
        const scroll = el('div', 'sheet-scroll');
        const card = el('div', 'next-dep-card');
        const left = el('div');
        left.style.display = 'flex';
        left.style.flexDirection = 'column';
        left.style.gap = '8px';
        left.appendChild(skeletonBlock(84, 12, 4));
        left.appendChild(skeletonBlock(132, 26, 7));
        card.appendChild(left);

        const right = el('div');
        right.style.display = 'flex';
        right.style.flexDirection = 'column';
        right.style.alignItems = 'flex-end';
        right.style.gap = '6px';
        right.appendChild(skeletonBlock(52, 14, 4));
        right.appendChild(skeletonBlock(64, 12, 4));
        card.appendChild(right);
        scroll.appendChild(card);

        const grid = el('div', 'timetable-grid');
        for (let i = 0; i < 16; i++) {
            grid.appendChild(skeletonBlock('100%', 46, 10));
        }
        scroll.appendChild(grid);
        return scroll;
    }

    function buildTimetableEmpty() {
        const wrap = el('div', 'empty-state');
        const icon = el('div', 'empty-icon');
        icon.appendChild(svgIcon('timetable', 34));
        wrap.appendChild(icon);
        wrap.appendChild(el('p', 'empty-text', '暂无当日计划发车时刻表'));
        const btn = el('button', 'primary-btn', '重新获取');
        btn.type = 'button';
        btn.addEventListener('click', () => refreshPlannedDepartures());
        wrap.appendChild(btn);
        return wrap;
    }

    // ---- 10B. Add / Manage Lines Sheet ----

    function getAddLineSubtitle() {
        if (state.isReorderingLines) {
            return '拖拽或点击箭头调整常用线路顺序';
        }
        return state.allRoutes.length === 0
            ? '已添加 ' + state.lines.length + ' 条常用线路'
            : '已添加 ' + state.lines.length + ' 条 · 共 ' + state.allRoutes.length + ' 条可查线路';
    }

    function updateAddLineSubtitle() {
        const sub = document.getElementById('sheetSubtitle');
        if (sub) sub.textContent = getAddLineSubtitle();
    }

    function renderAddLineSheet() {
        dom.sheetContent.textContent = '';

        let rightBtn = null;
        if (state.isReorderingLines) {
            rightBtn = el('button', 'sheet-done-btn', '完成');
            rightBtn.type = 'button';
            rightBtn.addEventListener('click', () => {
                state.isReorderingLines = false;
                renderAddLineSheet();
            });
        }

        dom.sheetContent.appendChild(
            buildSheetHeader(
                state.isReorderingLines ? '拖拽调整线路顺序' : '管理公交线路',
                getAddLineSubtitle(),
                rightBtn
            )
        );

        if (!state.isReorderingLines) {
            const barWrap = el('div', 'search-bar-wrap');
            const bar = el('div', 'search-bar');
            bar.appendChild(svgIcon('search', 15));

            const input = el('input', 'search-input');
            input.type = 'search';
            input.placeholder = '搜索线路名，如 201、340、Y5';
            input.value = state.addLineSearch;
            input.autocomplete = 'off';

            const clearBtn = el('button', 'search-clear-btn' + (state.addLineSearch ? '' : ' hidden'));
            clearBtn.type = 'button';
            clearBtn.setAttribute('aria-label', '清除搜索内容');
            clearBtn.appendChild(svgIcon('xmarkCircle', 16));
            clearBtn.addEventListener('click', () => {
                state.addLineSearch = '';
                input.value = '';
                clearBtn.classList.add('hidden');
                input.focus();
                renderAddLineBody();
            });

            input.addEventListener('input', () => {
                state.addLineSearch = input.value;
                clearBtn.classList.toggle('hidden', !state.addLineSearch);
                renderAddLineBody();
            });

            bar.appendChild(input);
            bar.appendChild(clearBtn);
            barWrap.appendChild(bar);
            dom.sheetContent.appendChild(barWrap);
        }

        dom.sheetContent.appendChild(el('div', 'sheet-divider'));

        const bodyContainer = el('div', 'sheet-scroll');
        bodyContainer.id = 'addLineBody';
        dom.sheetContent.appendChild(bodyContainer);
        renderAddLineBody();
    }

    function renderAddLineBody() {
        const container = document.getElementById('addLineBody');
        if (!container) return;
        container.textContent = '';

        if (state.isReorderingLines && state.lines.length > 1) {
            container.appendChild(buildReorderList());
            return;
        }

        const query = state.addLineSearch.trim().toLowerCase();
        if (!query) {
            container.appendChild(buildMyLinesCard());
        }
        container.appendChild(buildAllRoutesCard(query));
    }

    function buildMyLinesCard() {
        const card = el('div', 'sheet-card');
        const head = el('div', 'sheet-card-head');
        head.appendChild(el('h3', 'sheet-card-title', '我的线路'));

        const actions = el('div', 'sheet-card-actions');
        const resetBtn = el('button', 'text-btn', '恢复默认');
        resetBtn.type = 'button';
        resetBtn.addEventListener('click', () => {
            showConfirm(
                '恢复默认线路？',
                '将清空当前自定义线路及排序，恢复为初始默认线路。',
                '恢复默认',
                () => {
                    resetLinesToPresets();
                    updateAddLineSubtitle();
                    renderAddLineBody();
                }
            );
        });
        actions.appendChild(resetBtn);

        if (state.lines.length > 1) {
            const sortBtn = el('button', 'text-btn primary', '拖拽排序');
            sortBtn.type = 'button';
            sortBtn.addEventListener('click', () => {
                state.isReorderingLines = true;
                renderAddLineSheet();
            });
            actions.appendChild(sortBtn);
        }
        head.appendChild(actions);
        card.appendChild(head);

        card.appendChild(
            el('p', 'sheet-hint', state.lines.length > 1 ? '点击切换，拖拽调序，点 × 移除' : '点击切换线路')
        );

        const grid = el('div', 'my-lines-grid');
        let dragFromIdx = -1;

        state.lines.forEach((line, index) => {
            const isSelected = line.code === state.selectedLineCode;
            const chip = el('div', 'my-line-chip' + (isSelected ? ' active' : ''));
            chip.draggable = state.lines.length > 1;

            chip.addEventListener('dragstart', (e) => {
                dragFromIdx = index;
                chip.classList.add('dragging');
                if (e.dataTransfer) {
                    e.dataTransfer.effectAllowed = 'move';
                    e.dataTransfer.setData('text/plain', line.code);
                }
            });
            chip.addEventListener('dragend', () => {
                dragFromIdx = -1;
                chip.classList.remove('dragging');
                grid.querySelectorAll('.drag-over').forEach((n) => n.classList.remove('drag-over'));
            });
            chip.addEventListener('dragover', (e) => {
                e.preventDefault();
                if (dragFromIdx >= 0 && dragFromIdx !== index) {
                    chip.classList.add('drag-over');
                }
            });
            chip.addEventListener('dragleave', () => chip.classList.remove('drag-over'));
            chip.addEventListener('drop', (e) => {
                e.preventDefault();
                chip.classList.remove('drag-over');
                if (dragFromIdx >= 0 && dragFromIdx !== index) {
                    moveLine(dragFromIdx, index);
                    renderAddLineBody();
                }
            });

            const selBtn = el('button', 'my-line-select-btn', line.name);
            selBtn.type = 'button';
            selBtn.addEventListener('click', () => {
                selectLine(line.code);
                closeSheet();
            });
            chip.appendChild(selBtn);

            if (state.lines.length > 1) {
                const rmBtn = el('button', 'my-line-remove-btn');
                rmBtn.type = 'button';
                rmBtn.setAttribute('aria-label', '移除' + line.name);
                rmBtn.appendChild(svgIcon('xmark', 11));
                rmBtn.addEventListener('click', (e) => {
                    e.stopPropagation();
                    removeLine(line.routeId);
                    updateAddLineSubtitle();
                    renderAddLineBody();
                });
                chip.appendChild(rmBtn);
            }

            grid.appendChild(chip);
        });

        card.appendChild(grid);
        return card;
    }

    function buildReorderList() {
        const list = el('div', 'reorder-list');

        state.lines.forEach((line, index) => {
            const isSelected = line.code === state.selectedLineCode;
            const item = el('div', 'reorder-item' + (isSelected ? ' active' : ''));
            item.dataset.lineCode = line.code;

            const busIcon = el('span', 'reorder-bus-icon');
            busIcon.appendChild(svgIcon('busFill', 14));
            item.appendChild(busIcon);
            item.appendChild(el('span', 'reorder-name', line.name));

            const controls = el('div', 'reorder-controls');
            const upBtn = el('button', 'reorder-move-btn');
            upBtn.type = 'button';
            upBtn.disabled = index === 0;
            upBtn.setAttribute('aria-label', '上移' + line.name);
            upBtn.appendChild(svgIcon('chevronUp', 14));
            upBtn.addEventListener('click', () => {
                moveLine(index, index - 1);
                renderAddLineBody();
            });

            const downBtn = el('button', 'reorder-move-btn');
            downBtn.type = 'button';
            downBtn.disabled = index === state.lines.length - 1;
            downBtn.setAttribute('aria-label', '下移' + line.name);
            downBtn.appendChild(svgIcon('chevronDown', 14));
            downBtn.addEventListener('click', () => {
                moveLine(index, index + 1);
                renderAddLineBody();
            });

            const handle = el('span', 'reorder-handle');
            handle.setAttribute('aria-label', '按住拖拽调整' + line.name + '顺序');
            handle.appendChild(svgIcon('bars', 16));

            // Pointer-based drag reordering (works smoothly on iOS/Android touch & desktop mouse)
            handle.addEventListener('pointerdown', (e) => {
                e.preventDefault();
                handle.setPointerCapture(e.pointerId);

                let activeIdx = state.lines.findIndex((l) => l.code === line.code);
                if (activeIdx < 0) return;

                let originY = e.clientY;
                item.classList.add('touch-dragging');
                item.style.transform = 'scale(1.015)';

                const onMove = (ev) => {
                    const dy = ev.clientY - originY;
                    item.style.transform = `translateY(${dy}px) scale(1.015)`;

                    const rowHeight = item.offsetHeight || 48;
                    if (dy > rowHeight * 0.55 && activeIdx < state.lines.length - 1) {
                        const nextEl = item.nextElementSibling;
                        if (nextEl) {
                            list.insertBefore(nextEl, item);
                            moveLine(activeIdx, activeIdx + 1);
                            activeIdx += 1;
                            originY += rowHeight;
                            item.style.transform = `translateY(${ev.clientY - originY}px) scale(1.015)`;
                        }
                    } else if (dy < -rowHeight * 0.55 && activeIdx > 0) {
                        const prevEl = item.previousElementSibling;
                        if (prevEl) {
                            list.insertBefore(item, prevEl);
                            moveLine(activeIdx, activeIdx - 1);
                            activeIdx -= 1;
                            originY -= rowHeight;
                            item.style.transform = `translateY(${ev.clientY - originY}px) scale(1.015)`;
                        }
                    }
                };

                const onUp = () => {
                    handle.removeEventListener('pointermove', onMove);
                    handle.removeEventListener('pointerup', onUp);
                    handle.removeEventListener('pointercancel', onUp);
                    item.classList.remove('touch-dragging');
                    item.style.transform = '';
                    renderAddLineBody();
                };

                handle.addEventListener('pointermove', onMove);
                handle.addEventListener('pointerup', onUp);
                handle.addEventListener('pointercancel', onUp);
            });

            controls.appendChild(upBtn);
            controls.appendChild(downBtn);
            controls.appendChild(handle);
            item.appendChild(controls);
            list.appendChild(item);
        });

        return list;
    }

    function buildAllRoutesCard(query) {
        const card = el('div', 'sheet-card');
        const filtered = query
            ? state.allRoutes.filter(
                  (item) =>
                      item.name.toLowerCase().includes(query) ||
                      item.routeId.toLowerCase().includes(query)
              )
            : state.allRoutes;

        const head = el('div', 'sheet-card-head');
        head.appendChild(el('h3', 'sheet-card-title', query ? '搜索结果' : '全部线路'));
        if (filtered.length > 0) {
            head.appendChild(el('span', 'sheet-hint mono-num', filtered.length + ' 条'));
        }
        card.appendChild(head);

        if (state.isLoadingAllRoutes && state.allRoutes.length === 0) {
            const st = el('div', 'catalog-status row');
            st.appendChild(el('span', 'spinner lg'));
            st.appendChild(el('span', '', '正在获取全部公交线路...'));
            card.appendChild(st);
            return card;
        }

        if (state.allRoutesError && state.allRoutes.length === 0) {
            const st = el('div', 'catalog-status');
            st.appendChild(el('span', '', state.allRoutesError));
            const retry = el('button', 'primary-btn', '重新加载');
            retry.type = 'button';
            retry.addEventListener('click', () => loadAllRoutes(true));
            st.appendChild(retry);
            card.appendChild(st);
            return card;
        }

        if (filtered.length === 0) {
            const st = el('div', 'catalog-status');
            st.appendChild(el('span', '', '未找到匹配的公交线路'));
            card.appendChild(st);
            return card;
        }

        const list = el('div', 'catalog-list');
        for (const item of filtered) {
            const added = isLineAdded(item.routeId);
            const row = el('div', 'catalog-row' + (added ? ' added' : ''));

            const iconWrap = el('span', 'catalog-icon');
            iconWrap.appendChild(svgIcon('busFill', 12));
            row.appendChild(iconWrap);
            row.appendChild(el('span', 'catalog-name', item.name));

            const actionBtn = el('button', 'catalog-action-pill ' + (added ? 'added' : 'add'));
            actionBtn.type = 'button';
            actionBtn.appendChild(svgIcon(added ? 'check' : 'plus', 11));
            actionBtn.appendChild(el('span', '', added ? '已添加' : '添加'));

            const handleRowAction = () => {
                if (added) {
                    addLine(item, true);
                    closeSheet();
                } else {
                    addLine(item, false);
                    updateAddLineSubtitle();
                    renderAddLineBody();
                }
            };

            actionBtn.addEventListener('click', (e) => {
                e.stopPropagation();
                handleRowAction();
            });
            row.addEventListener('click', handleRowAction);
            row.appendChild(actionBtn);
            list.appendChild(row);
        }

        card.appendChild(list);
        return card;
    }

    // ---- 10C. About & Watched Stations Sheet ----

    function renderAboutSheet() {
        dom.sheetContent.textContent = '';
        dom.sheetContent.appendChild(buildSheetHeader('溧水实时公交', '版本 ' + APP_VERSION));
        dom.sheetContent.appendChild(el('div', 'sheet-divider'));

        const scroll = el('div', 'sheet-scroll');

        // Watched stations card
        const watchedCard = el('div', 'sheet-card');
        const wHead = el('div', 'sheet-card-head');
        const wTitle = el('h3', 'sheet-card-title');
        wTitle.appendChild(svgIcon('star', 14));
        wTitle.appendChild(el('span', '', '关注站点'));
        wHead.appendChild(wTitle);

        const resetBtn = el('button', 'text-btn primary', '恢复默认');
        resetBtn.type = 'button';
        resetBtn.addEventListener('click', () => {
            showConfirm(
                '恢复默认关注站点？',
                '将覆盖当前自定义的关注站点列表，恢复为初始默认关注站点。',
                '恢复默认',
                resetWatchedStations
            );
        });
        wHead.appendChild(resetBtn);
        watchedCard.appendChild(wHead);

        watchedCard.appendChild(
            el('p', 'sheet-desc', '在线路图中轻点任意站点即可关注或取消关注，已关注站点会高亮并显示预计到站时间。')
        );

        const sorted = Array.from(state.watchedStationNames).sort((a, b) => a.localeCompare(b, 'zh-CN'));
        if (sorted.length === 0) {
            watchedCard.appendChild(el('p', 'sheet-hint', '当前暂无关注站点'));
        } else {
            const grid = el('div', 'watched-grid');
            for (const name of sorted) {
                const btn = el('button', 'watched-pill-btn');
                btn.type = 'button';
                btn.setAttribute('aria-label', '取消关注' + name);
                btn.appendChild(el('span', '', name));
                btn.appendChild(svgIcon('xmark', 10));
                btn.addEventListener('click', () => toggleWatchedStation(name));
                grid.appendChild(btn);
            }
            watchedCard.appendChild(grid);
        }
        scroll.appendChild(watchedCard);

        // Privacy card
        const privacyCard = el('div', 'sheet-card');
        const pTitle = el('h3', 'sheet-card-title');
        pTitle.appendChild(svgIcon('shield', 14));
        pTitle.appendChild(el('span', '', '隐私说明'));
        privacyCard.appendChild(pTitle);
        privacyCard.appendChild(
            el(
                'p',
                'sheet-desc',
                '本应用无需登录、不请求定位权限，也不会收集或向第三方上传您的任何个人身份信息。您选择的线路、方向及关注站点仅保存在本机浏览器存储中。'
            )
        );
        scroll.appendChild(privacyCard);

        // Disclaimer card
        const disclaimerCard = el('div', 'sheet-card');
        const dTitle = el('h3', 'sheet-card-title');
        dTitle.appendChild(svgIcon('infoCircle', 14));
        dTitle.appendChild(el('span', '', '数据来源与免责声明'));
        disclaimerCard.appendChild(dTitle);
        disclaimerCard.appendChild(
            el(
                'p',
                'sheet-desc',
                '本应用为独立开发的非官方公共交通辅助查询工具，不隶属或代表任何公交运营公司。实时车辆位置及计划发车时刻来自公开公交调度查询服务，受网络和实际路况影响可能存在延迟，请以现场车辆运行为准。'
            )
        );
        scroll.appendChild(disclaimerCard);

        dom.sheetContent.appendChild(scroll);
    }

    // =========================================================================
    // 11. Auto-Refresh, Resize Rail Alignment & Lifecycle
    // =========================================================================

    function startAutoRefresh() {
        stopAutoRefresh();
        state.autoRefreshTimer = setInterval(() => {
            if (document.hidden) return;
            if (state.segments.length === 0) {
                loadLineAndCars();
            } else {
                refreshCars(false);
            }
        }, 5000);
    }

    function stopAutoRefresh() {
        if (state.autoRefreshTimer) {
            clearInterval(state.autoRefreshTimer);
            state.autoRefreshTimer = null;
        }
    }

    function init() {
        dom.refreshBtn.addEventListener('click', () => {
            if (state.segments.length === 0) {
                loadLineAndCars();
            } else {
                refreshCars(true);
            }
        });

        dom.aboutBtn.addEventListener('click', () => openSheet('about'));

        dom.sheetBackdrop.addEventListener('click', (e) => {
            if (e.target === dom.sheetBackdrop) closeSheet();
        });

        dom.confirmCancelBtn.addEventListener('click', closeConfirm);
        dom.confirmOkBtn.addEventListener('click', () => {
            const cb = confirmCallback;
            closeConfirm();
            if (cb) cb();
        });
        dom.confirmBackdrop.addEventListener('click', (e) => {
            if (e.target === dom.confirmBackdrop) closeConfirm();
        });

        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                if (!dom.confirmBackdrop.classList.contains('hidden')) {
                    closeConfirm();
                } else if (state.activeSheet) {
                    closeSheet();
                }
            }
        });

        setupSheetDragToDismiss();

        window.addEventListener('resize', () => {
            const curIdx = Math.max(0, state.segments.findIndex((s) => s.id === state.selectedSegmentId));
            positionSlidingRail(dom.directionSwitcher, curIdx, true);
            const pager = dom.mainContent.querySelector('.route-pager');
            if (pager && pager.clientWidth > 0) {
                pager.scrollLeft = curIdx * pager.clientWidth;
            }
            const sheetTabs = dom.sheetContent.querySelector('.sheet-dir-tabs');
            if (sheetTabs) {
                const sIdx = Math.max(0, state.segments.findIndex((s) => s.id === state.timetableSegmentId));
                positionSlidingRail(sheetTabs, sIdx, true);
            }
        });

        document.addEventListener('visibilitychange', () => {
            if (document.hidden) {
                stopAutoRefresh();
            } else {
                startAutoRefresh();
                if (state.segments.length === 0) {
                    loadLineAndCars();
                } else {
                    refreshCars(true);
                }
            }
        });

        renderLineChips(true);
        loadLineAndCars();
        startAutoRefresh();

        if ('serviceWorker' in navigator) {
            const registerSW = () => {
                navigator.serviceWorker.register('./sw.js').catch(() => {});
            };
            if (document.readyState === 'complete') {
                registerSW();
            } else {
                window.addEventListener('load', registerSW, { once: true });
            }
        }
    }

    init();
})();
