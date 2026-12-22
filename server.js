const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json({ limit: '10mb' }));

app.use((req, res, next) => {
    res.header('Access-Control-Allow-Origin', '*');
    res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.header('Access-Control-Allow-Headers', 'Content-Type');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
});

const MASTER_KEY = process.env.MASTER_KEY
    || 'a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4';

const ALGORITHM = 'sha256';
const VERSION = 'BAB1';
const SEPARATOR = '|';

const tickets = new Map();       // ticketId → { payload, signature, ticketId, signedAt }
const attendance = [];           // Array of attendance records

function hmac(data) {
    return crypto.createHmac(ALGORITHM, MASTER_KEY)
        .update(data, 'utf8')
        .digest('base64url');
}

function constantTimeEquals(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
}

app.get('/', (req, res) => {
    res.json({
        name: 'Babati Conference Server',
        version: '1.0.0',
        status: 'running',
        tickets: tickets.size,
        attendance: attendance.length,
        endpoints: [
            'GET  /api/health',
            'POST /api/sign',
            'POST /api/verify',
            'POST /api/sync',
            'GET  /api/tickets',
            'GET  /api/attendance'
        ]
    });
});

app.get('/api/health', (req, res) => {
    res.json({
        status: 'ok',
        server: 'Babati Conference Server',
        version: '1.0.0',
        tickets: tickets.size,
        attendance: attendance.length,
        masterKeyPreview: MASTER_KEY.substring(0, 8) + '...',
        timestamp: Date.now()
    });
});

app.post('/api/sign', (req, res) => {
    const { ticketId } = req.body;

    if (!ticketId || typeof ticketId !== 'string') {
        return res.status(400).json({
            error: 'Missing or invalid ticketId'
        });
    }

    const data = `${VERSION}${SEPARATOR}${ticketId}`;
    const signature = hmac(data);
    const payload = `${data}${SEPARATOR}${signature}`;

    tickets.set(ticketId, {
        payload,
        signature,
        ticketId,
        signedAt: Date.now()
    });

    console.log(`[SIGN] ticketId=${ticketId} signature=${signature.substring(0, 16)}...`);

    res.json({ payload, signature });
});

app.post('/api/verify', (req, res) => {
    const { payload } = req.body;

    if (!payload || typeof payload !== 'string') {
        return res.status(400).json({ valid: false, reason: 'Missing payload' });
    }

    const parts = payload.split(SEPARATOR);
    if (parts.length !== 3) {
        return res.json({ valid: false, reason: `Invalid format (${parts.length}/3)` });
    }

    const [version, ticketId, actualSignature] = parts;

    if (version !== VERSION) {
        return res.json({ valid: false, reason: `Unknown version: ${version}` });
    }

    const data = `${version}${SEPARATOR}${ticketId}`;
    const expectedSignature = hmac(data);

    if (!constantTimeEquals(expectedSignature, actualSignature)) {
        return res.json({ valid: false, reason: 'Signature mismatch' });
    }

    res.json({ valid: true, ticketId });
});

app.post('/api/sync', (req, res) => {
    const { attendance: records } = req.body;

    if (!Array.isArray(records)) {
        return res.status(400).json({ error: 'attendance must be an array' });
    }

    let synced = 0;
    const errors = [];

    for (const rec of records) {
        if (!rec.id || !rec.ticketId || !rec.eventId || !rec.delegateId) {
            errors.push({ id: rec.id, reason: 'Missing required fields' });
            continue;
        }

        const existing = attendance.find(a => a.id === rec.id);
        if (existing) {
            synced++;
            continue;
        }

        attendance.push({
            id: rec.id,
            ticketId: rec.ticketId,
            eventId: rec.eventId,
            delegateId: rec.delegateId,
            scannedAt: rec.scannedAt,
            hourBucket: rec.hourBucket,
            scannerId: rec.scannerId,
            receivedAt: Date.now()
        });
        synced++;
    }

    console.log(`[SYNC] Received ${synced} records (total: ${attendance.length})`);

    res.json({
        synced,
        total: attendance.length,
        errors: errors.length > 0 ? errors : undefined
    });
});

app.get('/api/tickets', (req, res) => {
    res.json({
        count: tickets.size,
        tickets: Array.from(tickets.values())
    });
});

app.get('/api/attendance', (req, res) => {
    res.json({
        count: attendance.length,
        attendance
    });
});

const PORT = parseInt(process.env.PORT) || 3000;

app.listen(PORT, '0.0.0.0', () => {
    console.log('');
    console.log('  Babati Conference Server  ');
    console.log('');
    console.log(`   Listening on:     http://0.0.0.0:${PORT}`);
    console.log(`   Emulator URL:     http://10.0.2.2:${PORT}/`);
    console.log(`   Localhost URL:    http://localhost:${PORT}/`);
    console.log('');
    console.log(`   MASTER_KEY:       ${MASTER_KEY.substring(0, 16)}...`);
    console.log(`   ⚠️  Must match VERIFY_KEY in Android app`);
    console.log('');
    console.log('   Endpoints:');
    console.log(`     GET  /                — landing page`);
    console.log(`     GET  /api/health      — health check`);
    console.log(`     POST /api/sign        — sign a ticket`);
    console.log(`     POST /api/verify      — verify signature`);
    console.log(`     POST /api/sync        — receive attendance`);
    console.log(`     GET  /api/tickets     — list tickets (debug)`);
    console.log(`     GET  /api/attendance  — list attendance (debug)`);
    console.log('');
    console.log('   Press Ctrl+C to stop');
    console.log('');
});