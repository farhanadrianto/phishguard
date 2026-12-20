'use strict';

const path = require('path');
const express = require('express');
const { analyzeEmail } = require('./detectionEngine');

const app = express();
const PORT = process.env.PORT || 3000;

const LIMITS = {
  sender: 254,
  subject: 200,
  body: 5000
};

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[A-Za-z]{2,}$/;

app.use(express.json({ limit: '32kb' }));
app.use(express.static(path.join(__dirname, 'public')));

/**
 * Validasi otoritatif di backend.
 * Mengembalikan objek error per field, atau null jika valid.
 */
function validatePayload(payload) {
  const fields = {};
  const source = payload && typeof payload === 'object' ? payload : {};

  for (const key of Object.keys(LIMITS)) {
    const value = source[key];
    if (typeof value !== 'string' || value.trim() === '') {
      fields[key] = `Field ${key} tidak boleh kosong.`;
    } else if (value.length > LIMITS[key]) {
      fields[key] = `Field ${key} maksimal ${LIMITS[key]} karakter.`;
    }
  }

  if (!fields.sender && !EMAIL_RE.test(source.sender.trim())) {
    fields.sender = 'Format alamat email tidak valid.';
  }

  return Object.keys(fields).length > 0 ? fields : null;
}

app.post('/api/analyze', (req, res) => {
  const fields = validatePayload(req.body);
  if (fields) {
    const firstKey = Object.keys(fields)[0];
    return res.status(400).json({
      success: false,
      error: {
        code: 'INVALID_INPUT',
        message: fields[firstKey],
        fields
      }
    });
  }

  try {
    const result = analyzeEmail({
      sender: req.body.sender.trim(),
      subject: req.body.subject.trim(),
      body: req.body.body
    });
    return res.json({ success: true, result });
  } catch (err) {
    console.error('Analyze error:', err.message);
    return res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Terjadi kesalahan pada server.'
      }
    });
  }
});

// Menangani JSON tidak valid dan payload melebihi batas agar selalu berbentuk JSON.
app.use((err, req, res, next) => {
  if (res.headersSent) {
    return next(err);
  }
  const isPayloadTooLarge = err.type === 'entity.too.large';
  const isBadJson = err.type === 'entity.parse.failed';

  if (isPayloadTooLarge) {
    return res.status(400).json({
      success: false,
      error: { code: 'INVALID_INPUT', message: 'Ukuran data melebihi batas yang diizinkan.' }
    });
  }
  if (isBadJson) {
    return res.status(400).json({
      success: false,
      error: { code: 'INVALID_INPUT', message: 'Format data yang dikirim tidak valid.' }
    });
  }
  console.error('Unhandled error:', err.message);
  return res.status(500).json({
    success: false,
    error: { code: 'INTERNAL_ERROR', message: 'Terjadi kesalahan pada server.' }
  });
});

app.listen(PORT, () => {
  console.log(`PHISHGUARD berjalan di http://localhost:${PORT}`);
});

module.exports = app;