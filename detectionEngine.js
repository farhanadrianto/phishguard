'use strict';

/**
 * PHISHGUARD Detection Engine
 * Rule-Based Detection: Keyword Matching, Pattern Matching,
 * URL Pattern Analysis, dan Risk Scoring.
 *
 * Tidak melakukan akses jaringan. URL hanya dianalisis sebagai teks.
 */

const CATEGORY_META = {
  urgency: { name: 'Urgency Detection', weight: 20 },
  personal: { name: 'Personal Information Request', weight: 30 },
  url: { name: 'Suspicious URL Detection', weight: 25 },
  sender: { name: 'Sender Analysis', weight: 25 }
};

const LEVEL_THRESHOLDS = { low: 30, medium: 60 };

const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly'];
const SPECIAL_TLDS = ['.test', '.invalid', '.example', '.local'];
const IMPERSONATION_TOKENS = ['admin', 'security', 'support', 'no-reply', 'verifikasi'];
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[A-Za-z]{2,}$/;

const RULES = {
  urgency: [
    {
      id: 'U1',
      label: 'Kata urgensi tinggi',
      weight: 14,
      keywords: ['segera', 'mendesak', 'darurat', 'urgent', 'tindakan diperlukan', 'verifikasi sekarang', 'klik segera', 'sesegera mungkin', 'immediately', 'harap segera', 'tindakan cepat', 'respon cepat'],
      explanation: 'Email mendesak penerima untuk segera bertindak tanpa berpikir.'
    },
    {
      id: 'U2',
      label: 'Ancaman pada akun',
      weight: 14,
      keywords: ['diblokir', 'ditangguhkan', 'dibekukan', 'akun akan ditutup', 'suspended', 'blocked', 'akan dinonaktifkan', 'terancam ditutup', 'penangguhan akun', 'pemblokiran', 'dinonaktifkan', 'akan dihapus'],
      explanation: 'Email mengancam pemblokiran, penangguhan, atau penghapusan akun.'
    },
    {
      id: 'U3',
      label: 'Batas waktu ketat',
      weight: 10,
      keywords: ['dalam 24 jam', 'dalam 48 jam', 'hari terakhir', 'batas waktu', 'sebelum pukul', 'deadline', 'habis masa berlaku', 'expired', 'kadaluarsa', 'hingga hari ini', 'berakhir hari ini', 'maksimal besok'],
      explanation: 'Email memberi batas waktu ketat yang memicu rasa panik dan mendorong tindakan cepat.'
    },
    {
      id: 'U4',
      label: 'Permintaan pembaruan/konfirmasi',
      weight: 10,
      keywords: ['perlu diperbarui', 'pembaruan akun', 'pembaruan informasi', 'konfirmasi data', 'konfirmasi identitas', 'update data', 'verifikasi ulang', 'aktivitas mencurigakan terdeteksi', 'aktivitas tidak biasa', 'login tidak dikenal', 'perangkat baru'],
      explanation: 'Email meminta pembaruan atau konfirmasi data akun melalui tautan, pola umum pengumpulan kredensial.'
    }
  ],
  personal: [
    {
      id: 'P1',
      label: 'Permintaan kata sandi',
      weight: 18,
      keywords: ['password', 'kata sandi', 'sandi', 'masukkan password', 'ketik password', 'konfirmasi password', 'reset password', 'ganti password', 'ubah password'],
      explanation: 'Email meminta kata sandi, yang tidak pernah diminta oleh layanan resmi melalui email.'
    },
    {
      id: 'P2',
      label: 'Permintaan kode rahasia',
      weight: 16,
      keywords: ['pin', 'otp', 'kode otp', 'kode verifikasi', 'token', 'kode keamanan', 'kode sms', 'kode autentikasi', '2fa', 'two factor', 'masukkan kode', 'ketik kode'],
      explanation: 'Email meminta kode rahasia sekali pakai, yang tidak pernah diminta via email oleh layanan sah.'
    },
    {
      id: 'P3',
      label: 'Permintaan data pribadi/finansial',
      weight: 16,
      keywords: ['nomor rekening', 'nik', 'nomor kartu', 'cvv', 'cvc', 'data pribadi', 'nomor kartu kredit', 'kartu kredit', 'kartu debit', 'tanggal kadaluarsa', 'expired date', 'transfer', 'pembayaran segera', 'nomor identitas', 'ktp', 'sim', 'paspor'],
      explanation: 'Email meminta data pribadi atau finansial sensitif yang tidak seharusnya diminta via email.'
    },
    {
      id: 'P4',
      label: 'Iming-iming hadiah/bonus',
      weight: 12,
      keywords: ['selamat anda menang', 'anda memenangkan', 'hadiah', 'bonus', 'klaim sekarang', 'pemenang', 'undian', 'beruntung', 'gratis', 'lucky draw', 'anda terpilih', 'mendapatkan hadiah'],
      explanation: 'Email menjanjikan hadiah, bonus, atau kemenangan untuk memancing data atau tindakan.'
    }
  ]
};

const URL_RULES = [
  { id: 'R1', label: 'Tautan tanpa HTTPS', weight: 8, explanation: 'Tautan tidak menggunakan HTTPS.' },
  { id: 'R2', label: 'Host berupa alamat IP', weight: 12, explanation: 'Host berupa alamat IP, bukan nama domain wajar.' },
  { id: 'R3', label: 'Layanan pemendek URL', weight: 10, explanation: 'URL memakai layanan pemendek yang menyembunyikan tujuan asli.' },
  { id: 'R4', label: 'Struktur domain tidak wajar', weight: 7, explanation: 'Struktur domain berlapis tidak wajar dan berpotensi menyesatkan.' },
  { id: 'R5', label: 'Banyak tautan', weight: 6, explanation: 'Email memuat banyak tautan, pola umum kampanye phishing.' }
];

const SENDER_RULES = [
  { id: 'S1', label: 'Format email tidak valid', weight: 15, explanation: 'Alamat pengirim tidak berformat email yang sah.' },
  { id: 'S2', label: 'Domain khusus/uji', weight: 6, explanation: 'Domain pengirim memakai TLD khusus/uji, bukan domain publik.' },
  { id: 'S3', label: 'Nama meniru peran resmi', weight: 8, explanation: 'Nama pengirim meniru peran resmi, pola umum penipuan. Sifatnya indikatif, bukan bukti.' },
  { id: 'S4', label: 'Nama domain dibuat-buat', weight: 6, explanation: 'Nama domain tampak dibuat-buat. Sifatnya indikatif, bukan bukti.' }
];

const RECOMMENDATIONS = {
  Tinggi: [
    'Jangan membalas email ini dan jangan mengklik tautan di dalamnya.',
    'Jangan menyerahkan kata sandi, PIN, OTP, CVV, maupun data pribadi/finansial.',
    'Hapus email dan laporkan ke tim keamanan/IT kampus atau penyedia layanan.',
    'Verifikasi hanya melalui kanal resmi yang Anda ketahui sendiri.'
  ],
  Sedang: [
    'Verifikasi informasi melalui kanal resmi (telepon atau situs resmi institusi).',
    'Periksa kembali alamat pengirim dengan teliti sebelum bertindak.',
    'Jangan menyerahkan data sensitif sebelum status email terverifikasi.',
    'Waspadai tawaran hadiah atau bonus yang tidak Anda ikuti.'
  ],
  Rendah: [
    'Tidak ditemukan indikator kuat, namun tetap periksa konteks pengirim.',
    'Jangan menyerahkan informasi sensitif melalui email.',
    'Verifikasi pengirim jika ada permintaan tindakan.'
  ],
  TanpaIndikator: [
    'Tidak ada indikator mencurigakan yang terdeteksi, tetapi ini bukan jaminan email aman.',
    'Lakukan pemeriksaan manual terhadap konteks, lampiran, dan tautan sebelum bertindak.'
  ]
};

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function keywordRegex(keyword) {
  return new RegExp(`(?<![A-Za-z0-9])${escapeRegex(keyword)}(?![A-Za-z0-9])`, 'i');
}

function matchKeywordRules(text, rules) {
  const findings = [];
  for (const rule of rules) {
    const matches = rule.keywords.filter((keyword) => keywordRegex(keyword).test(text));
    if (matches.length > 0) {
      findings.push({
        ruleId: rule.id,
        label: rule.label,
        weight: rule.weight,
        matches,
        explanation: rule.explanation
      });
    }
  }
  return findings;
}

function extractUrls(text) {
  const raw = text.match(/https?:\/\/[^\s<>"']+/gi) || [];
  // Buang tanda baca penutup kalimat yang ikut tertangkap, tetapi pertahankan kurung tutup berpasangan.
  return raw.map((url) => {
    let cleaned = url.replace(/[.,;:!?]+$/, '');
    while (cleaned.endsWith(')') && (cleaned.match(/\(/g) || []).length < (cleaned.match(/\)/g) || []).length) {
      cleaned = cleaned.slice(0, -1).replace(/[.,;:!?]+$/, '');
    }
    return cleaned;
  });
}

function getHost(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch (err) {
    return '';
  }
}

function isIpHost(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

function isShortener(host) {
  return SHORTENERS.some((domain) => host === domain || host.endsWith(`.${domain}`));
}

function buildUrlFinding(ruleId, matches) {
  const rule = URL_RULES.find((item) => item.id === ruleId);
  return {
    ruleId: rule.id,
    label: rule.label,
    weight: rule.weight,
    matches: [...new Set(matches)],
    explanation: rule.explanation
  };
}

function analyzeUrls(text) {
  const urls = extractUrls(text);
  if (urls.length === 0) {
    return { findings: [] };
  }

  const hosts = urls.map(getHost);
  const httpUrls = urls.filter((url) => /^http:\/\//i.test(url));
  const ipHosts = hosts.filter(isIpHost);
  const layeredHosts = hosts.filter((host) => host && !isIpHost(host) && host.split('.').length - 1 >= 3);
  const shortenerHosts = hosts.filter(isShortener);
  const findings = [];

  if (httpUrls.length > 0) findings.push(buildUrlFinding('R1', httpUrls));

  // R2 dan R4 saling eksklusif: host IP memicu R2, host nama domain hanya dapat memicu R4.
  if (ipHosts.length > 0) {
    findings.push(buildUrlFinding('R2', ipHosts));
  } else if (layeredHosts.length > 0) {
    findings.push(buildUrlFinding('R4', layeredHosts));
  }

  if (shortenerHosts.length > 0) findings.push(buildUrlFinding('R3', shortenerHosts));
  if (urls.length > 2) findings.push(buildUrlFinding('R5', [`${urls.length} tautan`]));

  return { findings };
}

function buildSenderFinding(ruleId, matches) {
  const rule = SENDER_RULES.find((item) => item.id === ruleId);
  return {
    ruleId: rule.id,
    label: rule.label,
    weight: rule.weight,
    matches: [...new Set(matches)],
    explanation: rule.explanation
  };
}

function analyzeSender(rawSender) {
  const sender = String(rawSender || '').trim();
  if (!EMAIL_RE.test(sender)) {
    return { findings: [buildSenderFinding('S1', [sender || '(kosong)'])] };
  }

  const atIndex = sender.lastIndexOf('@');
  const localPart = sender.slice(0, atIndex).toLowerCase();
  const domain = sender.slice(atIndex + 1).toLowerCase();
  const labels = domain.split('.');
  const findings = [];

  if (SPECIAL_TLDS.some((tld) => domain.endsWith(tld))) {
    findings.push(buildSenderFinding('S2', [`.${labels[labels.length - 1]}`]));
  }

  const impersonated = IMPERSONATION_TOKENS.filter((token) => localPart.includes(token));
  if (impersonated.length > 0) {
    findings.push(buildSenderFinding('S3', impersonated));
  }

  const hyphenCount = (domain.match(/-/g) || []).length;
  if (/\d{3,}/.test(domain) || hyphenCount >= 2) {
    findings.push(buildSenderFinding('S4', [domain]));
  }

  return { findings };
}

function buildCategory(categoryId, findings) {
  const meta = CATEGORY_META[categoryId];
  const rawScore = findings.reduce((total, finding) => total + finding.weight, 0);
  return {
    id: categoryId,
    name: meta.name,
    weight: meta.weight,
    score: Math.min(meta.weight, rawScore),
    detected: findings.length > 0,
    findings
  };
}

function classify(score) {
  if (score <= LEVEL_THRESHOLDS.low) return 'Rendah';
  if (score <= LEVEL_THRESHOLDS.medium) return 'Sedang';
  return 'Tinggi';
}

function analyzeEmail({ sender, subject, body } = {}) {
  const keywordText = `${String(subject || '')}\n${String(body || '')}`;

  const categories = [
    buildCategory('urgency', matchKeywordRules(keywordText, RULES.urgency)),
    buildCategory('personal', matchKeywordRules(keywordText, RULES.personal)),
    buildCategory('url', analyzeUrls(String(body || '')).findings),
    buildCategory('sender', analyzeSender(sender).findings)
  ];

  const score = Math.min(100, categories.reduce((total, category) => total + category.score, 0));
  const level = classify(score);
  const noIndicator = categories.every((category) => !category.detected);

  return {
    score,
    level,
    noIndicator,
    categories,
    recommendations: RECOMMENDATIONS[noIndicator ? 'TanpaIndikator' : level]
  };
}

module.exports = { analyzeEmail, CATEGORY_META, LEVEL_THRESHOLDS };
