'use strict';

(function () {
  const LIMITS = { sender: 254, subject: 200, body: 5000 };
  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[A-Za-z]{2,}$/;

  const SAMPLES = {
    normal: {
      sender: 'akademik@kampus-contoh.test',
      subject: 'Informasi Jadwal UAS',
      body: 'Yth. Mahasiswa, berikut kami sampaikan jadwal UAS semester ini. Silakan memeriksa jadwal pada papan pengumuman akademik kampus. Terima kasih.'
    },
    suspicious: {
      sender: 'informasi@akun-contoh.test',
      subject: 'Pembaruan Akun Mahasiswa',
      body: 'Yth. Mahasiswa, kami menginformasikan bahwa data akun Anda perlu diperbarui. Silakan segera memperbarui informasi akun melalui tautan berikut: http://akun-contoh.test/pembaruan. Mohon lakukan pembaruan agar layanan tetap dapat digunakan.'
    },
    phishing: {
      sender: 'admin@keamanan-contoh.test',
      subject: 'Akun Anda Akan Diblokir!',
      body: 'PERHATIAN! Akun Anda akan diblokir dalam 24 jam. Verifikasi sekarang dengan mengirimkan password, PIN, dan kode verifikasi Anda melalui tautan berikut: http://192.168.10.5/verifikasi. Tindakan diperlukan segera atau akun Anda tidak dapat digunakan.'
    }
  };

  const CATEGORY_ICONS = {
    urgency: '<path d="M12 7v6M12 16h.01" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="1.7"/>',
    personal: '<rect x="5" y="10" width="14" height="10" rx="2" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="M8.5 10V7.5a3.5 3.5 0 0 1 7 0V10" fill="none" stroke="currentColor" stroke-width="1.7"/>',
    url: '<path d="M10 13.5a3.5 3.5 0 0 0 5 0l2.5-2.5a3.5 3.5 0 0 0-5-5L11 7.5" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/><path d="M14 10.5a3.5 3.5 0 0 0-5 0L6.5 13a3.5 3.5 0 0 0 5 5l1.5-1.5" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>',
    sender: '<circle cx="12" cy="8.5" r="3.5" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="M5 19.5c0-3.6 3.1-5.5 7-5.5s7 1.9 7 5.5" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>'
  };

  const LEVEL_CLASS = { Rendah: 'rendah', Sedang: 'sedang', Tinggi: 'tinggi' };

  const els = {
    form: document.getElementById('email-form'),
    sender: document.getElementById('sender'),
    subject: document.getElementById('subject'),
    body: document.getElementById('body'),
    alert: document.getElementById('form-alert'),
    analyzeBtn: document.getElementById('analyze-btn'),
    analyzeLabel: document.getElementById('analyze-label'),
    resetBtn: document.getElementById('reset-btn'),
    counter: document.getElementById('body-counter'),
    resultSection: document.getElementById('result-section'),
    resultCard: document.getElementById('result-card'),
    badge: document.getElementById('risk-badge'),
    scoreNumber: document.getElementById('score-number'),
    progress: document.getElementById('score-progress'),
    progressFill: document.getElementById('progress-fill'),
    scoreCaption: document.getElementById('score-caption'),
    noIndicator: document.getElementById('no-indicator'),
    categories: document.getElementById('categories'),
    recommendations: document.getElementById('recommendations-list')
  };

  const FIELD_ELS = {
    sender: els.sender,
    subject: els.subject,
    body: els.body
  };

  function clearErrors() {
    els.alert.hidden = true;
    els.alert.textContent = '';
    Object.keys(FIELD_ELS).forEach(function (key) {
      const input = FIELD_ELS[key];
      const errorEl = document.getElementById(key + '-error');
      const field = input.closest('.field');
      if (field) field.classList.remove('has-error');
      if (errorEl) errorEl.textContent = '';
      input.removeAttribute('aria-invalid');
    });
  }

  function setFieldError(key, message) {
    const input = FIELD_ELS[key];
    const errorEl = document.getElementById(key + '-error');
    const field = input.closest('.field');
    if (field) field.classList.add('has-error');
    if (errorEl) errorEl.textContent = message;
    input.setAttribute('aria-invalid', 'true');
  }

  function validate() {
    clearErrors();
    const errors = {};

    Object.keys(LIMITS).forEach(function (key) {
      const value = FIELD_ELS[key].value;
      if (value.trim() === '') {
        errors[key] = 'Field ini wajib diisi.';
      } else if (value.length > LIMITS[key]) {
        errors[key] = 'Maksimal ' + LIMITS[key] + ' karakter.';
      }
    });

    if (!errors.sender && !EMAIL_RE.test(els.sender.value.trim())) {
      errors.sender = 'Format alamat email tidak valid.';
    }

    Object.keys(errors).forEach(function (key) { setFieldError(key, errors[key]); });

    if (Object.keys(errors).length > 0) {
      const firstKey = Object.keys(errors)[0];
      FIELD_ELS[firstKey].focus();
      return false;
    }
    return true;
  }

  function setLoading(isLoading) {
    els.analyzeBtn.disabled = isLoading;
    els.analyzeLabel.textContent = isLoading ? 'Menganalisis...' : 'Analisis Email';
  }

  function showAlert(message) {
    els.alert.textContent = message;
    els.alert.hidden = false;
  }

  function renderResult(result) {
    const levelClass = LEVEL_CLASS[result.level] || 'rendah';

    els.badge.textContent = 'Risiko ' + result.level;
    els.badge.className = 'badge ' + levelClass;

    els.scoreNumber.textContent = String(result.score);
    els.scoreNumber.parentElement.className = 'score-value ' + levelClass;
    els.progressFill.className = 'progress-fill ' + levelClass;
    els.progressFill.style.width = result.score + '%';
    els.progress.setAttribute('aria-valuenow', String(result.score));

    els.scoreCaption.textContent = result.noIndicator
      ? 'Tidak ada indikator yang cocok dengan aturan.'
      : 'Skor dihitung dari ' + result.categories.filter(function (c) { return c.detected; }).length +
        ' kategori yang memiliki indikator.';

    els.noIndicator.hidden = !result.noIndicator;

    els.categories.textContent = '';
    result.categories.forEach(function (category) {
      els.categories.appendChild(buildCategoryCard(category));
    });

    els.recommendations.textContent = '';
    result.recommendations.forEach(function (text) {
      const li = document.createElement('li');
      li.textContent = text;
      els.recommendations.appendChild(li);
    });

    els.resultSection.hidden = false;
    els.resultSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function buildCategoryCard(category) {
    const wrap = document.createElement('div');

    // Kelas menggunakan state yang aman (detected/tidak), bukan data pengguna.
    wrap.className = 'category' + (category.detected ? ' detected' : '');

    const head = document.createElement('div');
    head.className = 'category-head';

    const icon = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    icon.setAttribute('class', 'icon');
    icon.setAttribute('viewBox', '0 0 24 24');
    icon.setAttribute('aria-hidden', 'true');
    icon.innerHTML = CATEGORY_ICONS[category.id] || '';
    head.appendChild(icon);

    const name = document.createElement('p');
    name.className = 'category-name';
    name.textContent = category.name;
    head.appendChild(name);

    const status = document.createElement('span');
    status.className = 'category-status';
    status.textContent = category.detected
      ? category.findings.length + ' indikator'
      : 'Tidak terdeteksi';
    head.appendChild(status);

    const score = document.createElement('span');
    score.className = 'category-score';
    score.textContent = category.score + ' / ' + category.weight;
    head.appendChild(score);

    wrap.appendChild(head);

    if (category.detected) {
      const list = document.createElement('ul');
      list.className = 'findings';

      category.findings.forEach(function (finding) {
        const item = document.createElement('li');
        item.className = 'finding';

        const label = document.createElement('p');
        label.className = 'finding-label';
        label.textContent = finding.label + ' (' + finding.ruleId + ')';
        item.appendChild(label);

        const chipRow = document.createElement('div');
        chipRow.className = 'finding-matches';
        finding.matches.forEach(function (match) {
          const chip = document.createElement('span');
          chip.className = 'match-chip';
          chip.textContent = match;
          chipRow.appendChild(chip);
        });
        item.appendChild(chipRow);

        const explanation = document.createElement('p');
        explanation.className = 'finding-explanation';
        explanation.textContent = finding.explanation;
        item.appendChild(explanation);

        list.appendChild(item);
      });

      wrap.appendChild(list);
    }

    return wrap;
  }

  function readErrorMessage(status, data) {
    if (data && data.error && data.error.message) return data.error.message;
    if (status === 400) return 'Data yang dikirim tidak valid.';
    return 'Terjadi kesalahan pada server. Silakan coba lagi.';
  }

  async function submitForm(event) {
    event.preventDefault();
    if (!validate()) return;

    setLoading(true);
    hideResult();

    try {
      const response = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sender: els.sender.value.trim(),
          subject: els.subject.value.trim(),
          body: els.body.value
        })
      });

      let data = null;
      try {
        data = await response.json();
      } catch (parseErr) {
        data = null;
      }

      if (!response.ok || !data || data.success !== true) {
        showAlert(readErrorMessage(response.status, data));
        return;
      }

      clearErrors();
      renderResult(data.result);
    } catch (networkErr) {
      showAlert('Tidak dapat menghubungi server. Pastikan server berjalan, lalu coba lagi.');
    } finally {
      setLoading(false);
    }
  }

  function hideResult() {
    els.resultSection.hidden = true;
  }

  function resetForm() {
    els.form.reset();
    clearErrors();
    hideResult();
    updateCounter();
    els.sender.focus();
  }

  function updateCounter() {
    els.counter.textContent = els.body.value.length + ' / ' + LIMITS.body;
  }

  function loadSample(key) {
    const sample = SAMPLES[key];
    if (!sample) return;
    els.sender.value = sample.sender;
    els.subject.value = sample.subject;
    els.body.value = sample.body;
    clearErrors();
    hideResult();
    updateCounter();
    els.sender.focus();
  }

  els.form.addEventListener('submit', submitForm);
  els.resetBtn.addEventListener('click', resetForm);
  els.body.addEventListener('input', updateCounter);

  Array.prototype.forEach.call(document.querySelectorAll('[data-sample]'), function (button) {
    button.addEventListener('click', function () {
      loadSample(button.getAttribute('data-sample'));
    });
  });

  updateCounter();
})();
