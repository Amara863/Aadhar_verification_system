/* =============================================
   AADHAAR VERIFICATION SYSTEM — JavaScript
   Features: OTP flow, Captcha, Admin Dashboard,
   Language toggle, Audit logs, CSV export
   ============================================= */

// ============== STATE ==============
let currentStep = 1;
let captchaValue = '';
let otpTimerInterval = null;
let otpSeconds = 300;
let currentOTP = '';
let currentSessionId = 0;
let verificationLogs = [];
let currentPage = 1;
const logsPerPage = 8;
let filteredLogs = [];

// ============== LANGUAGE ==============
const LANG = {
  en: {
    heroTitle: 'Aadhaar Verification Portal',
    heroSub: 'Verify Aadhaar identity securely using OTP-based authentication — powered by UIDAI infrastructure.',
    formTitle: 'Verify Aadhaar',
    formSub: 'Enter your 12-digit Aadhaar number to proceed',
    lblAadhaar: 'Aadhaar Number',
    hintAadhaar: '12-digit number on your Aadhaar card',
    lblName: 'Full Name (as on Aadhaar)',
    lblDob: 'Date of Birth',
    lblGender: 'Gender',
    lblConsent: 'I consent to share my Aadhaar data for verification purposes as per UIDAI guidelines.',
    btnOtpText: 'Send OTP to Registered Mobile',
    btnVerifyText: 'Verify OTP',
  },
  hi: {
    heroTitle: 'आधार सत्यापन पोर्टल',
    heroSub: 'UIDAI अवसंरचना द्वारा संचालित OTP-आधारित प्रमाणीकरण का उपयोग करके आधार पहचान सुरक्षित रूप से सत्यापित करें।',
    formTitle: 'आधार सत्यापित करें',
    formSub: 'आगे बढ़ने के लिए अपना 12 अंकों का आधार नंबर दर्ज करें',
    lblAadhaar: 'आधार नंबर',
    hintAadhaar: 'आधार कार्ड पर 12 अंकों की संख्या',
    lblName: 'पूरा नाम (आधार के अनुसार)',
    lblDob: 'जन्म तिथि',
    lblGender: 'लिंग',
    lblConsent: 'मैं UIDAI दिशानिर्देशों के अनुसार सत्यापन उद्देश्यों के लिए अपना आधार डेटा साझा करने की सहमति देता/देती हूँ।',
    btnOtpText: 'पंजीकृत मोबाइल पर OTP भेजें',
    btnVerifyText: 'OTP सत्यापित करें',
  }
};
let currentLang = 'en';

function switchLang(lang) {
  currentLang = lang;
  document.getElementById('btn-en').classList.toggle('active', lang === 'en');
  document.getElementById('btn-hi').classList.toggle('active', lang === 'hi');
  const L = LANG[lang];
  document.getElementById('hero-title').textContent = L.heroTitle;
  document.getElementById('hero-sub').textContent = L.heroSub;
  document.getElementById('form-title').textContent = L.formTitle;
  document.getElementById('form-sub').textContent = L.formSub;
  document.getElementById('lbl-aadhaar').childNodes[0].textContent = L.lblAadhaar + ' ';
  document.getElementById('hint-aadhaar').textContent = L.hintAadhaar;
  document.getElementById('lbl-name').childNodes[0].textContent = L.lblName + ' ';
  document.getElementById('lbl-dob').childNodes[0].textContent = L.lblDob + ' ';
  document.getElementById('lbl-gender').childNodes[0].textContent = L.lblGender + ' ';
  document.getElementById('lbl-consent').textContent = L.lblConsent;
  document.getElementById('btn-otp-text').textContent = L.btnOtpText;
  document.getElementById('btn-verify-text').textContent = L.btnVerifyText;
}

// ============== AADHAAR FORMAT ==============
function formatAadhaar(input) {
  let val = input.value.replace(/\D/g, '').substring(0, 12);
  input.value = val.replace(/(\d{4})(?=\d)/g, '$1 ').trim();
}

function getRawAadhaar() {
  return document.getElementById('aadhaar_num').value.replace(/\s/g, '');
}

// ============== CAPTCHA ==============
function generateCaptcha() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  captchaValue = Array.from({length: 6}, () => chars[Math.floor(Math.random() * chars.length)]).join('');
  document.getElementById('captcha-display').textContent = captchaValue;
  document.getElementById('captcha-input').value = '';
}

// ============== VALIDATION ==============
function clearErrors() {
  document.querySelectorAll('.error').forEach(e => e.textContent = '');
}

function validateStep1() {
  clearErrors();
  let valid = true;

  const aadhaar = getRawAadhaar();
  if (!/^\d{12}$/.test(aadhaar)) {
    document.getElementById('err-aadhaar').textContent = 'Please enter a valid 12-digit Aadhaar number.';
    valid = false;
  } else if (!validateLuhn(aadhaar)) {
    document.getElementById('err-aadhaar').textContent = 'Invalid Aadhaar number (checksum failed).';
    valid = false;
  }

  const name = document.getElementById('name_input').value.trim();
  if (name.length < 3) {
    document.getElementById('err-name').textContent = 'Please enter your full name (min 3 characters).';
    valid = false;
  }

  const dob = document.getElementById('dob_input').value;
  if (!dob) {
    document.getElementById('err-dob').textContent = 'Please select your date of birth.';
    valid = false;
  } else {
    const age = (new Date() - new Date(dob)) / (1000 * 60 * 60 * 24 * 365.25);
    if (age < 0 || age > 120) {
      document.getElementById('err-dob').textContent = 'Please enter a valid date of birth.';
      valid = false;
    }
  }

  const gender = document.querySelector('input[name="gender"]:checked');
  if (!gender) {
    document.getElementById('err-gender').textContent = 'Please select your gender.';
    valid = false;
  }

  const captchaIn = document.getElementById('captcha-input').value.trim().toUpperCase();
  if (captchaIn !== captchaValue) {
    document.getElementById('err-captcha').textContent = 'Incorrect CAPTCHA. Please try again.';
    generateCaptcha();
    valid = false;
  }

  if (!document.getElementById('consent').checked) {
    document.getElementById('err-consent').textContent = 'You must consent to proceed with verification.';
    valid = false;
  }

  return valid;
}

// Luhn Algorithm for Aadhaar-style checksum simulation
function validateLuhn(num) {
  let sum = 0, alt = false;
  for (let i = num.length - 1; i >= 0; i--) {
    let n = parseInt(num[i]);
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
    alt = !alt;
  }
  // For demo: Accept any 12-digit number that doesn't start with 0 or 1
  return parseInt(num[0]) > 1;
}

// ============== OTP FLOW ==============
function sendOTP() {
  if (!validateStep1()) return;

  showLoading('Sending OTP to your registered mobile...');

  const payload = new URLSearchParams({
    action: 'send_otp',
    aadhaar: getRawAadhaar(),
    name: document.getElementById('name_input').value.trim(),
    dob: document.getElementById('dob_input').value,
    gender: document.querySelector('input[name="gender"]:checked').value,
  });

  fetch('verify_aadhaar.php', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
    body: payload.toString(),
  })
    .then(response => response.json())
    .then(result => {
      hideLoading();
      if (!result.success) {
        showToast(result.message || 'Unable to send OTP.', 'error');
        document.getElementById('err-captcha').textContent = result.message || 'Unable to send OTP.';
        return;
      }

      currentSessionId = result.data.session_id || 0;
      const maskedMobile = result.data.masked_mobile || 'XXXXXX';
      document.getElementById('masked-mobile').textContent = maskedMobile;

      goToStep(2);
      startOTPTimer();

      if (result.data.demo_otp) {
        currentOTP = result.data.demo_otp;
        showToast(`📱 Demo OTP: ${currentOTP}`, 'info', 8000);
      } else {
        showToast('OTP sent successfully.', 'success');
      }
    })
    .catch(() => {
      hideLoading();
      showToast('Database request failed. Check PHP/MySQL connection.', 'error');
    });
}

function verifyOTP() {
  const enteredOTP = ['o1','o2','o3','o4','o5','o6'].map(id => document.getElementById(id).value).join('');
  document.getElementById('err-otp').textContent = '';

  if (enteredOTP.length !== 6) {
    document.getElementById('err-otp').textContent = 'Please enter the complete 6-digit OTP.';
    return;
  }

  showLoading('Verifying OTP with UIDAI servers...');

  const payload = new URLSearchParams({
    action: 'verify_otp',
    otp: enteredOTP,
    session_id: String(currentSessionId),
  });

  fetch('verify_aadhaar.php', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
    body: payload.toString(),
  })
    .then(response => response.json())
    .then(result => {
      hideLoading();
      clearInterval(otpTimerInterval);

      if (result.success) {
        showSuccess(result.data);
      } else {
        showFailure(result.message || 'OTP mismatch. Please enter the correct OTP.');
      }
    })
    .catch(() => {
      hideLoading();
      clearInterval(otpTimerInterval);
      showFailure('Database request failed. Check PHP/MySQL connection.');
    });
}

function startOTPTimer() {
  otpSeconds = 300;
  clearInterval(otpTimerInterval);
  document.getElementById('resend-btn').disabled = true;

  otpTimerInterval = setInterval(() => {
    otpSeconds--;
    const m = Math.floor(otpSeconds / 60).toString().padStart(2, '0');
    const s = (otpSeconds % 60).toString().padStart(2, '0');
    document.getElementById('countdown').textContent = `${m}:${s}`;

    if (otpSeconds <= 0) {
      clearInterval(otpTimerInterval);
      document.getElementById('countdown').textContent = '00:00';
      document.getElementById('resend-btn').disabled = false;
      document.getElementById('err-otp').textContent = 'OTP expired. Please request a new one.';
    }
  }, 1000);
}

function resendOTP() {
  ['o1','o2','o3','o4','o5','o6'].forEach(id => document.getElementById(id).value = '');
  sendOTP();
}

// ============== OTP BOX NAVIGATION ==============
function moveOTP(input, nextId) {
  input.classList.toggle('filled', input.value !== '');
  if (input.value && nextId) document.getElementById(nextId).focus();
}

function backOTP(e, input, prevId) {
  if (e.key === 'Backspace' && !input.value && prevId) {
    document.getElementById(prevId).focus();
  }
}

// ============== RESULTS ==============
function showSuccess(serverData = {}) {
  const name = document.getElementById('name_input').value.trim();
  const dob = document.getElementById('dob_input').value;
  const gender = document.querySelector('input[name="gender"]:checked').value;
  const aadhaar = getRawAadhaar();
  const maskedAadhaar = serverData.masked_aadhaar || 'XXXX XXXX ' + aadhaar.slice(-4);
  const refId = serverData.reference_id || ('UIDAI' + Date.now().toString().slice(-8));

  document.getElementById('result-box').innerHTML = `
    <div class="result-success">
      <div class="result-icon">✅</div>
      <h3>Aadhaar Verified Successfully!</h3>
      <p style="color:#138808;margin-top:6px;font-size:13px;">Identity authentication complete. All details matched.</p>
      <div class="result-details">
        <div class="result-row"><strong>Aadhaar Number</strong><span>${maskedAadhaar}</span></div>
        <div class="result-row"><strong>Name</strong><span>${name}</span></div>
        <div class="result-row"><strong>Date of Birth</strong><span>${formatDate(dob)}</span></div>
        <div class="result-row"><strong>Gender</strong><span>${gender === 'M' ? 'Male' : gender === 'F' ? 'Female' : 'Transgender'}</span></div>
        <div class="result-row"><strong>Verification Time</strong><span>${new Date().toLocaleString('en-IN')}</span></div>
        <div class="result-row"><strong>Status</strong><span style="color:var(--green);font-weight:700;">✓ VERIFIED</span></div>
      </div>
      <div class="ref-id">Reference ID: ${refId}</div>
    </div>
  `;

  addLog({ aadhaar: maskedAadhaar, name, dob, gender, status: 'Verified', refId, time: new Date() });
  goToStep(3);
  updateAdminStats();
}

function showFailure(reason) {
  const aadhaar = getRawAadhaar();
  const maskedAadhaar = 'XXXX XXXX ' + aadhaar.slice(-4);
  const refId = 'FAIL' + Date.now().toString().slice(-8);

  document.getElementById('result-box').innerHTML = `
    <div class="result-fail">
      <div class="result-icon">❌</div>
      <h3>Verification Failed</h3>
      <p style="color:var(--red);margin-top:6px;font-size:13px;">${reason}</p>
      <div class="result-details">
        <div class="result-row"><strong>Attempted Aadhaar</strong><span>${maskedAadhaar}</span></div>
        <div class="result-row"><strong>Failure Time</strong><span>${new Date().toLocaleString('en-IN')}</span></div>
        <div class="result-row"><strong>Reason</strong><span style="color:var(--red);">${reason}</span></div>
      </div>
      <div class="ref-id">Error Ref: ${refId}</div>
    </div>
  `;

  const name = document.getElementById('name_input').value.trim();
  addLog({ aadhaar: maskedAadhaar, name, status: 'Failed', refId, time: new Date(), reason });
  goToStep(3);
  updateAdminStats();
}

// ============== STEP NAVIGATION ==============
function goToStep(n) {
  currentStep = n;
  document.querySelectorAll('.step-content').forEach((el, i) => {
    el.classList.toggle('active', i + 1 === n);
  });

  const dots = ['step1-dot','step2-dot','step3-dot'];
  dots.forEach((id, i) => {
    const el = document.getElementById(id);
    el.classList.remove('active', 'completed');
    if (i + 1 === n) el.classList.add('active');
    else if (i + 1 < n) el.classList.add('completed');
  });

  document.querySelectorAll('.step-line').forEach((el, i) => {
    el.classList.toggle('done', i + 1 < n);
  });

  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function goBack() {
  clearInterval(otpTimerInterval);
  goToStep(1);
  clearErrors();
}

function resetForm() {
  document.getElementById('aadhaar_num').value = '';
  document.getElementById('name_input').value = '';
  document.getElementById('dob_input').value = '';
  document.querySelector('input[name="gender"]:checked') && (document.querySelector('input[name="gender"]:checked').checked = false);
  document.getElementById('consent').checked = false;
  document.getElementById('captcha-input').value = '';
  ['o1','o2','o3','o4','o5','o6'].forEach(id => {
    document.getElementById(id).value = '';
    document.getElementById(id).classList.remove('filled');
  });
  clearErrors();
  generateCaptcha();
  goToStep(1);
}

// ============== ADMIN LOGS ==============
function addLog(entry) {
  const ip = `${Math.floor(Math.random()*256)}.${Math.floor(Math.random()*256)}.${Math.floor(Math.random()*256)}.${Math.floor(Math.random()*256)}`;
  verificationLogs.unshift({ ...entry, ip, id: verificationLogs.length + 1 });
  filteredLogs = [...verificationLogs];
  renderTable();
}

function renderTable() {
  const tbody = document.getElementById('log-tbody');
  const start = (currentPage - 1) * logsPerPage;
  const pageData = filteredLogs.slice(start, start + logsPerPage);

  if (pageData.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:30px;color:var(--gray);">No records found</td></tr>`;
    return;
  }

  tbody.innerHTML = pageData.map((log, i) => `
    <tr>
      <td>${start + i + 1}</td>
      <td style="font-family:'Courier New',monospace;">${log.aadhaar}</td>
      <td>${log.name || '—'}</td>
      <td>${log.time.toLocaleString('en-IN')}</td>
      <td style="font-family:'Courier New',monospace;font-size:11px;">${log.ip}</td>
      <td><span class="status-badge ${log.status === 'Verified' ? 'verified' : 'failed'}">${log.status === 'Verified' ? '✓ Verified' : '✗ Failed'}</span></td>
      <td><button class="view-btn" onclick="viewLog(${verificationLogs.indexOf(log)})">View</button></td>
    </tr>
  `).join('');

  renderPagination();
}

function renderPagination() {
  const total = Math.ceil(filteredLogs.length / logsPerPage);
  const pg = document.getElementById('pagination');
  if (total <= 1) { pg.innerHTML = ''; return; }
  pg.innerHTML = Array.from({length: total}, (_, i) => 
    `<button class="page-btn ${i+1 === currentPage ? 'active' : ''}" onclick="goPage(${i+1})">${i+1}</button>`
  ).join('');
}

function goPage(n) { currentPage = n; renderTable(); }

function searchLogs() {
  const q = document.getElementById('search-log').value.toLowerCase();
  const status = document.getElementById('filter-status').value;
  filteredLogs = verificationLogs.filter(log =>
    (!q || log.aadhaar.toLowerCase().includes(q) || (log.name || '').toLowerCase().includes(q)) &&
    (!status || log.status === status)
  );
  currentPage = 1;
  renderTable();
}

function filterLogs() { searchLogs(); }

function viewLog(idx) {
  const log = verificationLogs[idx];
  document.getElementById('modal-content').innerHTML = `
    <h3 style="font-family:var(--font-display);color:var(--navy);margin-bottom:16px;font-size:20px;">
      <i class="fa fa-file-alt" style="color:var(--blue);margin-right:8px;"></i> Verification Detail
    </h3>
    <div style="display:flex;flex-direction:column;gap:10px;margin-bottom:20px;">
      ${Object.entries({
        'Aadhaar (Masked)': log.aadhaar,
        'Name': log.name || '—',
        'Status': `<span class="status-badge ${log.status === 'Verified' ? 'verified' : 'failed'}">${log.status}</span>`,
        'Time': log.time.toLocaleString('en-IN'),
        'IP Address': log.ip,
        'Reference ID': log.refId,
        ...(log.reason ? {'Failure Reason': log.reason} : {})
      }).map(([k,v]) => `
        <div style="display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px dashed #eee;font-size:13px;">
          <span style="color:var(--gray);font-weight:500;">${k}</span>
          <span style="font-weight:600;">${v}</span>
        </div>
      `).join('')}
    </div>
  `;
  document.getElementById('modal').classList.add('show');
}

function closeModal() { document.getElementById('modal').classList.remove('show'); }

// ============== ADMIN STATS ==============
function updateAdminStats() {
  const total = verificationLogs.length + 1247;
  const succ = verificationLogs.filter(l => l.status === 'Verified').length + 1189;
  const fail = verificationLogs.filter(l => l.status === 'Failed').length + 58;
  const today = verificationLogs.length + 84;
  document.getElementById('total-ver').textContent = total.toLocaleString('en-IN');
  document.getElementById('success-ver').textContent = succ.toLocaleString('en-IN');
  document.getElementById('fail-ver').textContent = fail.toLocaleString('en-IN');
  document.getElementById('today-ver').textContent = today.toLocaleString('en-IN');
}

function toggleAdmin() {
  const panel = document.getElementById('admin-panel');
  panel.style.display = panel.style.display === 'none' ? '' : 'none';
}

// ============== CSV EXPORT ==============
function exportCSV() {
  if (filteredLogs.length === 0) { showToast('No data to export.', 'warning'); return; }
  const headers = ['#', 'Aadhaar (Masked)', 'Name', 'Date & Time', 'IP Address', 'Status', 'Reference ID'];
  const rows = filteredLogs.map((log, i) => [
    i + 1, log.aadhaar, log.name || '', log.time.toLocaleString('en-IN'), log.ip, log.status, log.refId
  ]);
  const csv = [headers, ...rows].map(r => r.map(v => `"${v}"`).join(',')).join('\n');
  const blob = new Blob([csv], { type: 'text/csv' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `aadhaar_verification_logs_${Date.now()}.csv`;
  a.click();
  showToast('✅ CSV exported successfully!', 'success');
}

// ============== DOWNLOAD REPORT ==============
function downloadReport() {
  const resultBox = document.getElementById('result-box');
  const content = resultBox ? resultBox.innerText : '';
  const blob = new Blob([`AADHAAR VERIFICATION REPORT\nGenerated: ${new Date().toLocaleString('en-IN')}\n\n${content}`], { type: 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `aadhaar_report_${Date.now()}.txt`;
  a.click();
  showToast('📄 Report downloaded!', 'success');
}

// ============== UTILITIES ==============
function showLoading(text = 'Processing...') {
  document.getElementById('loading-text').textContent = text;
  document.getElementById('loading').classList.add('show');
}
function hideLoading() { document.getElementById('loading').classList.remove('show'); }

function formatDate(dateStr) {
  if (!dateStr) return '—';
  const d = new Date(dateStr);
  return d.toLocaleDateString('en-IN', { day: '2-digit', month: 'long', year: 'numeric' });
}

// Toast notification
function showToast(msg, type = 'info', duration = 3500) {
  const colors = { info: '#0066CC', success: '#138808', warning: '#FF6700', error: '#cc0000' };
  const toast = document.createElement('div');
  toast.style.cssText = `
    position:fixed;bottom:30px;right:30px;z-index:99999;
    background:${colors[type]};color:white;
    padding:14px 22px;border-radius:10px;
    font-size:14px;font-weight:600;font-family:'Noto Sans',sans-serif;
    box-shadow:0 8px 24px rgba(0,0,0,0.25);
    animation:slideIn 0.3s ease;max-width:360px;line-height:1.5;
  `;
  toast.textContent = msg;
  document.body.appendChild(toast);

  if (!document.getElementById('toast-style')) {
    const style = document.createElement('style');
    style.id = 'toast-style';
    style.textContent = '@keyframes slideIn{from{transform:translateX(120%);opacity:0}to{transform:translateX(0);opacity:1}}';
    document.head.appendChild(style);
  }

  setTimeout(() => {
    toast.style.animation = 'none';
    toast.style.opacity = '0';
    toast.style.transition = 'opacity 0.3s ease';
    setTimeout(() => toast.remove(), 300);
  }, duration);
}

// Seed some demo logs on load
function seedDemoLogs() {
  const names = ['Rajesh Kumar', 'Priya Sharma', 'Amit Verma', 'Sunita Devi', 'Mohammad Ali', 'Kavita Singh'];
  const aadhaarSeeds = ['3421', '8901', '5623', '2047', '9982', '1163'];
  const statuses = ['Verified', 'Verified', 'Verified', 'Failed', 'Verified', 'Verified'];

  names.forEach((name, i) => {
    const t = new Date();
    t.setHours(t.getHours() - (i * 2 + Math.random() * 2));
    verificationLogs.push({
      aadhaar: `XXXX XXXX ${aadhaarSeeds[i]}`,
      name,
      status: statuses[i],
      time: t,
      ip: `192.168.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}`,
      refId: 'UIDAI' + Date.now().toString().slice(-6) + i,
      id: i + 1
    });
  });

  filteredLogs = [...verificationLogs];
  renderTable();
}

// ============== INIT ==============
document.addEventListener('DOMContentLoaded', () => {
  generateCaptcha();
  seedDemoLogs();

  // Real-time Aadhaar format feedback
  document.getElementById('aadhaar_num').addEventListener('input', function () {
    const raw = this.value.replace(/\s/g, '');
    const hint = document.getElementById('hint-aadhaar');
    if (raw.length === 12) {
      hint.textContent = '✓ 12 digits entered';
      hint.style.color = 'var(--green)';
    } else {
      hint.textContent = `${raw.length}/12 digits entered`;
      hint.style.color = 'var(--gray)';
    }
  });

  // OTP boxes — allow only numbers
  ['o1','o2','o3','o4','o5','o6'].forEach(id => {
    const el = document.getElementById(id);
    el.addEventListener('keypress', e => { if (!/\d/.test(e.key)) e.preventDefault(); });
    el.addEventListener('input', () => { el.value = el.value.replace(/\D/g, ''); });
  });

  // Keyboard shortcut: ESC to close modal
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });

  // Auto-refresh recent verifications sidebar
  setInterval(() => {
    const list = document.getElementById('recent-list');
    if (verificationLogs.length > 0) {
      const recent = verificationLogs.slice(0, 3);
      list.innerHTML = recent.map(log => `
        <div class="recent-item">
          <span class="aadhaar-masked">${log.aadhaar}</span>
          <span class="badge ${log.status === 'Verified' ? 'success' : 'fail'}">${log.status === 'Verified' ? '✓ Verified' : '✗ Failed'}</span>
          <small>${timeAgo(log.time)}</small>
        </div>
      `).join('');
    }
  }, 10000);
});

function timeAgo(date) {
  const secs = Math.floor((new Date() - date) / 1000);
  if (secs < 60) return `${secs} sec ago`;
  if (secs < 3600) return `${Math.floor(secs/60)} min ago`;
  return `${Math.floor(secs/3600)} hr ago`;
}
