# Aadhaar Verification System
### Built for UIDAI Internship Application

---

## 📌 Project Overview
A full-stack Aadhaar Verification Portal built using **HTML5, CSS3, JavaScript, PHP, and MySQL**.  
Simulates a production-grade identity verification system following UIDAI security standards.

---

## 🚀 Features

| Feature | Description |
|---|---|
| **OTP-based Verification** | 6-digit OTP sent to registered mobile, 5-minute expiry |
| **3-Step Wizard UI** | Aadhaar Entry → OTP → Result with animated step indicators |
| **CAPTCHA Protection** | Server-side CAPTCHA regeneration on each request |
| **Aadhaar Masking** | Only last 4 digits shown (XXXX XXXX XXXX) |
| **Admin Dashboard** | Real-time stats: Total / Verified / Failed / Today |
| **Audit Log Table** | Paginated, searchable, filterable verification logs |
| **CSV Export** | Download all logs as CSV |
| **Rate Limiting** | Max 5 OTP requests per IP per hour |
| **Bilingual UI** | English / Hindi language toggle |
| **Responsive Design** | Mobile-friendly layout |
| **Report Download** | TXT report of each verification result |
| **Bcrypt OTP Hashing** | Secure OTP storage (never plaintext) |
| **SHA-256 Aadhaar Hash** | Aadhaar number never stored in plain form |

---

## 🗂️ File Structure

```
aadhaar_system/
├── index.html          → Main UI (3-step form + admin dashboard)
├── style.css           → Complete CSS (government theme)
├── script.js           → Frontend logic (OTP flow, captcha, logs)
├── verify_aadhaar.php  → PHP backend (OTP send/verify, admin APIs)
├── db.php              → PDO database connection
├── config.php          → App configuration (DB, secrets)
├── schema.sql          → MySQL database + tables setup
└── README.md           → This file
```

---

## ⚙️ Setup Instructions

### 1. Requirements
- PHP 7.4+ with PDO extension
- MySQL 5.7+ / MariaDB 10.3+
- Apache / Nginx web server

### 2. Database Setup
```sql
mysql -u root -p < schema.sql
```

### 3. Configure `config.php`
```php
define('DB_HOST',      'localhost');
define('DB_NAME',      'adhar');
define('DB_USER',      'root');
define('DB_PASS',      '');
define('AADHAAR_SALT', 'change_this_secret_salt');
define('ADMIN_TOKEN',  'change_this_admin_token');
define('DEMO_MODE',    false);  // ← Set false in production!
```

### 4. Deploy
Place all files in your webserver's document root (e.g., `/var/www/html/aadhaar/`).

### 5. Open
Visit: `http://localhost/aadhaar/index.html`

---

## 🔐 Security Architecture

```
User Input
    │
    ▼
[Frontend Validation] ──── Format, Luhn, CAPTCHA
    │
    ▼
[PHP Backend]
    ├── Input sanitization (htmlspecialchars + strip_tags)
    ├── Rate limiting (5 OTPs/IP/hour)
    ├── Aadhaar hashed with SHA-256 + salt (never stored plain)
    ├── OTP hashed with bcrypt (never stored plain)
    ├── OTP expires in 5 minutes
    ├── Max 3 OTP attempts before lockout
    └── Full audit log of all events
    │
    ▼
[MySQL] ── All sensitive data hashed
```

---

## 🧠 Resume Points (for UIDAI Internship)

- ✅ Built a secure Aadhaar Verification System using PHP, MySQL, HTML/CSS/JS
- ✅ Implemented OTP-based 2-factor authentication with bcrypt hashing
- ✅ Designed Aadhaar data masking and SHA-256 hashing pipeline
- ✅ Built admin dashboard with audit logs, CSV export, and real-time stats
- ✅ Applied UIDAI-compliant security: rate limiting, CAPTCHA, consent logging
- ✅ Bilingual UI (English/Hindi) with responsive design

---

## ⚠️ Production Checklist

- [ ] Set `DEMO_MODE = false` in `config.php`
- [ ] Use HTTPS (SSL/TLS)
- [ ] Move `config.php` outside webroot
- [ ] Integrate real SMS API (e.g., MSG91, Twilio, UIDAI OTP API)
- [ ] Change default admin credentials
- [ ] Enable MySQL Event Scheduler for OTP cleanup
- [ ] Set up daily database backups

---

**Built by:** [Your Name]  
**Technology Stack:** HTML5 · CSS3 · JavaScript · PHP 8 · MySQL  
**Target:** UIDAI Internship Application 2024
