<?php
// =============================================
// config.php — App Configuration
// IMPORTANT: Store this outside webroot in production!
// =============================================

// Database
define('DB_HOST',   'localhost');
define('DB_NAME',   'adhar');
define('DB_USER',   'root');           // Change in production
define('DB_PASS',   '');               // Change in production

// Security
define('AADHAAR_SALT',  'your_super_secret_salt_here_change_me');   // Change this!
define('ADMIN_TOKEN',   'your_admin_token_here_change_me');          // Change this!

// Demo mode — shows OTP in response (DISABLE IN PRODUCTION)
define('DEMO_MODE', true);

// App settings
define('APP_NAME',    'Aadhaar Verification System');
define('APP_VERSION', '1.0.0');
define('TIMEZONE',    'Asia/Kolkata');

date_default_timezone_set(TIMEZONE);
