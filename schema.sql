-- =============================================
-- AADHAAR VERIFICATION SYSTEM — MySQL Schema
-- Run this to set up the database
-- =============================================

CREATE DATABASE IF NOT EXISTS adhar
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

USE adhar;

-- OTP Sessions (temporary, auto-cleaned)
CREATE TABLE IF NOT EXISTS otp_sessions (
    id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    aadhaar_hash  VARCHAR(64)  NOT NULL,          -- SHA-256 of aadhaar+salt
    name          VARCHAR(100) NOT NULL,
    dob           DATE         NOT NULL,
    gender        CHAR(1)      NOT NULL,
    otp_hash      VARCHAR(255) NOT NULL,           -- bcrypt hash of OTP
    expires_at    DATETIME     NOT NULL,
    ip_address    VARCHAR(45)  NOT NULL,
    attempts      TINYINT      DEFAULT 0,
    created_at    DATETIME     NOT NULL,
    UNIQUE KEY uk_aadhaar (aadhaar_hash),
    INDEX idx_expiry (expires_at),
    INDEX idx_ip    (ip_address)
) ENGINE=InnoDB;

-- Verification Logs (permanent audit trail)
CREATE TABLE IF NOT EXISTS verification_logs (
    id             INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    aadhaar_hash   VARCHAR(64)  NOT NULL,
    masked_aadhaar VARCHAR(20)  NOT NULL,          -- e.g. XXXX XXXX 3421
    name           VARCHAR(100) NOT NULL,
    dob            DATE,
    gender         CHAR(1),
    status         ENUM('Verified','Failed') NOT NULL,
    reference_id   VARCHAR(20)  NOT NULL UNIQUE,
    ip_address     VARCHAR(45)  NOT NULL,
    failure_reason VARCHAR(255) DEFAULT NULL,
    verified_at    DATETIME     NOT NULL,
    INDEX idx_aadhaar  (aadhaar_hash),
    INDEX idx_status   (status),
    INDEX idx_verified (verified_at),
    INDEX idx_ip       (ip_address)
) ENGINE=InnoDB;

-- Audit Log (security events)
CREATE TABLE IF NOT EXISTS audit_log (
    id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    event        VARCHAR(50)  NOT NULL,    -- OTP_SENT, OTP_FAILED, VERIFICATION_SUCCESS, etc.
    aadhaar_hash VARCHAR(64),
    ip_address   VARCHAR(45)  NOT NULL,
    status       VARCHAR(20)  NOT NULL,
    user_agent   VARCHAR(255) DEFAULT NULL,
    created_at   DATETIME     NOT NULL,
    INDEX idx_event   (event),
    INDEX idx_created (created_at),
    INDEX idx_ip      (ip_address)
) ENGINE=InnoDB;

-- Failed Verification Attempts
CREATE TABLE IF NOT EXISTS failed_attempts (
    id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    aadhaar_hash  VARCHAR(64) NOT NULL,
    masked_aadhaar VARCHAR(20),
    name          VARCHAR(100),
    status        ENUM('Failed') DEFAULT 'Failed',
    reference_id  VARCHAR(20) NOT NULL UNIQUE,
    failure_reason VARCHAR(255),
    ip_address    VARCHAR(45),
    attempted_at  DATETIME NOT NULL,
    INDEX idx_aadhaar  (aadhaar_hash),
    INDEX idx_attempted (attempted_at)
) ENGINE=InnoDB;

-- Admin Users
CREATE TABLE IF NOT EXISTS admin_users (
    id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username     VARCHAR(50)  NOT NULL UNIQUE,
    password     VARCHAR(255) NOT NULL,             -- bcrypt hash
    full_name    VARCHAR(100) NOT NULL,
    role         ENUM('admin','viewer') DEFAULT 'viewer',
    last_login   DATETIME,
    is_active    TINYINT(1) DEFAULT 1,
    created_at   DATETIME NOT NULL DEFAULT NOW()
) ENGINE=InnoDB;

-- Insert default admin (password: Admin@1234)
INSERT IGNORE INTO admin_users (username, password, full_name, role, created_at)
VALUES ('admin', '$2y$10$KoS.Xf8HMOe7sPx0E3WpOOXSwkJjfAdC3oTnH.H3Rz2Bk5TaTEkW2', 'System Administrator', 'admin', NOW());

-- Event scheduler to clean expired OTPs every 10 minutes
DELIMITER $$
CREATE EVENT IF NOT EXISTS clean_expired_otps
ON SCHEDULE EVERY 10 MINUTE
DO
  DELETE FROM otp_sessions WHERE expires_at < NOW();
$$
DELIMITER ;

SET GLOBAL event_scheduler = ON;

-- Sample verification logs for demo
INSERT IGNORE INTO verification_logs (aadhaar_hash, masked_aadhaar, name, dob, gender, status, reference_id, ip_address, verified_at)
VALUES
('abc123hash', 'XXXX XXXX 3421', 'Rajesh Kumar',   '1985-03-15', 'M', 'Verified', 'UIDAIA1B2C3D4', '192.168.1.10', DATE_SUB(NOW(), INTERVAL 2  MINUTE)),
('def456hash', 'XXXX XXXX 8901', 'Priya Sharma',   '1992-07-22', 'F', 'Verified', 'UIDAIE5F6G7H8', '192.168.1.11', DATE_SUB(NOW(), INTERVAL 15 MINUTE)),
('ghi789hash', 'XXXX XXXX 5623', 'Amit Verma',     '1978-11-01', 'M', 'Failed',   'FAILI9J0K1L2',  '192.168.1.12', DATE_SUB(NOW(), INTERVAL 1  HOUR)),
('jkl012hash', 'XXXX XXXX 2047', 'Sunita Devi',    '2000-01-30', 'F', 'Verified', 'UIDAIM3N4O5P6', '192.168.1.13', DATE_SUB(NOW(), INTERVAL 3  HOUR)),
('mno345hash', 'XXXX XXXX 9982', 'Mohammad Ali',   '1990-05-18', 'M', 'Verified', 'UIDAIQ7R8S9T0', '192.168.1.14', DATE_SUB(NOW(), INTERVAL 5  HOUR)),
('pqr678hash', 'XXXX XXXX 1163', 'Kavita Singh',   '1988-09-25', 'F', 'Verified', 'UIDAIU1V2W3X4', '192.168.1.15', DATE_SUB(NOW(), INTERVAL 8  HOUR));
