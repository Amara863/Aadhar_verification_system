<?php
// =============================================
// AADHAAR VERIFICATION SYSTEM — PHP Backend
// File: verify_aadhaar.php
// =============================================

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { exit(0); }

require_once 'db.php';
require_once 'config.php';

session_start();

$action = $_POST['action'] ?? $_GET['action'] ?? '';

switch ($action) {
    case 'send_otp':      handleSendOTP();      break;
    case 'verify_otp':    handleVerifyOTP();    break;
    case 'get_logs':      handleGetLogs();      break;
    case 'get_stats':     handleGetStats();     break;
    case 'export_csv':    handleExportCSV();    break;
    default:              jsonResponse(false, 'Invalid action.');
}

// =============================================
// SEND OTP
// =============================================
function handleSendOTP() {
    $aadhaar = sanitize($_POST['aadhaar'] ?? '');
    $name    = sanitize($_POST['name']    ?? '');
    $dob     = sanitize($_POST['dob']     ?? '');
    $gender  = sanitize($_POST['gender']  ?? '');

    // Validate Aadhaar format
    if (!preg_match('/^\d{12}$/', $aadhaar)) {
        jsonResponse(false, 'Invalid Aadhaar number format.');
    }

    // Aadhaar must not start with 0 or 1 (UIDAI rule)
    if (in_array($aadhaar[0], ['0', '1'])) {
        jsonResponse(false, 'Aadhaar number cannot begin with 0 or 1.');
    }

    // Validate name
    if (strlen($name) < 3 || !preg_match('/^[a-zA-Z\s]+$/', $name)) {
        jsonResponse(false, 'Invalid name. Only letters and spaces allowed.');
    }

    // Validate DOB
    if (!DateTime::createFromFormat('Y-m-d', $dob)) {
        jsonResponse(false, 'Invalid date of birth.');
    }

    // Validate gender
    if (!in_array($gender, ['M', 'F', 'T'])) {
        jsonResponse(false, 'Invalid gender selection.');
    }

    // Rate limiting: max 5 OTP requests per IP per hour
    $ip = getRealIP();
    if (isRateLimited($ip)) {
        jsonResponse(false, 'Too many requests. Please try again after 1 hour.');
    }

    // Generate 6-digit OTP
    $otp = str_pad(random_int(100000, 999999), 6, '0', STR_PAD_LEFT);
    $otpHash = password_hash($otp, PASSWORD_BCRYPT);
    $expiry = date('Y-m-d H:i:s', time() + 300); // 5 minutes

    // Mask Aadhaar
    $maskedAadhaar = 'XXXX XXXX ' . substr($aadhaar, -4);

    // Store OTP in DB
    $db = getDB();
    $stmt = $db->prepare("
        INSERT INTO otp_sessions (aadhaar_hash, name, dob, gender, otp_hash, expires_at, ip_address, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, NOW())
        ON DUPLICATE KEY UPDATE otp_hash = VALUES(otp_hash), expires_at = VALUES(expires_at), attempts = 0
    ");
    $aadhaarHash = hash('sha256', $aadhaar . AADHAAR_SALT);
    $stmt->execute([$aadhaarHash, $name, $dob, $gender, $otpHash, $expiry, $ip]);
    $sessionId = $db->lastInsertId();

    // Store session
    $_SESSION['verification_session'] = $sessionId;
    $_SESSION['masked_mobile'] = 'XXXXXX' . (intval(substr($aadhaar, -4)) % 9000 + 1000);

    // In production: Send OTP via UIDAI API / SMS gateway
    // sendSMS($mobileNumber, $otp);
    // For demo: return OTP (REMOVE IN PRODUCTION)
    $demoOTP = DEMO_MODE ? $otp : null;

    logAudit('OTP_SENT', $aadhaarHash, $ip, 'success');

    jsonResponse(true, 'OTP sent successfully.', [
        'masked_mobile' => $_SESSION['masked_mobile'],
        'session_id'    => $sessionId,
        'expires_in'    => 300,
        'demo_otp'      => $demoOTP  // Remove in production!
    ]);
}

// =============================================
// VERIFY OTP
// =============================================
function handleVerifyOTP() {
    $otp       = sanitize($_POST['otp']       ?? '');
    $sessionId = intval($_POST['session_id']  ?? $_SESSION['verification_session'] ?? 0);

    if (!preg_match('/^\d{6}$/', $otp)) {
        jsonResponse(false, 'Invalid OTP format.');
    }

    $db = getDB();
    $ip = getRealIP();

    // Fetch session
    $stmt = $db->prepare("SELECT * FROM otp_sessions WHERE id = ? AND ip_address = ?");
    $stmt->execute([$sessionId, $ip]);
    $session = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$session) {
        jsonResponse(false, 'Session not found. Please start again.');
    }

    // Check expiry
    if (strtotime($session['expires_at']) < time()) {
        jsonResponse(false, 'OTP has expired. Please request a new one.');
    }

    // Check attempt limit (max 3)
    if ($session['attempts'] >= 3) {
        jsonResponse(false, 'Maximum OTP attempts exceeded. Please request a new OTP.');
    }

    // Verify OTP
    if (!password_verify($otp, $session['otp_hash'])) {
        // Increment attempts
        $db->prepare("UPDATE otp_sessions SET attempts = attempts + 1 WHERE id = ?")
           ->execute([$sessionId]);
        $remaining = 3 - ($session['attempts'] + 1);
        logAudit('OTP_FAILED', $session['aadhaar_hash'], $ip, 'failed');
        jsonResponse(false, "Incorrect OTP. {$remaining} attempt(s) remaining.");
    }

    // OTP verified — save verification record
    $refId = 'UIDAI' . strtoupper(substr(bin2hex(random_bytes(4)), 0, 8));
    $stmt = $db->prepare("
        INSERT INTO verification_logs 
        (aadhaar_hash, masked_aadhaar, name, dob, gender, status, reference_id, ip_address, verified_at)
        VALUES (?, ?, ?, ?, ?, 'Verified', ?, ?, NOW())
    ");
    $maskedAadhaar = 'XXXX XXXX ' . substr(hash('sha256', $session['aadhaar_hash']), 0, 4);
    $stmt->execute([
        $session['aadhaar_hash'],
        $maskedAadhaar,
        $session['name'],
        $session['dob'],
        $session['gender'],
        $refId,
        $ip
    ]);

    // Invalidate OTP session
    $db->prepare("DELETE FROM otp_sessions WHERE id = ?")->execute([$sessionId]);
    unset($_SESSION['verification_session']);

    logAudit('VERIFICATION_SUCCESS', $session['aadhaar_hash'], $ip, 'success');

    jsonResponse(true, 'Aadhaar verified successfully.', [
        'reference_id'   => $refId,
        'name'           => $session['name'],
        'dob'            => $session['dob'],
        'gender'         => $session['gender'],
        'masked_aadhaar' => $maskedAadhaar,
        'verified_at'    => date('d M Y, h:i:s A'),
    ]);
}

// =============================================
// GET LOGS (Admin)
// =============================================
function handleGetLogs() {
    verifyAdminToken();
    $db   = getDB();
    $page = max(1, intval($_GET['page'] ?? 1));
    $per  = 10;
    $off  = ($page - 1) * $per;
    $q    = sanitize($_GET['search'] ?? '');
    $status = sanitize($_GET['status'] ?? '');

    $where = '1=1';
    $params = [];
    if ($q) { $where .= " AND (name LIKE ? OR masked_aadhaar LIKE ?)"; $params[] = "%$q%"; $params[] = "%$q%"; }
    if ($status) { $where .= " AND status = ?"; $params[] = $status; }

    $total = $db->prepare("SELECT COUNT(*) FROM verification_logs WHERE $where");
    $total->execute($params);
    $totalCount = $total->fetchColumn();

    $stmt = $db->prepare("SELECT * FROM verification_logs WHERE $where ORDER BY verified_at DESC LIMIT $per OFFSET $off");
    $stmt->execute($params);
    $logs = $stmt->fetchAll(PDO::FETCH_ASSOC);

    jsonResponse(true, 'Logs fetched.', [
        'logs'  => $logs,
        'total' => $totalCount,
        'pages' => ceil($totalCount / $per),
        'page'  => $page
    ]);
}

// =============================================
// GET STATS (Admin Dashboard)
// =============================================
function handleGetStats() {
    verifyAdminToken();
    $db = getDB();
    $stats = [
        'total'   => $db->query("SELECT COUNT(*) FROM verification_logs")->fetchColumn(),
        'success' => $db->query("SELECT COUNT(*) FROM verification_logs WHERE status='Verified'")->fetchColumn(),
        'failed'  => $db->query("SELECT COUNT(*) FROM verification_logs WHERE status='Failed'")->fetchColumn(),
        'today'   => $db->query("SELECT COUNT(*) FROM verification_logs WHERE DATE(verified_at)=CURDATE()")->fetchColumn(),
        'weekly'  => $db->query("SELECT DATE(verified_at) as d, COUNT(*) as c FROM verification_logs WHERE verified_at >= DATE_SUB(NOW(),INTERVAL 7 DAY) GROUP BY d ORDER BY d")->fetchAll(PDO::FETCH_ASSOC),
    ];
    jsonResponse(true, 'Stats fetched.', $stats);
}

// =============================================
// EXPORT CSV (Admin)
// =============================================
function handleExportCSV() {
    verifyAdminToken();
    $db = getDB();
    $logs = $db->query("SELECT masked_aadhaar,name,dob,gender,status,reference_id,ip_address,verified_at FROM verification_logs ORDER BY verified_at DESC")->fetchAll(PDO::FETCH_ASSOC);

    header('Content-Type: text/csv');
    header('Content-Disposition: attachment; filename="aadhaar_logs_' . date('Ymd_His') . '.csv"');

    $out = fopen('php://output', 'w');
    fputcsv($out, ['Aadhaar (Masked)', 'Name', 'DOB', 'Gender', 'Status', 'Reference ID', 'IP Address', 'Verified At']);
    foreach ($logs as $row) fputcsv($out, array_values($row));
    fclose($out);
    exit;
}

// =============================================
// HELPERS
// =============================================
function sanitize($val) {
    return htmlspecialchars(strip_tags(trim($val)), ENT_QUOTES, 'UTF-8');
}

function jsonResponse($success, $message, $data = []) {
    echo json_encode(['success' => $success, 'message' => $message, 'data' => $data]);
    exit;
}

function getRealIP() {
    foreach (['HTTP_CF_CONNECTING_IP','HTTP_X_FORWARDED_FOR','REMOTE_ADDR'] as $key) {
        if (!empty($_SERVER[$key])) return explode(',', $_SERVER[$key])[0];
    }
    return '0.0.0.0';
}

function isRateLimited($ip) {
    $db = getDB();
    $stmt = $db->prepare("SELECT COUNT(*) FROM otp_sessions WHERE ip_address = ? AND created_at > DATE_SUB(NOW(), INTERVAL 1 HOUR)");
    $stmt->execute([$ip]);
    return $stmt->fetchColumn() >= 5;
}

function logAudit($event, $aadhaarHash, $ip, $status) {
    $db = getDB();
    $db->prepare("INSERT INTO audit_log (event, aadhaar_hash, ip_address, status, created_at) VALUES (?,?,?,?,NOW())")
       ->execute([$event, $aadhaarHash, $ip, $status]);
}

function verifyAdminToken() {
    $token = $_SERVER['HTTP_X_ADMIN_TOKEN'] ?? $_GET['token'] ?? '';
    if ($token !== ADMIN_TOKEN) {
        jsonResponse(false, 'Unauthorized. Invalid admin token.');
    }
}
