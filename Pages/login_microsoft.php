<?php
session_start();
require_once('../includes/db_connection.php'); 
require_once('../includes/load_env.php');

// 1. Verify authorization code and state parameter exist
if (!isset($_GET['code']) || !isset($_GET['state'])) {
    header("Location: login.php?error=" . urlencode("Authorization code or state is missing from the request."));
    exit;
}

// 2. Validate state parameter to mitigate CSRF attacks
if (empty($_SESSION['oauth_state']) || $_GET['state'] !== $_SESSION['oauth_state']) {
    header("Location: login.php?error=" . urlencode("Invalid state parameter. Possible CSRF attack detected."));
    exit;
}

// Load Microsoft client configurations from environment variables
$tenant_id = $_ENV['MICROSOFT_TENANT_ID'] ?? '';
$client_id = $_ENV['MICROSOFT_CLIENT_ID'] ?? '';
$client_secret = $_ENV['MICROSOFT_CLIENT_SECRET'] ?? '';
$redirect_uri = $_ENV['MICROSOFT_REDIRECT_URI'] ?? '';

// Automatically handle localhost testing dynamically
if (isset($_SERVER['HTTP_HOST']) && ($_SERVER['HTTP_HOST'] === 'localhost' || $_SERVER['HTTP_HOST'] === '127.0.0.1')) {
    $redirect_uri = 'http://' . $_SERVER['HTTP_HOST'] . '/Pages/login_microsoft.php';
}

if (empty($tenant_id) || empty($client_id) || empty($client_secret) || empty($redirect_uri)) {
    header("Location: login.php?error=" . urlencode("Microsoft authentication is not fully configured on the server."));
    exit;
}

// 3. Exchange authorization code for access token via cURL POST request
$token_url = "https://login.microsoftonline.com/" . urlencode($tenant_id) . "/oauth2/v2.0/token";
$post_data = [
    'client_id' => $client_id,
    'client_secret' => $client_secret,
    'code' => $_GET['code'],
    'redirect_uri' => $redirect_uri,
    'grant_type' => 'authorization_code',
];

$ch = curl_init();
curl_setopt($ch, CURLOPT_URL, $token_url);
curl_setopt($ch, CURLOPT_POST, true);
curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($post_data));
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_HTTPHEADER, [
    'Content-Type: application/x-www-form-urlencoded'
]);

$response = curl_exec($ch);
if (curl_errno($ch)) {
    $curl_error = curl_error($ch);
    curl_close($ch);
    header("Location: login.php?error=" . urlencode("Failed to connect to Microsoft token server: $curl_error"));
    exit;
}

$http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
curl_close($ch);

$token_data = json_decode($response, true);
if ($http_code !== 200 || !isset($token_data['access_token'])) {
    $error_msg = $token_data['error_description'] ?? $token_data['error'] ?? 'Unknown authentication error';
    header("Location: login.php?error=" . urlencode("Microsoft Token Exchange failed: $error_msg"));
    exit;
}

$access_token = $token_data['access_token'];

// 4. Request user details from Microsoft Graph API
$user_url = "https://graph.microsoft.com/v1.0/me";
$ch = curl_init();
curl_setopt($ch, CURLOPT_URL, $user_url);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_HTTPHEADER, [
    "Authorization: Bearer $access_token",
    "Accept: application/json"
]);

$user_response = curl_exec($ch);
if (curl_errno($ch)) {
    $curl_error = curl_error($ch);
    curl_close($ch);
    header("Location: login.php?error=" . urlencode("Failed to retrieve user details from Microsoft: $curl_error"));
    exit;
}

$http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
curl_close($ch);

$user_data = json_decode($user_response, true);
if ($http_code !== 200 || !isset($user_data['userPrincipalName'])) {
    $error_msg = $user_data['error']['message'] ?? 'Could not retrieve profile info';
    header("Location: login.php?error=" . urlencode("Microsoft Graph API error: $error_msg"));
    exit;
}

// Mail could be null depending on exchange settings, userPrincipalName is always populated
$email = $user_data['mail'] ?? $user_data['userPrincipalName'] ?? null;
$full_name = $user_data['displayName'] ?? 'Microsoft User';
$microsoft_id = $user_data['id'] ?? null; // Unique Microsoft account identifier

if (empty($email)) {
    header("Location: login.php?error=" . urlencode("No email address associated with this Microsoft account."));
    exit;
}

// 5. Query user database to find or create the account
try {
    // Database Migration Check: Ensure 'microsoft_id' column exists in 'users' table
    $check_column = $pdo->query("SHOW COLUMNS FROM users LIKE 'microsoft_id'");
    if ($check_column->rowCount() === 0) {
        $pdo->exec("ALTER TABLE users ADD COLUMN microsoft_id VARCHAR(255) DEFAULT NULL AFTER email");
    }

    // 1. Check if user already exists with this microsoft_id
    $stmt = $pdo->prepare("SELECT * FROM users WHERE microsoft_id = ?");
    $stmt->execute([$microsoft_id]);
    $user = $stmt->fetch();

    if (!$user) {
        // 2. Check if user exists with this email (if microsoft_id wasn't set yet)
        $stmt = $pdo->prepare("SELECT * FROM users WHERE email = ?");
        $stmt->execute([$email]);
        $user = $stmt->fetch();
        
        if ($user) {
            // Update user with microsoft_id
            $stmt = $pdo->prepare("UPDATE users SET microsoft_id = ? WHERE id = ?");
            $stmt->execute([$microsoft_id, $user['id']]);
        } else {
            // 3. Create new user
            $stmt = $pdo->prepare("INSERT INTO users (full_name, email, microsoft_id) VALUES (?, ?, ?)");
            $stmt->execute([$full_name, $email, $microsoft_id]);
            $user_id = $pdo->lastInsertId();
            
            $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
            $stmt->execute([$user_id]);
            $user = $stmt->fetch();
        }
    }

    // Check if user is locked out
    if (isset($user['lockout_until']) && $user['lockout_until'] && strtotime($user['lockout_until']) > time()) {
        $remaining = ceil((strtotime($user['lockout_until']) - time()) / 60);
        header("Location: login.php?error=" . urlencode("Account locked. Try again in $remaining minutes."));
        exit;
    }

    // Reset failed login attempts on successful sign-in
    if (isset($user['failed_attempts'])) {
        $reset = $pdo->prepare("UPDATE users SET failed_attempts = 0, lockout_until = NULL WHERE id = ?");
        $reset->execute([$user['id']]);
    }

    // Establish session (matching traditional and Google patterns)
    $_SESSION['user_id'] = $user['id'];
    $_SESSION['email'] = $user['email'];
    $_SESSION['full_name'] = $user['full_name'];
    $_SESSION['role'] = 'student'; 
    $_SESSION['just_logged_in'] = true;
    $_SESSION['microsoft_id'] = $user['microsoft_id'];

    // Auth succeeded, clear oauth_state from session
    unset($_SESSION['oauth_state']);

    header("Location: ../index.php");
    exit;

} catch (PDOException $e) {
    header("Location: login.php?error=" . urlencode("Internal database error: " . $e->getMessage()));
    exit;
}
?>
