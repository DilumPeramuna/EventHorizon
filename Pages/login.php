<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login - EventHorizan</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&display=swap" rel="stylesheet">
    <style>
        body { font-family: 'Inter', sans-serif; }

        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(10px); }
            to { opacity: 1; transform: translateY(0); }
        }

        /* 80% Ratio-Safe Scaling for Desktop */
        @media (min-width: 1024px) {
          .scaled-content {
            zoom: 0.8;
            -moz-transform: scale(0.8);
            -moz-transform-origin: top center;
          }
        }
    </style>
</head>
<?php
session_start();
require_once('../includes/db_connection.php'); 
require_once('../includes/csrf_helper.php');
require_once('../includes/load_env.php');

$message = $_GET['error'] ?? '';

// Generate secure random state for CSRF mitigation in OAuth
if (empty($_SESSION['oauth_state'])) {
    $_SESSION['oauth_state'] = bin2hex(random_bytes(16));
}

// Build Microsoft OAuth URL
$microsoft_client_id = $_ENV['MICROSOFT_CLIENT_ID'] ?? '';
$microsoft_tenant_id = $_ENV['MICROSOFT_TENANT_ID'] ?? '';
$microsoft_redirect_uri = $_ENV['MICROSOFT_REDIRECT_URI'] ?? '';

// Automatically handle localhost testing dynamically
if (isset($_SERVER['HTTP_HOST']) && ($_SERVER['HTTP_HOST'] === 'localhost' || $_SERVER['HTTP_HOST'] === '127.0.0.1')) {
    $microsoft_redirect_uri = 'http://' . $_SERVER['HTTP_HOST'] . '/Pages/login_microsoft.php';
}

$microsoft_auth_url = '';
if ($microsoft_client_id && $microsoft_tenant_id) {
    $microsoft_auth_url = "https://login.microsoftonline.com/" . urlencode($microsoft_tenant_id) . "/oauth2/v2.0/authorize?" . http_build_query([
        'client_id' => $microsoft_client_id,
        'response_type' => 'code',
        'redirect_uri' => $microsoft_redirect_uri,
        'response_mode' => 'query',
        'scope' => 'User.Read',
        'state' => $_SESSION['oauth_state']
    ]);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf_token($_POST['csrf_token'] ?? '')) {
        $message = "Invalid security token. Please refresh the page.";
    } else {
        $input = trim($_POST['email']); // This field will now accept Email or Username
        $password = $_POST['password'];
    
        // 1. Try student login (users table)
        $stmt = $pdo->prepare("SELECT * FROM users WHERE email = ?");
        $stmt->execute([$input]);
        $user = $stmt->fetch();
    
        if ($user && password_verify($password, $user['password'])) {
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['email'] = $user['email'];
            $_SESSION['full_name'] = $user['full_name'];
            $_SESSION['role'] = 'student';
            $_SESSION['just_logged_in'] = true;
            $_SESSION['google_id'] = $user['google_id']; // For calendar sync
    
            header("Location: ../index.php");
            exit;
        } 
        
        // 2. Try admin login (admin_users table)
        $stmt = $pdo->prepare("SELECT * FROM admin_users WHERE username = ?");
        $stmt->execute([$input]);
        $admin = $stmt->fetch();
        if ($admin && password_verify($password, $admin['password'])) {
            $_SESSION['admin_logged_in'] = true;
            $_SESSION['admin_id'] = $admin['id'];
            $_SESSION['admin_username'] = $admin['username'];
            $_SESSION['admin_role'] = $admin['role'];
            $_SESSION['club_id'] = $admin['club_id'];
            $_SESSION['role'] = $admin['role']; // super_admin or club_admin
            
            if ($admin['role'] === 'super_admin') {
                header("Location: ../Admin_Dashboard/super_admin_dashboard.php");
            } else {
                header("Location: ../Admin_Dashboard/club_admin_dashboard.php");
            }
            exit;
        }

        $message = "Invalid email/username or password.";
    }
}
?>

<body class="bg-gradient-to-br from-slate-50 to-slate-100 min-h-screen flex items-center justify-center p-4">

<!-- ==========================
      LOGIN CONTAINER
========================== -->
<div class="scaled-content w-full flex items-center justify-center">
    <div class="w-full max-w-md bg-white/90 backdrop-blur-xl p-8 sm:p-10 rounded-3xl shadow-2xl border border-gray-200 animate-[fadeIn_0.5s_ease-out]">

    <h2 class="text-3xl font-extrabold text-center text-gray-900 mb-6 tracking-tight">
        Welcome Back
    </h2>

    <?php if ($message): ?>
        <p class="mb-4 text-red-600 font-semibold text-center bg-red-50 border border-red-200 rounded-xl py-3">
            <?= $message ?>
        </p>
    <?php endif; ?>

    <form method="POST" class="space-y-6">
        <?php csrf_field(); ?>

        <!-- Email or Username -->
        <div>
            <label class="block text-gray-700 font-semibold mb-2 ml-1">Email or Username</label>
            <input 
                type="text" 
                name="email"
                placeholder="yours@example.com or username"
                class="w-full px-4 py-3 bg-gray-50 border border-gray-200 rounded-xl 
                       focus:ring-2 focus:ring-blue-500 focus:border-blue-500 outline-none transition"
                required>
        </div>

        <!-- Password -->
        <div>
            <label class="block text-gray-700 font-semibold mb-2 ml-1">Password</label>
            <input 
                type="password" 
                name="password"
                placeholder="••••••••"
                class="w-full px-4 py-3 bg-gray-50 border border-gray-200 rounded-xl 
                       focus:ring-2 focus:ring-blue-500 focus:border-blue-500 outline-none transition"
                required>
        </div>

        <!-- Submit -->
        <button 
            type="submit"
            class="w-full bg-blue-600 text-white py-3.5 rounded-xl font-bold 
                   shadow-lg shadow-blue-200 hover:bg-blue-700 hover:shadow-xl 
                   active:scale-[0.98] transition-all duration-200">
            Login
        </button>

        <?php if ($microsoft_auth_url): ?>
        <!-- Divider -->
        <div class="relative flex py-2 items-center">
            <div class="flex-grow border-t border-gray-200"></div>
            <span class="flex-shrink mx-4 text-gray-400 text-sm font-semibold">or</span>
            <div class="flex-grow border-t border-gray-200"></div>
        </div>

        <!-- Microsoft Login Button -->
        <a href="<?= htmlspecialchars($microsoft_auth_url) ?>" 
           class="w-full flex items-center justify-center gap-3 bg-white text-gray-700 border border-gray-300 py-3 rounded-xl font-bold 
                  shadow-sm hover:bg-gray-50 active:scale-[0.98] transition-all duration-200">
            <svg class="w-5 h-5" viewBox="0 0 23 23" fill="none" xmlns="http://www.w3.org/2000/svg">
                <path d="M0 0H11V11H0V0Z" fill="#F25022"/>
                <path d="M12 0H23V11H12V0Z" fill="#7FBA00"/>
                <path d="M0 12H11V23H0V12Z" fill="#00A1F1"/>
                <path d="M12 12H23V23H12V12Z" fill="#FFB900"/>
            </svg>
            Sign in with Microsoft
        </a>
        <?php endif; ?>
    </form>

    <!-- SIGNUP LINK -->
    <p class="mt-8 text-center text-gray-600">
        Don’t have an account? 
        <a href="signup.php" class="text-blue-600 font-bold hover:text-blue-700 hover:underline transition">
            Sign Up
        </a>
    </p>

</div>

<style>
@keyframes fadeIn {
    from { opacity: 0; transform: translateY(10px); }
    to { opacity: 1; transform: translateY(0); }
}
</style>

</body>
</html>
