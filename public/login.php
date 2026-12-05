<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax']);
session_start();

if (isset($_SESSION['user_id'])) {
    header('Location: dashboard.php', true, 302);
    exit;
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    if (!csrf_validate($_POST['csrf_token'] ?? null)) {
        http_response_code(403);
        $error = 'Invalid request, please try again.';
    } else {
        $user = user_find($username);
        if ($user != null && password_verify($password, $user['password_hash'])) {
            session_regenerate_id(true);
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $user['username'];
            unset($_SESSION['csrf_token']);
            header('Location: dashboard.php', true, 302);
            exit;
        }
        http_response_code(401);
        $error = 'Wrong username or password.';
    }
}

$token = csrf_token();
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
  <?php if ($error) echo '<p style="color:red">' . htmlspecialchars($error) . '</p>'; ?>
  <form method="post" action="login.php">
    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($token); ?>">
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
  <p>No account? <a href="register.php">Register</a></p>
</body></html>
