<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax']);
session_start();

$error = '';
$username = '';

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    if (!csrf_validate($_POST['csrf_token'] ?? null)) {
        http_response_code(403);
        $error = 'Invalid request, please try again.';
    }
    elseif ($username == '' || $password == '') {
        $error = 'Username and password are required.';
    }
    elseif (strlen($username) > 50) {
        $error = 'Username is too long.';
    }
    elseif (strlen($password) < 6) {
        $error = 'Password must be at least 6 characters.';
    }
    else {
        if (user_create($username, $password)) {
            header('Location: login.php', true, 302);
            exit;
        }
        $error = 'Username already taken.';
    }
}

$token = csrf_token();
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <?php if ($error != '') { ?>
    <p style="color:red"><?php echo htmlspecialchars($error); ?></p>
  <?php } ?>
  <form method="post" action="register.php">
    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($token); ?>">
    <label>Username <input name="username" value="<?php echo htmlspecialchars($username); ?>" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
  <p>Already have an account? <a href="login.php">Login</a></p>
</body></html>
