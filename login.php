<?php
session_start();
require_once 'db.php';

// Configuration - Should match register.php
define('PEPPER', 'your-secret-pepper-value-here'); 
define('MAX_USERNAME_LENGTH', 20);
define('MAX_EMAIL_LENGTH', 30);
define('MIN_PASSWORD_LENGTH', 8);
define('PASSWORD_HASH_ALGO', 'sha256');

// Security headers
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("X-XSS-Protection: 1; mode=block");
header("Referrer-Policy: strict-origin-when-cross-origin");

header("X-Powered-By: None");
header_remove("Server");

// Disable caching of sensitive pages
header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");
header("Cache-Control: post-check=0, pre-check=0", false);
header("Pragma: no-cache");

// Initialize variables
$username = '';
$error = $success = '';

// If form is submitted
if ($_SERVER["REQUEST_METHOD"] == "POST") {
    // Generate CSRF token if not exists
    if (!isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    
    // Verify CSRF token
    if (!isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $error = "Invalid CSRF token!";
        error_log("CSRF token validation failed - Possible CSRF attack");
        header("HTTP/1.1 403 Forbidden");
    } else {
        // Sanitize and validate inputs
        $username = trim(filter_input(INPUT_POST, "username", FILTER_SANITIZE_STRING));
        $password = $_POST["password"] ?? ''; // Don't trim passwords

        // Validate inputs
        if (empty($username) || empty($password)) {
            $error = "All fields are required!";
        } elseif (!preg_match('/^[a-zA-Z_]+$/', $username)) {
            $error = "Invalid username format!";
        } elseif (strlen($username) > MAX_USERNAME_LENGTH) {
            $error = "Username too long!";
        } else {
            // Prepare SQL to get user
            $query = "SELECT id, username, password FROM users WHERE username = ? LIMIT 1";
            $stmt = $conn->prepare($query);
            
            if ($stmt === false) {
                $error = "Database error. Please try again later.";
                error_log("Prepare failed: " . htmlspecialchars($conn->error));
            } else {
                $stmt->bind_param("s", $username);
                
                if (!$stmt->execute()) {
                    $error = "Database error. Please try again later.";
                    error_log("Execute failed: " . htmlspecialchars($stmt->error));
                } else {
                    $result = $stmt->get_result();
                    
                    if ($result->num_rows === 0) {
                        // Username not found - but don't reveal that to user
                        $error = "Invalid username or password!";
                        // Log failed attempt
                        error_log("Failed login attempt for username: " . htmlspecialchars($username));
                    } else {
                        $user = $result->fetch_assoc();
                        
                        // Verify password with pepper
                        $hashed_input = hash(PASSWORD_HASH_ALGO, PEPPER . $password);
                        
                        if ($hashed_input === false) {
                            $error = "Password verification failed. Please try again.";
                            error_log("Password hashing failed for user: " . htmlspecialchars($username));
                        } elseif (hash_equals($user['password'], $hashed_input)) {
                            // Login successful
                            $_SESSION['user_id'] = $user['id'];
                            $_SESSION['username'] = $user['username'];
                            $_SESSION['logged_in'] = true;
                            
                            // Regenerate session ID to prevent session fixation
                            session_regenerate_id(true);
                            
                            // Invalidate CSRF token after successful use
                            unset($_SESSION['csrf_token']);
                            
                            // Clear sensitive data
                            $password = $hashed_input = '';
                            unset($password, $hashed_input);
                            
                            // Set success message for SweetAlert
                            $success = "Login successful! Redirecting to dashboard...";
                        } else {
                            // Password doesn't match
                            $error = "Invalid username or password!";
                            // Log failed attempt
                            error_log("Failed login attempt for user ID: " . $user['id']);
                        }
                    }
                }
                $stmt->close();
            }
        }
        
        // Clear sensitive data if not already done
        $password = '';
        unset($password);
    }
}

// Generate new CSRF token if not exists
if (!isset($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Close connection
if (isset($conn)) {
    $conn->close();
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; style-src 'self' https://cdnjs.cloudflare.com 'unsafe-inline'; img-src 'self' data:; font-src 'self' https://cdnjs.cloudflare.com; connect-src 'self'; frame-ancestors 'none';">
    <title>Login</title>
    <meta http-equiv="cache-control" content="no-cache, no-store, must-revalidate">
    <meta http-equiv="pragma" content="no-cache">
    <meta http-equiv="expires" content="0">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
    <script src="https://cdn.jsdelivr.net/npm/sweetalert2@11"></script>
    <style>
    * {
        margin: 0;
        padding: 0;
        box-sizing: border-box;
        font-family: 'Arial', sans-serif;
    }
    body {
        background: #081b29;
        display: flex;
        justify-content: center;
        align-items: center;
        min-height: 100vh;
        color: #fff;
    }
    .wrapper {
        width: 100%;
        max-width: 450px;
        padding: 25px;
        animation: fadeIn 1s ease-in-out;
    }
    
    @keyframes fadeIn {
       0% { opacity: 0; transform: translateY(-20px); }
       100% { opacity: 1; transform: translateY(0); }
    }
    .form {
        background: #0a2a43;
        padding: 30px;
        border-radius: 15px;
        box-shadow: 0 0 30px rgba(0, 238, 255, 0.1);
    }

    .logo-container {
        text-align: center;
        margin-bottom: 20px;
    }

    .logo {
        width: 80px;
        height: 80px;
        object-fit: cover;
        border-radius: 50%;
        border: 2px solid #0ef;
        background: #081b29;
        padding: 5px;
        box-shadow: 0 0 10px rgba(0, 238, 255, 0.5);
    }

    .title {
        text-align: center;
        margin-bottom: 25px;
        color: #0ef;
        font-size: 28px;
    }
    .inp {
        position: relative;
        margin-bottom: 25px;
    }
    .inp i {
        position: absolute;
        left: 10px;
        top: 50%;
        transform: translateY(-50%);
        color: #0ef;
        font-size: 15px;
    }
    .input {
        width: 100%;
        padding: 10px 10px 10px 30px;
        background: rgba(0, 238, 255, 0.1);
        border: 1px solid rgba(0, 238, 255, 0.3);
        border-radius: 5px;
        color: #fff;
        font-size: 14px;
        transition: all 0.3s;
    }
    .input:focus {
        outline: none;
        border-color: #0ef;
        box-shadow: 0 0 10px rgba(0, 238, 255, 0.5);
    }
    .input::placeholder {
        color: rgba(255, 255, 255, 0.5);
    }
    
    .password-container {
        position: relative;
    }
    
    .toggle-password {
        position: absolute;
        right: 10px;
        top: 50%;
        transform: translateY(-50%);
        cursor: pointer;
        color: #0ef;
    }
    
    .submit {
        width: 100%;
        padding: 11px;
        background: #0ef;
        color: #081b29;
        border: none;
        border-radius: 5px;
        font-size: 15px;
        font-weight: bold;
        cursor: pointer;
        transition: all 0.3s;
        margin-top: 5px;
    }
    .submit:hover {
        background: #08c;
        transform: translateY(-2px);
    }
    .footer {
        text-align: center;
        margin-top: 20px;
        color: rgba(255, 255, 255, 0.7);
    }
    .link {
        color: #0ef;
        text-decoration: none;
        transition: all 0.3s;
    }
    .link:hover {
        text-decoration: underline;
    }
    .forgot-password {
        text-align: right;
        margin-top: -15px;
        margin-bottom: 15px;
    }
    @media (max-width: 500px) {
        .form {
            padding: 20px;
        }
        .title {
            font-size: 20px;
        }
        .input {
            padding: 12px 12px 12px 40px;
            font-size: 14px;
        }
        .inp i {
            font-size: 14px;
        }
        .submit {
            padding: 12px;
            font-size: 16px;
        }
    }
    </style>
</head>
<body>
    <div class="wrapper">
        <form action="login.php" method="POST" class="form" onsubmit="return validateForm()" autocomplete="off">
            <h1 class="title">Login</h1>
            
            <!-- Add CSRF token -->
            <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token']); ?>">
            
            <div class="inp">
                <i class="fa-solid fa-user"></i>
                <input type="text" name="username" id="username" class="input" placeholder="Username" required 
                    value="<?php echo htmlspecialchars($username); ?>"
                    pattern="[A-Za-z_]{5,20}"
                    title="5-20 characters. Only letters and underscores allowed"
                    minlength="5"
                    maxlength="<?php echo MAX_USERNAME_LENGTH; ?>"
                    onkeypress="return /[a-zA-Z_]/.test(event.key)"
                    autocomplete="username">
            </div>

            <div class="inp">
                <i class="fa-solid fa-lock"></i>
                <div class="password-container">
                    <input type="password" name="password" id="password" class="input" 
                           placeholder="Password" required
                           minlength="<?php echo MIN_PASSWORD_LENGTH; ?>"
                           autocomplete="current-password">
                </div>
            </div>

            <button type="submit" class="submit" id="submit-btn">LOGIN</button>
            <p class="footer">Don't have an account? <a href="register.php" class="link">Register</a></p>
        </form>
    </div>

    <script>

        // Prevent pasting numbers in username field
        document.getElementById('username').addEventListener('paste', function(e) {
            const pasteData = e.clipboardData.getData('text');
            if (/\d/.test(pasteData)) {
                e.preventDefault();
                showErrorAlert("Invalid Paste", "Username cannot contain numbers");
            }
        });

        // Prevent input of numbers in username field
        document.getElementById('username').addEventListener('input', function(e) {
            this.value = this.value.replace(/[^a-zA-Z_]/g, '');
        });

        // Show error alert
        function showErrorAlert(title, text) {
            Swal.fire({
                icon: "error",
                title: title,
                text: text,
                width: "350px",
                confirmButtonText: "OK",
                allowOutsideClick: false
            });
        }

        // Show success alert and redirect
        function showSuccessAlert(title, text, redirectUrl) {
            Swal.fire({
                icon: "success",
                title: title,
                text: text,
                width: "350px",
                showConfirmButton: false,
                timer: 2000,
                timerProgressBar: true,
                allowOutsideClick: false
            }).then(() => {
                window.location.href = redirectUrl;
            });
        }

        // Form validation
        function validateForm() {
            const username = document.getElementById('username').value;
            const password = document.getElementById('password').value;
            const usernameRegex = /^[A-Za-z_]+$/;
            const minLength = <?php echo MIN_PASSWORD_LENGTH; ?>;
            
            // Disable submit button to prevent double submission
            document.getElementById('submit-btn').disabled = true;
            
            if (!usernameRegex.test(username)) {
                showErrorAlert("Invalid Username", "Username can only contain letters and underscores");
                document.getElementById('submit-btn').disabled = false;
                return false;
            }
            
            if (password.length < minLength) {
                showErrorAlert("Password Too Short", `Password must be at least ${minLength} characters long`);
                document.getElementById('submit-btn').disabled = false;
                return false;
            }
            
            return true;
        }

        <?php if (!empty($error)) { ?>
            document.addEventListener('DOMContentLoaded', function() {
                Swal.fire({
                    icon: "error",
                    title: "Login Failed",
                    text: "<?php echo addslashes($error); ?>",
                    width: "400px",
                    confirmButtonText: "OK",
                    allowOutsideClick: false
                }).then(() => {
                    document.getElementById('submit-btn').disabled = false;
                });
            });
        <?php } elseif (!empty($success)) { ?>
            document.addEventListener('DOMContentLoaded', function() {
                Swal.fire({
                    icon: "success",
                    title: "Welcome back, <?php echo htmlspecialchars($_SESSION['username'] ?? 'User'); ?>!",
                    text: "<?php echo addslashes($success); ?>",
                    width: "400px",
                    showConfirmButton: false,
                    timer: 2000,
                    timerProgressBar: true,
                    allowOutsideClick: false,
                    didClose: () => {
                        window.location.href = "dashboard.php";
                    }
                });
            });
        <?php } ?>

          // Disable right-click context menu
        document.addEventListener('contextmenu', function(e) {
        e.preventDefault();
    });

    document.onkeydown = function(e) {
    // F12
    if (e.keyCode === 123) return false;
    // Ctrl+Shift+I
    if (e.ctrlKey && e.shiftKey && e.keyCode === 73) return false;
    // Ctrl+Shift+J
    if (e.ctrlKey && e.shiftKey && e.keyCode === 74) return false;
    // Ctrl+U (view source)
    if (e.ctrlKey && e.keyCode === 85) return false;
};

// Prevent opening developer tools via browser menu
        setInterval(function() {
            if (window.outerWidth - window.innerWidth > 100 || 
                window.outerHeight - window.innerHeight > 100) {
                // Developer tools might be open
                window.location.href = "about:blank";
            }
        }, 1000);
    </script>
</body>
</html>