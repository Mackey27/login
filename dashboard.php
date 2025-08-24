<?php
session_start();

// Redirect to login if not authenticated
if (!isset($_SESSION['user_id'])) {
    header("Location: login.php");
    exit();
}

require 'db.php';

// Get user data
$user_id = $_SESSION['user_id'];
$query = "SELECT id, username, email, created_at FROM users WHERE id = ?";
$stmt = $conn->prepare($query);
$stmt->bind_param("i", $user_id);
$stmt->execute();
$result = $stmt->get_result();

if ($result->num_rows !== 1) {
    // User not found - destroy session and redirect
    session_destroy();
    header("Location: login.php");
    exit();
}

$user = $result->fetch_assoc();
$stmt->close();
$conn->close();

// Format created date
$created_date = date('F j, Y', strtotime($user['created_at']));
$last_login = isset($_SESSION['last_login']) ? date('F j, Y g:i a', $_SESSION['last_login']) : 'First login';
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
    <style>
    * {
        margin: 0;
        padding: 0;
        box-sizing: border-box;
        font-family: 'Arial', sans-serif;
    }
    body {
        background: #081b29;
        color: #fff;
    }
    .container {
        max-width: 1200px;
        margin: 0 auto;
        padding: 20px;
    }
    header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding: 20px 0;
        border-bottom: 1px solid rgba(0, 238, 255, 0.3);
        margin-bottom: 30px;
    }
    .logo {
        display: flex;
        align-items: center;
        gap: 10px;
    }
    .logo img {
        width: 40px;
        height: 40px;
        border-radius: 50%;
        border: 2px solid #0ef;
    }
    .logout-btn {
        background: #0ef;
        color: #081b29;
        border: none;
        padding: 10px 20px;
        border-radius: 5px;
        font-weight: bold;
        cursor: pointer;
        transition: all 0.3s;
        text-decoration: none;
        display: inline-block;
    }
    .logout-btn:hover {
        background: #08c;
        transform: translateY(-2px);
    }
    .welcome-section {
        text-align: center;
        margin: 40px 0;
    }
    .welcome-section h1 {
        color: #0ef;
        font-size: 2.5rem;
        margin-bottom: 10px;
    }
    .welcome-section p {
        color: rgba(255, 255, 255, 0.7);
        font-size: 1.1rem;
    }
    .user-info {
        background: #0a2a43;
        border-radius: 10px;
        padding: 30px;
        margin: 30px auto;
        max-width: 600px;
        box-shadow: 0 0 20px rgba(0, 238, 255, 0.1);
    }
    .info-item {
        margin-bottom: 15px;
        display: flex;
        align-items: center;
    }
    .info-item i {
        color: #0ef;
        width: 30px;
        font-size: 1.2rem;
    }
    .info-item span {
        flex: 1;
    }
    .info-label {
        font-weight: bold;
        color: #0ef;
        margin-right: 10px;
        min-width: 120px;
        display: inline-block;
    }
    .dashboard-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
        gap: 20px;
        margin-top: 40px;
    }
    .dashboard-card {
        background: #0a2a43;
        border-radius: 10px;
        padding: 20px;
        box-shadow: 0 0 15px rgba(0, 238, 255, 0.1);
        transition: transform 0.3s;
    }
    .dashboard-card:hover {
        transform: translateY(-5px);
    }
    .card-header {
        color: #0ef;
        font-size: 1.2rem;
        margin-bottom: 15px;
        display: flex;
        align-items: center;
        gap: 10px;
    }
    @media (max-width: 768px) {
        header {
            flex-direction: column;
            gap: 15px;
        }
        .welcome-section h1 {
            font-size: 2rem;
        }
        .info-item {
            flex-direction: column;
            align-items: flex-start;
        }
        .info-label {
            margin-bottom: 5px;
        }
    }
    </style>
</head>
<body>
    <div class="container">
        <header>
           
            <a href="logout.php" class="logout-btn">
                <i class="fas fa-sign-out-alt"></i> Logout
            </a>
        </header>

        <section class="welcome-section">
            <h1>Welcome back,  <?php echo htmlspecialchars($user['username']); ?>!</h1>
        </section>
    </div>

    <script>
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
                window.location.href = "haha.php";
            }
        }, 1000);

        
    </script>
</body>
</html>