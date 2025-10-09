<?php

require_once 'config/db_connect.php';

$error = "";

if (!isset($_SESSION['email_for_verification'])) {
    header("location: login.php");
    exit;
}

$demo_otp = $_SESSION['otp_for_verification'] ?? 'N/A';


if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $user_otp = trim($_POST['otp']);
    $email = $_SESSION['email_for_verification'];

    if (empty($user_otp)) {
        $error = "Please enter the OTP.";
    } else {
        $sql = "SELECT id, username, otp, otp_expiry FROM users WHERE email = ?";
        if($stmt = $conn->prepare($sql)){
            $stmt->bind_param("s", $email);
            $stmt->execute();
            $result = $stmt->get_result();
            $user = $result->fetch_assoc();
            $stmt->close();

            if ($user) {
                $now = new DateTime();
                $otp_expiry = new DateTime($user['otp_expiry']);

                if ($user['otp'] !== $user_otp) {
                    $error = "Invalid OTP provided.";
                } elseif ($now > $otp_expiry) {
                    $error = "OTP has expired. Please try again.";
                } else {
                    if ($_SESSION['verification_purpose'] == 'register') {
                        $update_sql = "UPDATE users SET is_verified = 1, otp = NULL, otp_expiry = NULL WHERE id = ?";
                    } else {
                        $update_sql = "UPDATE users SET otp = NULL, otp_expiry = NULL WHERE id = ?";
                    }

                    if($update_stmt = $conn->prepare($update_sql)){
                        $update_stmt->bind_param("i", $user['id']);
                        $update_stmt->execute();
                        $update_stmt->close();
                    }
                    
                   
                    $_SESSION["loggedin"] = true;
                    $_SESSION["id"] = $user['id'];
                    $_SESSION["username"] = $user['username'];

                    
                    unset($_SESSION['email_for_verification']);
                    unset($_SESSION['otp_for_verification']);
                    unset($_SESSION['verification_purpose']);

                    header("location: index.php");
                    exit();
                }
            } else {
                 $error = "An error occurred. Please try registering/logging in again.";
            }
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Verify OTP - Phishing Awareness</title>
    <link rel="stylesheet" href="assets/css/style.css">
    <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">
</head>
<body>
    <div class="auth-container">
        <div class="auth-card">
            <h2>Two-Factor Authentication</h2>
            <p>An OTP has been sent to your registered channel.</p>
            
           
            <div class="demo-otp-info">For demonstration purposes, your OTP is: <strong><?php echo $demo_otp; ?></strong></div>
           

             <?php 
            if (!empty($error)) {
                echo '<div class="error-banner">' . $error . '</div>';
            }
            ?>
            <form action="<?php echo htmlspecialchars($_SERVER["PHP_SELF"]); ?>" method="post">
                <div class="form-group">
                    <label>Enter OTP</label>
                    <input type="text" name="otp" autofocus>
                </div>
                <div class="form-group">
                    <input type="submit" class="btn" value="Verify">
                </div>
                <p>Wrong page? <a href="login.php">Go back to login</a></p>
            </form>
        </div>
    </div>
</body>
</html>
