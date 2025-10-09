<?php
// login.php
// Handles user login.
require_once 'config/db_connect.php';

$email = $password = "";
$errors = [];

// If user is already logged in, redirect them to the home page
if(isset($_SESSION["loggedin"]) && $_SESSION["loggedin"] === true){
    header("location: index.php");
    exit;
}

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    // Validate email
    if (empty(trim($_POST["email"]))) {
        $errors['email'] = "Please enter your email.";
    } else {
        $email = trim($_POST["email"]);
    }

    // Validate password
    if (empty(trim($_POST["password"]))) {
        $errors['password'] = "Please enter your password.";
    } else {
        $password = trim($_POST["password"]);
    }

    if (empty($errors)) {
        $sql = "SELECT id, username, email, password, is_verified FROM users WHERE email = ?";
        if ($stmt = $conn->prepare($sql)) {
            $stmt->bind_param("s", $param_email);
            $param_email = $email;

            if ($stmt->execute()) {
                $stmt->store_result();

                if ($stmt->num_rows == 1) {
                    $stmt->bind_result($id, $username, $db_email, $hashed_password, $is_verified);
                    if ($stmt->fetch()) {
                        if (password_verify($password, $hashed_password)) {
                            if(!$is_verified){
                                $errors['general'] = "Your account is not verified. Please complete the registration process.";
                            } else {
                                // Password is correct, now handle OTP
                                $otp = rand(100000, 999999);
                                $otp_expiry = date("Y-m-d H:i:s", strtotime("+10 minutes"));

                                $update_sql = "UPDATE users SET otp = ?, otp_expiry = ? WHERE id = ?";
                                if($update_stmt = $conn->prepare($update_sql)){
                                    $update_stmt->bind_param("ssi", $otp, $otp_expiry, $id);
                                    $update_stmt->execute();
                                    $update_stmt->close();
                                }
                                
                                // In a real app, send OTP via email/SMS
                                $_SESSION['otp_for_verification'] = $otp; // DEMO ONLY
                                $_SESSION['email_for_verification'] = $email;
                                $_SESSION['verification_purpose'] = 'login';
                                
                                header("location: verify_otp.php");
                                exit();
                            }
                        } else {
                            $errors['general'] = "Invalid email or password.";
                        }
                    }
                } else {
                    $errors['general'] = "Invalid email or password.";
                }
            } else {
                echo "Oops! Something went wrong. Please try again later.";
            }
            $stmt->close();
        }
    }
    $conn->close();
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login - Phishing Awareness</title>
    <link rel="stylesheet" href="assets/css/style.css">
    <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-sRIl4kxILFvY47J16cr9ZwB07vP4J8+LH7qKQnuqkuIAvNWLzeN8tE5YBujZqJLB" crossorigin="anonymous">
</head>
<body>
    <div class="auth-container">
        <div class="auth-card">
            <h2>Login to Your Account</h2>
            <p>Welcome back! Please enter your details.</p>
            <?php 
            if (!empty($errors['general'])) {
                echo '<div class="error-banner">' . $errors['general'] . '</div>';
            }
            ?>
            <form action="<?php echo htmlspecialchars($_SERVER["PHP_SELF"]); ?>" method="post">
                <div class="form-group">
                    <label>Email</label>
                    <input type="email" name="email" value="<?php echo $email; ?>">
                    <span class="error-text"><?php echo $errors['email'] ?? ''; ?></span>
                </div>
                <div class="form-group">
                    <label>Password</label>
                    <input type="password" name="password">
                    <span class="error-text"><?php echo $errors['password'] ?? ''; ?></span>
                </div>
                <div class="form-group">
                    <input type="submit" class="btn" value="Login">
                </div>
                <p>Don't have an account? <a href="register.php">Sign up</a></p>
            </form>
        </div>
    </div>
</body>
</html>
