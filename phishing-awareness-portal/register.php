<?php

require_once 'config/db_connect.php';

$username = $email = $password = "";
$errors = [];

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    if (empty(trim($_POST["username"]))) {
        $errors['username'] = "Please enter a username.";
    } else {
        $sql = "SELECT id FROM users WHERE username = ?";
        if ($stmt = $conn->prepare($sql)) {
            $stmt->bind_param("s", $param_username);
            $param_username = trim($_POST["username"]);
            if ($stmt->execute()) {
                $stmt->store_result();
                if ($stmt->num_rows == 1) {
                    $errors['username'] = "This username is already taken.";
                } else {
                    $username = trim($_POST["username"]);
                }
            } else {
                echo "Oops! Something went wrong. Please try again later.";
            }
            $stmt->close();
        }
    }

   
    if (empty(trim($_POST["email"]))) {
        $errors['email'] = "Please enter an email.";
    } elseif (!filter_var(trim($_POST["email"]), FILTER_VALIDATE_EMAIL)) {
        $errors['email'] = "Invalid email format.";
    } else {
       
        $sql = "SELECT id FROM users WHERE email = ?";
        if($stmt = $conn->prepare($sql)){
            $stmt->bind_param("s", $param_email);
            $param_email = trim($_POST["email"]);
            if($stmt->execute()){
                $stmt->store_result();
                if($stmt->num_rows == 1){
                    $errors['email'] = "This email is already registered.";
                } else {
                    $email = trim($_POST["email"]);
                }
            } else {
                echo "Oops! Something went wrong. Please try again later.";
            }
            $stmt->close();
        }
    }

   
    if (empty(trim($_POST["password"]))) {
        $errors['password'] = "Please enter a password.";
    } elseif (strlen(trim($_POST["password"])) < 6) {
        $errors['password'] = "Password must have at least 6 characters.";
    } else {
        $password = trim($_POST["password"]);
    }

    
    if (empty($errors)) {
        $sql = "INSERT INTO users (username, email, password) VALUES (?, ?, ?)";
        if ($stmt = $conn->prepare($sql)) {
            $stmt->bind_param("sss", $param_username, $param_email, $param_password);

            $param_username = $username;
            $param_email = $email;
            $param_password = password_hash($password, PASSWORD_DEFAULT);

            if ($stmt->execute()) {
                
                $otp = rand(100000, 999999);
                $otp_expiry = date("Y-m-d H:i:s", strtotime("+10 minutes"));
                $user_id = $stmt->insert_id;

               
                $otp_sql = "UPDATE users SET otp = ?, otp_expiry = ? WHERE id = ?";
                if($otp_stmt = $conn->prepare($otp_sql)){
                    $otp_stmt->bind_param("ssi", $otp, $otp_expiry, $user_id);
                    $otp_stmt->execute();
                    $otp_stmt->close();
                }

                
                $_SESSION['otp_for_verification'] = $otp; 
                $_SESSION['email_for_verification'] = $email;
                $_SESSION['verification_purpose'] = 'register';


                header("location: verify_otp.php");
                exit();
            } else {
                echo "Something went wrong. Please try again later.";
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
    <title>Register - Phishing Awareness</title>
    <link rel="stylesheet" href="assets/css/style.css">
    <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">
</head>
<body>
    <div class="auth-container">
        <div class="auth-card">
            <h2>Create an Account</h2>
            <p>Join us to become more aware of phishing threats.</p>
            <form action="<?php echo htmlspecialchars($_SERVER["PHP_SELF"]); ?>" method="post">
                <div class="form-group">
                    <label>Username</label>
                    <input type="text" name="username" value="<?php echo $username; ?>">
                    <span class="error-text"><?php echo $errors['username'] ?? ''; ?></span>
                </div>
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
                    <input type="submit" class="btn" value="Register">
                </div>
                <p>Already have an account? <a href="login.php">Login here</a></p>
            </form>
        </div>
    </div>
</body>
</html>
