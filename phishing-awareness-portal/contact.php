<?php
require_once 'config/db_connect.php';

$message = "";
$success = "";
$error = "";

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    $name = trim($_POST['name']);
    $email = trim($_POST['email']);
    $message = trim($_POST['message']);
    $user_id = $_SESSION['id'];

    if(empty($name) || empty($email) || empty($message)){
        $error = "All fields are required.";
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = "Invalid email format.";
    } else {
        $sql = "INSERT INTO contact_messages (user_id, name, email, message) VALUES (?, ?, ?, ?)";
        if($stmt = $conn->prepare($sql)){
            $stmt->bind_param("isss", $user_id, $name, $email, $message);
            if($stmt->execute()){
                $success = "Your message has been sent successfully! We will get back to you shortly.";
                $message = ""; 
            } else {
                $error = "Oops! Something went wrong. Please try again.";
            }
            $stmt->close();
        }
    }
}

include 'templates/header.php';
?>
<title>Contact Us - Phishing Awareness Portal</title>
<div class="page-content">
    <h1>Contact Us</h1>
    <p>Have a question or feedback? Fill out the form below to get in touch with us.</p>
    
    <div class="contact-form-container">
        <?php if($success): ?>
            <div class="success-banner"><?php echo $success; ?></div>
        <?php endif; ?>
        <?php if($error): ?>
            <div class="error-banner"><?php echo $error; ?></div>
        <?php endif; ?>

        <form action="contact.php" method="post" class="contact-form">
            <div class="form-group">
                <label for="name">Your Name</label>
                <input type="text" name="name" id="name" required value="<?php echo htmlspecialchars($_POST['name'] ?? ''); ?>">
            </div>
            <div class="form-group">
                <label for="email">Your Email</label>
                <input type="email" name="email" id="email" required value="<?php echo htmlspecialchars($_POST['email'] ?? ''); ?>">
            </div>
            <div class="form-group">
                <label for="message">Message</label>
                <textarea name="message" id="message" rows="6" required><?php echo htmlspecialchars($message); ?></textarea>
            </div>
            <button type="submit" class="btn">Send Message</button>
        </form>
    </div>
</div>
<?php
include 'templates/footer.php';
?>
