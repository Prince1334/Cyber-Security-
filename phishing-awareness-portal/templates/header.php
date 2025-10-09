<?php

if (!isset($_SESSION["loggedin"]) || $_SESSION["loggedin"] !== true) {
    header("location: login.php");
    exit;
}

$currentPage = basename($_SERVER['SCRIPT_NAME']);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="assets/css/style.css">
    <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">
</head>
<body>
    <header class="main-header">
        <div class="container">
            <a href="index.php" class="logo">Awareness Portal</a>
            <nav class="main-nav">
                <a href="index.php" class="<?php echo ($currentPage == 'index.php') ? 'active' : ''; ?>">Home</a>
                <a href="videos.php" class="<?php echo ($currentPage == 'videos.php') ? 'active' : ''; ?>">Videos</a>
                <a href="portals.php" class="<?php echo ($currentPage == 'portals.php') ? 'active' : ''; ?>">Govt. Links</a>
                <a href="quiz.php" class="<?php echo ($currentPage == 'quiz.php') ? 'active' : ''; ?>">Quiz</a>
                <a href="contact.php" class="<?php echo ($currentPage == 'contact.php') ? 'active' : ''; ?>">Contact Us</a>
            </nav>
            <div class="user-actions">
                <span>Welcome, <strong><?php echo htmlspecialchars($_SESSION["username"]); ?></strong></span>
                <a href="logout.php" class="btn btn-secondary">Logout</a>
            </div>
        </div>
    </header>
    <main>
        <div class="container">
