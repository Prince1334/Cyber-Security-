<?php
require_once 'config/db_connect.php';
include 'templates/header.php';
?>
<title>Home - Phishing Awareness Portal</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-sRIl4kxILFvY47J16cr9ZwB07vP4J8+LH7qKQnuqkuIAvNWLzeN8tE5YBujZqJLB" crossorigin="anonymous">
<div class="page-content">
    <h1>Welcome to the Phishing Awareness Portal</h1>
    <p class="lead">Your journey to becoming more secure online starts here. Explore our resources to learn how to identify and avoid phishing scams.</p>
    
    <div class="card-grid">
        <div class="info-card">
            <h3>What is Phishing?</h3>
            <p>Phishing is a fraudulent attempt to obtain sensitive information such as usernames, passwords, and credit card details by disguising as a trustworthy entity in an electronic communication.</p>
        </div>
        <div class="info-card">
            <h3>How to Spot a Phish</h3>
            <ul>
                <li>Urgent or threatening language</li>
                <li>Requests for personal information</li>
                <li>Suspicious links and attachments</li>
                <li>Generic greetings like "Dear Customer"</li>
                <li>Spelling and grammar mistakes</li>
            </ul>
        </div>
        <div class="info-card">
            <h3>Our Mission</h3>
            <p>We aim to educate and empower users to recognize phishing threats, protecting their personal and financial information from cybercriminals. Use our videos, quiz, and resources to stay informed.</p>
        </div>
    </div>
</div>
<?php
include 'templates/footer.php';
?>
