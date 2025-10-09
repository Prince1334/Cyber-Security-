<?php
require_once 'config/db_connect.php';
include 'templates/header.php';
?>
<title>Phishing Quiz - Phishing Awareness Portal</title>
<div class="page-content">
    <h1>Test Your Knowledge</h1>
    <p>Take this short quiz to see how well you can spot a phishing attempt.</p>

    <div class="quiz-container" id="quiz">
        <div class="quiz-header">
            <h2 id="question">Question text</h2>
            <ul>
                <li><input type="radio" name="answer" id="a" class="answer"><label for="a" id="a_text">Answer</label></li>
                <li><input type="radio" name="answer" id="b" class="answer"><label for="b" id="b_text">Answer</label></li>
                <li><input type="radio" name="answer" id="c" class="answer"><label for="c" id="c_text">Answer</label></li>
                <li><input type="radio" name="answer" id="d" class="answer"><label for="d" id="d_text">Answer</label></li>
            </ul>
        </div>
        <button id="submit" class="btn">Submit</button>
    </div>
</div>
<?php
include 'templates/footer.php';
?>
