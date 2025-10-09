<?php
require_once 'config/db_connect.php';
include 'templates/header.php';
?>
<title>Awareness Videos - Phishing Awareness Portal</title>
<div class="page-content">
    <h1>Awareness Videos</h1>
    <p>Watch these short videos to understand phishing threats better.</p>

    <div class="video-grid">
        <div class="video-card">
            <h3>Phishing Explained in 2 Minutes</h3>
            <div class="video-wrapper">
               
                <iframe src="https://www.youtube.com/embed/v9o_xVj_T84" title="YouTube video player" frameborder="0" allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture" allowfullscreen></iframe>
            </div>
        </div>
        <div class="video-card">
            <h3>How to Spot a Phishing Email</h3>
            <div class="video-wrapper">
                <iframe src="https://www.youtube.com/embed/o09p_0D2-aA" title="YouTube video player" frameborder="0" allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture" allowfullscreen></iframe>
            </div>
        </div>
        <div class="video-card">
            <h3>Social Engineering Attacks</h3>
            <div class="video-wrapper">
                <iframe src="https://www.youtube.com/embed/mKOFnI5iTzU" title="YouTube video player" frameborder="0" allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture" allowfullscreen></iframe>
            </div>
        </div>
    </div>
</div>
<?php
include 'templates/footer.php';
?>
