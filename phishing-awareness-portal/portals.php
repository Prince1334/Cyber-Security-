<?php
require_once 'config/db_connect.php';
include 'templates/header.php';
?>
<title>Government Links - Phishing Awareness Portal</title>
<div class="page-content">
    <h1>Important Government & Security Links</h1>
    <p>Here are some official portals where you can report cybercrime and find more information on cybersecurity.</p>

    <ul class="portal-list">
        <li>
            <a href="https://www.cybercrime.gov.in/" target="_blank">
                <strong>National Cyber Crime Reporting Portal</strong>
                <span>Report all types of cybercrime here, including phishing.</span>
            </a>
        </li>
        <li>
            <a href="https://www.cert-in.org.in/" target="_blank">
                <strong>CERT-In (Indian Computer Emergency Response Team)</strong>
                <span>The national agency for responding to cybersecurity incidents.</span>
            </a>
        </li>
        <li>
            <a href="https://www.infosecawareness.in/" target="_blank">
                <strong>Information Security Education and Awareness (ISEA)</strong>
                <span>A government initiative to spread cybersecurity awareness.</span>
            </a>
        </li>
         <li>
            <a href="https://sancharsaathi.gov.in/" target="_blank">
                <strong>Sanchar Saathi</strong>
                <span>A portal for mobile subscriber verification and to report lost/stolen mobile phones.</span>
            </a>
        </li>
    </ul>
</div>
<?php
include 'templates/footer.php';
?>
