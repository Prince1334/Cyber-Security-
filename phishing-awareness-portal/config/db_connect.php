<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

session_start();


define('DB_SERVER', 'localhost');
define('DB_USERNAME', 'root'); 
define('DB_PASSWORD', '');
define('DB_NAME', 'phishing_awareness');


$conn = new mysqli(DB_SERVER, DB_USERNAME, DB_PASSWORD, DB_NAME);


if($conn === false){
    die("ERROR: Could not connect. " . $conn->connect_error);
}
?>
