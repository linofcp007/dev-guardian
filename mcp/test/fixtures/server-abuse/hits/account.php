<?php
// server-abuse in PHP -- every `// BUG` line fires that rule exactly once.
session_start();

function change_password($db, $hash) {
    $stmt = $db->prepare('UPDATE users SET password = :p WHERE id = :id');
    $stmt->execute(['p' => $hash, 'id' => $_POST['userId']]); // BUG: server-identity-from-request-php -- the id of the form
}

function is_admin() {
    return $_COOKIE['role'] === 'admin'; // BUG: server-identity-from-request-php -- a cookie
}

function is_internal() {
    return in_array($_SERVER['HTTP_X_FORWARDED_FOR'], ['127.0.0.1']); // BUG: server-client-ip-header-trusted-php -- in_array
}

function is_local() {
    return $_SERVER['HTTP_CLIENT_IP'] == '127.0.0.1'; // BUG: server-client-ip-header-trusted-php -- comparison
}

function login($password) {
    if (strcmp($_POST['password'], $password) == 0) { // BUG: server-login-strcmp-php -- == 0
        return true;
    }
    return !strcmp($_GET['password'], $password); // BUG: server-login-strcmp-php -- negated
}

function upload() {
    $target = '/var/www/html/upload/' . basename($_FILES['photo']['name']);
    move_uploaded_file($_FILES['photo']['tmp_name'], $target); // BUG: server-upload-client-name-php -- basename keeps .php
}

function upload_weak() {
    if (strpos($_FILES['photo']['name'], '.jpg') !== false) {
        move_uploaded_file($_FILES['photo']['tmp_name'], 'upload/' . $_FILES['photo']['name']); // BUG: server-upload-client-name-php -- x.jpg.php
    }
}

function parse($body) {
    $doc = new DOMDocument();
    $doc->loadXML($body, LIBXML_NOENT | LIBXML_DTDLOAD); // BUG: server-xxe-php -- DOMDocument
    return simplexml_load_string($body, 'SimpleXMLElement', LIBXML_NOENT); // BUG: server-xxe-php -- SimpleXML
}

function is_office() {
    return $_SERVER['HTTP_X_REAL_IP'] === '10.0.0.5'; // BUG: server-client-ip-header-trusted-php -- strict comparison
}

function login_shapes($password) {
    if (strcmp($_GET['password'], $password) == 0) { // BUG: server-login-strcmp-php -- the URL, == 0
        return true;
    }
    if (strcmp($password, $_GET['password']) == 0) { // BUG: server-login-strcmp-php -- the URL, second
        return true;
    }
    if (strcmp($password, $_POST['password']) == 0) { // BUG: server-login-strcmp-php -- the form, second
        return true;
    }
    return !strcmp($_POST['password'], $password); // BUG: server-login-strcmp-php -- the form, negated
}

function parse_files($path) {
    libxml_disable_entity_loader(false); // BUG: server-xxe-php -- the loader switched on
    $doc = new DOMDocument();
    $doc->load($path, LIBXML_NOENT); // BUG: server-xxe-php -- load
    return simplexml_load_file($path, 'SimpleXMLElement', LIBXML_NOENT); // BUG: server-xxe-php -- simplexml_load_file
}

function show_account($stmt) {
    $stmt->execute([$_GET['account_id']]); // BUG: server-identity-from-request-php -- the id of the URL
    $_SESSION['user_id'] = $_POST['user_id']; // BUG: server-identity-from-request-php -- the session takes the form's id
}

function change_password($pdo) {
    // Signed in is not the owner: only a check of the role closes it.
    if (!isset($_SESSION['user_id'])) { exit; }
    $change = $pdo->prepare('UPDATE users SET password = ? WHERE id = ?');
    $change->execute([$hash, $_POST['user_id']]); // BUG: server-identity-from-request-php
}
