<?php
// The safe shape of every PHP rule of server-abuse: nothing fires.
session_start();

function change_password($db, $hash) {
    $stmt = $db->prepare('UPDATE users SET password = :p WHERE id = :id');
    $stmt->execute(['p' => $hash, 'id' => $_SESSION['user_id']]);
    $stmt->execute(['name' => $_POST['name']]);
}

function theme() {
    return $_COOKIE['theme'];
}

function is_local() {
    log_ip($_SERVER['HTTP_X_FORWARDED_FOR']);
    return $_SERVER['REMOTE_ADDR'] === '127.0.0.1';
}

function login($hash) {
    return password_verify($_POST['password'], $hash) || strcmp('a', 'b') === 0;
}

function upload() {
    $ext = strtolower(pathinfo($_FILES['photo']['name'], PATHINFO_EXTENSION));
    if (!in_array($ext, ['jpg', 'png'], true)) {
        return false;
    }
    return move_uploaded_file($_FILES['photo']['tmp_name'], '/srv/uploads/' . bin2hex(random_bytes(16)) . '.' . $ext);
}

function upload_listed() {
    if (in_array($_FILES['doc']['type'], ['application/pdf'], true)) {
        move_uploaded_file($_FILES['doc']['tmp_name'], '/srv/uploads/' . $_FILES['doc']['name']);
    }
}

function parse($body) {
    $doc = new DOMDocument();
    $doc->loadXML($body, LIBXML_NONET);
    return simplexml_load_string($body);
}

function upload_block($name) {
    if (!in_array(strtolower(substr(strrchr($_FILES['doc']['name'], '.'), 1)), ['pdf'], true)) {
        return false;
    }
    return move_uploaded_file($_FILES['doc']['tmp_name'], '/srv/uploads/' . $_FILES['doc']['name']);
}
