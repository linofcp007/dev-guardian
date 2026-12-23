<?php
// Correct code an independent review of the pack found accused; nothing fires.
function set_role($pdo) {
    if ($_SESSION['role'] !== 'admin') { http_response_code(403); exit; }
    $change = $pdo->prepare('UPDATE users SET role = ? WHERE id = ?');
    $change->execute([$_POST['role'], $_POST['user_id']]);
}

function set_role_flag($pdo) {
    if (!$_SESSION['is_admin']) { exit; }
    $change = $pdo->prepare('UPDATE users SET role = ? WHERE id = ?');
    $change->execute([$_POST['role'], $_POST['user_id']]);
}

function set_role_short($pdo) {
    if (empty($_SESSION['admin'])) { exit; }
    $change = $pdo->prepare('UPDATE users SET role = ? WHERE id = ?');
    $change->execute([$_POST['role'], $_POST['user_id']]);
}

$shown = htmlspecialchars($_COOKIE['username'] ?? '');
$again = htmlentities($_COOKIE['username'] ?? '');

if ($_SERVER['HTTP_X_FORWARDED_FOR'] == '') { $ip = $_SERVER['REMOTE_ADDR']; }
if ($_SERVER['HTTP_X_FORWARDED_FOR'] === '') { $ip = $_SERVER['REMOTE_ADDR']; }
if ($_SERVER['HTTP_X_REAL_IP'] == null) { $ip = $_SERVER['REMOTE_ADDR']; }
if ($_SERVER['HTTP_X_REAL_IP'] === null) { $ip = $_SERVER['REMOTE_ADDR']; }
return ['email' => 'Email', 'password' => 'Password'];
