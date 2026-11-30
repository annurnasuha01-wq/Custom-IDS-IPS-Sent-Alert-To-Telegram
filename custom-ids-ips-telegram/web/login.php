<?php
// LAB USE ONLY: intentionally weak demo login (no rate limiting, no lockout,
// plaintext demo credentials). Never deploy this on a real system.
$users = ['admin' => '123', 'test' => 'abc'];

if (isset($_POST['user']) && isset($_POST['pass'])) {
    $u = $_POST['user'];
    if (isset($users[$u]) && $users[$u] === $_POST['pass']) {
        echo "Login successful";
    } else {
        echo "Login failed";
    }
}
?>
