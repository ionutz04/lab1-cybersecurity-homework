<?php
$name = getenv('SERVER_NAME');
echo "<h1>Hello from " . htmlspecialchars($name) . "</h1>";
echo "<p>HTTPS: " . (isset($_SERVER['HTTPS']) ? 'on' : 'off') . ", protocol: " . htmlspecialchars($_SERVER['SSL_PROTOCOL'] ?? '?') . "</p>";
