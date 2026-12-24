<?php
// What a visitor sends, through each function, to a shell: every line a finding.
$v = $_GET['v']; system(str_replace('a', 'b', $v));
$v = $_GET['v']; system(str_ireplace('a', 'b', $v));
$v = $_GET['v']; system(preg_filter('/a/', 'b', $v));
$v = $_GET['v']; system(preg_replace('/a/', 'b', $v));
$v = $_GET['v']; system(mb_convert_encoding($v, 'UTF-8'));
$v = array($_GET['v']); system(reset($v));
$v = array($_GET['v']); system(end($v));
$v = $_GET['v']; system(wp_unslash($v));
$v = $_GET['v']; system(stripslashes_deep($v));
$v = $_GET['v']; system(sanitize_text_field($v));
$v = $_GET['v']; system(wp_kses($v, array()));
$v = $_GET['v']; system(wp_kses_post($v));
$v = $_GET['v']; system(esc_sql($v));
$v = $_GET['v']; system(esc_html($v));
$v = $_GET['v']; system(esc_attr($v));
$v = $_GET['v']; system(esc_textarea($v));
$v = $_GET['v']; system(esc_js($v));
$v = $_GET['v']; system(esc_url($v));
$v = $wpdb->prepare('%s', $_GET['v']); system($v);
