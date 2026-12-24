<?php
// The same functions with a text of the program's own: none.
$v = dirname(__FILE__); system(str_replace('a', 'b', $v));
$v = dirname(__FILE__); system(str_ireplace('a', 'b', $v));
$v = dirname(__FILE__); system(preg_filter('/a/', 'b', $v));
$v = dirname(__FILE__); system(preg_replace('/a/', 'b', $v));
$v = dirname(__FILE__); system(mb_convert_encoding($v, 'UTF-8'));
$v = array(dirname(__FILE__)); system(reset($v));
$v = array(dirname(__FILE__)); system(end($v));
$v = dirname(__FILE__); system(wp_unslash($v));
$v = dirname(__FILE__); system(stripslashes_deep($v));
$v = dirname(__FILE__); system(sanitize_text_field($v));
$v = dirname(__FILE__); system(wp_kses($v, array()));
$v = dirname(__FILE__); system(wp_kses_post($v));
$v = dirname(__FILE__); system(esc_sql($v));
$v = dirname(__FILE__); system(esc_html($v));
$v = dirname(__FILE__); system(esc_attr($v));
$v = dirname(__FILE__); system(esc_textarea($v));
$v = dirname(__FILE__); system(esc_js($v));
$v = dirname(__FILE__); system(esc_url($v));
