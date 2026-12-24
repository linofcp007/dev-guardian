<?php
// Every line with system() is a flow Psalm must see; the classes and functions around it are nobody's here (psalmSast.test.ts).
class Latest_Widget extends WP_Widget { public function widget($a, $b) { system($_GET['parent']); } }
class Rest extends WP_REST_Controller { public function get(WP_REST_Request $r): WP_Error { $x = $r->get_param('x'); $y = $r['z']; system($_GET['request']); return new WP_Error('x'); } }
class With_Trait extends WP_Widget { use Shared_Trait; public function a() { $this->from_trait(); parent::a(); self::zed(); system($_GET['trait']); } }
class With_Interface implements Missing_Interface { public function a() { system($_GET['interface']); } }
class Own_Property extends WP_Widget { public $p; public function a() { $this->p = $_GET['property']; } public function b() { system($this->p); } }
function parameter(WP_Post $p, ?WP_User $u = null) { system($_GET['parameter']); }
function in_a_body() { $q = new WP_Query(['x' => 1]); foreach ($q->posts as $p) { echo intval($p->ID); } system($_GET['body']); }
function a_static() { $p = Missing_Factory::create(); if ($p instanceof Missing_Kind) { return; } system($_GET['static']); }
function thrown() { try { throw new Missing_Error('x', 1); } catch (Missing_Error | Other_Error $e) { echo intval($e->getCode()); system($_GET['catch']); } }
/** @param array<int, Missing_Doc>|false $p what it is */
function documented($p) { system($_GET['docblock']); }
$closure = function (WP_Post $p) use ($closure) { system($_GET['closure']); };
$anonymous = new class(1) extends WP_Widget { public function a() { system($_GET['anonymous']); } };
