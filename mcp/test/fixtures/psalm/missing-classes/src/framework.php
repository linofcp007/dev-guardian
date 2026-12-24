<?php

namespace App\Http;

use Illuminate\Http\Request;
use Illuminate\Routing\Controller as BaseController;
use Illuminate\Support\{Collection, Facades\DB as Database};
use function Some\helper;
use App\Models\Known;

class_alias(Known::class, 'App\Http\Renamed');

#[Route('/x')]
class OrderController extends BaseController implements \Countable, Contracts\Listed
{
    use Concerns\Authorizes, \Shared\Loud { loud as public; }

    public function __construct(private Request $request, private readonly Collection $all) { parent::__construct(); }

    public function show(Request $request, int $id = 0): Resource
    {
        $rows = Database::table("t{$id}")->get();
        $text = "a {$rows->first()} ${id} b";
        match (true) { default => system($_GET['controller']) };
        return new Resource($rows, namespace\Local::VALUE);
    }

    public function count(): int { return \strlen(helper('x')) ?: Known::class === Renamed::class; }
}

function uses_known(Known $k, \PDO $pdo, \Redis $redis, \GuzzleHttp\Client $http, \Exception $e): void
{
    $pdo->query('SELECT ' . $_GET['pdo']);
}
