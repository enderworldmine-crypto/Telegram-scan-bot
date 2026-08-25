<?php

declare(strict_types=1);

final class BedrockPing
{
    private const OFFLINE_MESSAGE_DATA_ID =
        "\x00\xff\xff\x00\xfe\xfe\xfe\xfe\xfd\xfd\xfd\xfd\x12\x34\x56\x78";

    private const ID_UNCONNECTED_PING = "\x01";
    private const ID_UNCONNECTED_PONG = "\x1c";

    private const DEFAULT_PORT = 19132;

    private string $host;
    private int $port;

    public float $ftime = 0.0;
    public float $ping = 0.0;
    
    public array $scanStats = [];

    public function __construct(
        string $host,
        int $port = self::DEFAULT_PORT
    ) {
        $this->host = $host;
        $this->port = $port;
    }

    public function motd(int $timeout = 500): string
    {
        $result = $this->scanPort(
            $this->port,
            $this->port,
            $timeout,
            1,
            1
        );

        return $result[1] ?? 'OFFLINE';
    }

    /**
     * Многопроцессорное UDP-сканирование.
     *
     * $minPort    Начальный порт
     * $maxPort    Конечный порт
     * $timeoutMs  Время ожидания ответов worker-а
     * $batchSize  Сколько пакетов отправлять одной пачкой
     * $workers    Количество процессов
     */
    public function scanPort(
        int $minPort = 1,
        int $maxPort = 65535,
        int $timeoutMs = 100,
        int $batchSize = 5000,
        int $workers = 4
    ): array {
        $this->ftime = microtime(true);

        $result = [''];

        $minPort = max(1, $minPort);
        $maxPort = min(65535, $maxPort);

        if ($minPort > $maxPort) {
            return $result;
        }

        if ($batchSize < 1) {
            $batchSize = 1000;
        }

        if ($timeoutMs < 1) {
            $timeoutMs = 100;
        }

        $cpuCount = $this->getCpuCount();

        if ($workers < 1) {
            $workers = 1;
        }

        if ($cpuCount > 0) {
            $workers = min($workers, $cpuCount * 2);
        }

        $workers = min(
            $workers,
            $maxPort - $minPort + 1
        );

        /*
         * Разрешаем hostname только один раз.
         */
        $ip = gethostbyname($this->host);

        if (
            $ip === $this->host &&
            filter_var($ip, FILTER_VALIDATE_IP) === false
        ) {
            throw new RuntimeException(
                "Не удалось разрешить hostname: {$this->host}"
            );
        }

        /*
         * На Windows pcntl обычно отсутствует.
         */
        if (
            $workers > 1 &&
            !function_exists('pcntl_fork')
        ) {
            $workers = 1;
        }

        if ($workers === 1) {
            $found = $this->scanWorker(
                $ip,
                $minPort,
                $maxPort,
                $timeoutMs,
                $batchSize
            );
        } else {
            $found = $this->scanWithProcesses(
                $ip,
                $minPort,
                $maxPort,
                $timeoutMs,
                $batchSize,
                $workers
            );
        }

        ksort($found, SORT_NUMERIC);

        foreach ($found as $port => $motd) {
            $result[0] .= ", " . $port;

            $oldPort = $this->port;
            $this->port = (int)$port;

            $result[] = $this->reportStatus($motd);

            $this->port = $oldPort;
        }

        $elapsed = microtime(true) - $this->ftime;

        $this->scanStats = [
    'scanned' => $maxPort - $minPort + 1,
    'found'   => count($found),
    'workers' => $workers,
    'time'    => round($elapsed, 3),
];

        /*foreach ($found as $port => $motd) {
            echo "ONLINE: {$this->host}:{$port}" . PHP_EOL;
        }*/

        return $result;
    }

    /**
     * Делит диапазон на несколько процессов.
     *
     * Для обмена данными используются временные JSON-файлы.
     * Это проще и надёжнее, чем смешивать вывод дочерних процессов.
     */
    private function scanWithProcesses(
        string $ip,
        int $minPort,
        int $maxPort,
        int $timeoutMs,
        int $batchSize,
        int $workers
    ): array {
        $totalPorts = $maxPort - $minPort + 1;
        $chunkSize = (int)ceil($totalPorts / $workers);

        $children = [];
        $files = [];

        for ($worker = 0; $worker < $workers; $worker++) {
            $start = $minPort + $worker * $chunkSize;
            $end = min(
                $start + $chunkSize - 1,
                $maxPort
            );

            if ($start > $end) {
                break;
            }

            $file = tempnam(
                sys_get_temp_dir(),
                'bedrock_scan_'
            );

            if ($file === false) {
                throw new RuntimeException(
                    'Не удалось создать временный файл'
                );
            }

            $files[] = $file;

            $pid = pcntl_fork();

            if ($pid === -1) {
                throw new RuntimeException(
                    'Не удалось создать worker-процесс'
                );
            }

            if ($pid === 0) {
                /*
                 * Код дочернего процесса.
                 */
                try {
                    $found = $this->scanWorker(
                        $ip,
                        $start,
                        $end,
                        $timeoutMs,
                        $batchSize
                    );

                    file_put_contents(
                        $file,
                        json_encode(
                            $found,
                            JSON_UNESCAPED_UNICODE |
                            JSON_UNESCAPED_SLASHES
                        ),
                        LOCK_EX
                    );

                    exit(0);
                } catch (Throwable $e) {
                    file_put_contents(
                        $file,
                        json_encode(
                            [
                                '_error' => $e->getMessage()
                            ],
                            JSON_UNESCAPED_UNICODE
                        ),
                        LOCK_EX
                    );

                    exit(1);
                }
            }

            $children[] = $pid;
        }

        /*
         * Ждём завершения всех worker-ов.
         */
        foreach ($children as $pid) {
            pcntl_waitpid($pid, $status);
        }

        $found = [];

        foreach ($files as $file) {
            $json = file_get_contents($file);
            @unlink($file);

            if ($json === false || $json === '') {
                continue;
            }

            $part = json_decode($json, true);

            if (!is_array($part)) {
                continue;
            }

            if (isset($part['_error'])) {
                fwrite(
                    STDERR,
                    "Worker error: {$part['_error']}" . PHP_EOL
                );

                continue;
            }

            foreach ($part as $port => $motd) {
                $found[(int)$port] = (string)$motd;
            }
        }

        return $found;
    }

    /**
     * Сканирование одного диапазона одним процессом.
     */
    private function scanWorker(
    string $ip,
    int $minPort,
    int $maxPort,
    int $timeoutMs,
    int $batchSize
): array {
    $socket = socket_create(
        AF_INET,
        SOCK_DGRAM,
        SOL_UDP
    );

    if ($socket === false) {
        throw new RuntimeException(
            socket_strerror(socket_last_error())
        );
    }

    /*
     * Увеличиваем буферы.
     */
    @socket_set_option(
        $socket,
        SOL_SOCKET,
        SO_RCVBUF,
        8 * 1024 * 1024
    );

    @socket_set_option(
        $socket,
        SOL_SOCKET,
        SO_SNDBUF,
        8 * 1024 * 1024
    );

    socket_set_nonblock($socket);

    $packet = $this->buildUnconnectedPing();
    $packetLength = strlen($packet);

    $found = [];

    /*
     * Слишком большой батч приводит к потере UDP-пакетов.
     * Для надёжности ограничиваем диапазон.
     */
    $batchSize = max(25, min($batchSize, 300));

    /*
     * Количество повторных отправок.
     */
    $retries = 2;

    for (
        $batchStart = $minPort;
        $batchStart <= $maxPort;
        $batchStart += $batchSize
    ) {
        $batchEnd = min(
            $batchStart + $batchSize - 1,
            $maxPort
        );

        /*
         * Порты, на которые ещё можно отправить повторный запрос.
         */
        $pending = [];

        for (
            $port = $batchStart;
            $port <= $batchEnd;
            $port++
        ) {
            $pending[$port] = true;
        }

        for ($attempt = 0; $attempt <= $retries; $attempt++) {
            /*
             * Отправляем текущий набор портов.
             */
            foreach ($pending as $port => $_) {
                $sent = socket_sendto(
                    $socket,
                    $packet,
                    $packetLength,
                    0,
                    $ip,
                    (int)$port
                );

                if ($sent === false) {
                    continue;
                }

                /*
                 * Небольшая пауза снижает вероятность переполнения
                 * очереди отправки и rate-limit на удалённой стороне.
                 *
                 * Для максимальной скорости можно поставить 0.
                 */
                usleep(500);
            }

            /*
             * Важно: ждём полный timeout.
             *
             * Нельзя завершать ожидание через 15 мс —
             * ответ Bedrock может прийти позже.
             */
            $deadline = microtime(true)
                + ($timeoutMs / 1000);

            while (microtime(true) < $deadline) {
                $remaining = $deadline - microtime(true);

                if ($remaining <= 0) {
                    break;
                }

                $sec = (int)$remaining;
                $usec = (int)(
                    ($remaining - $sec) * 1_000_000
                );

                /*
                 * socket_select() принимает максимум разумный
                 * интервал ожидания. Ограничиваем его 20 мс,
                 * чтобы регулярно вычитывать очередь.
                 */
                $usec = min($usec, 20_000);

                $read = [$socket];
                $write = null;
                $except = null;

                $ready = socket_select(
                    $read,
                    $write,
                    $except,
                    $sec,
                    $usec
                );

                if ($ready === false) {
                    break;
                }

                if ($ready === 0) {
                    continue;
                }

                /*
                 * Забираем все накопившиеся ответы.
                 */
                while (true) {
                    $buffer = '';
                    $from = '';
                    $remotePort = 0;

                    $bytes = socket_recvfrom(
                        $socket,
                        $buffer,
                        4096,
                        0,
                        $from,
                        $remotePort
                    );

                    if ($bytes === false) {
                        break;
                    }

                    /*
                     * Минимальный размер Pong.
                     */
                    if ($bytes < 35) {
                        continue;
                    }

                    if ($buffer[0] !== self::ID_UNCONNECTED_PONG) {
                        continue;
                    }

                    $offset = 1 + 8 + 8 + 16;

                    $lengthData = unpack(
                        'nlength',
                        $buffer,
                        $offset
                    );

                    if (
                        !is_array($lengthData) ||
                        !isset($lengthData['length'])
                    ) {
                        continue;
                    }

                    $length = (int)$lengthData['length'];
                    $offset += 2;

                    if ($length <= 0) {
                        continue;
                    }

                    if ($bytes < $offset + $length) {
                        continue;
                    }

                    $motd = substr(
                        $buffer,
                        $offset,
                        $length
                    );

                    /*
                     * remotePort — это порт сервера,
                     * с которого пришёл UDP-ответ.
                     */
                    $found[$remotePort] = $motd;

                    /*
                     * Больше не отправляем повторно на этот порт.
                     */
                    unset($pending[$remotePort]);
                }
            }

            /*
             * Все порты ответили — повторять нечего.
             */
            if ($pending === []) {
                break;
            }

            /*
             * Перед следующим retry небольшая пауза.
             */
            if ($attempt < $retries) {
                usleep(10_000);
            }
        }
    }

    socket_close($socket);

    return $found;
}


    private function buildUnconnectedPing(): string
    {
        /*
         * Можно создавать один пакет на worker.
         */
        $timeBin = pack(
            'J',
            (int)(microtime(true) * 1000)
        );

        $guidBin = pack(
            'J',
            random_int(0, PHP_INT_MAX)
        );

        return self::ID_UNCONNECTED_PING
            . $timeBin
            . self::OFFLINE_MESSAGE_DATA_ID
            . $guidBin;
    }

    private function reportStatus(string $str): string
    {
        $parts = explode(';', $str);

        $edition = $parts[0] ?? 'MCPE';

        $motd = trim($parts[1] ?? '');
        $motd = $motd !== '' ? $motd : '(no MOTD)';

        $protocol = $parts[2] ?? '?';
        $version = $parts[3] ?? '?';

        $online = (
            isset($parts[4]) && is_numeric($parts[4])
        )
            ? (int)$parts[4]
            : 0;

        $max = (
            isset($parts[5]) && is_numeric($parts[5])
        )
            ? (int)$parts[5]
            : 0;

        $subMotd = trim($parts[7] ?? '');
        $gamemode = $parts[8] ?? '?';

        return
            "Address: {$this->host}:{$this->port}\n" .
            "MOTD: {$motd}" .
            ($subMotd !== '' ? " ({$subMotd})" : '') . "\n" .
            "Edition: {$edition}\n" .
            "Version: {$version} (protocol {$protocol})\n" .
            "Players: {$online}/{$max}\n" .
            "Gamemode: {$gamemode}\n";
    }

    private function getCpuCount(): int
    {
        if (function_exists('shell_exec')) {
            $count = (int)@shell_exec('nproc 2>/dev/null');

            if ($count > 0) {
                return $count;
            }
        }

        return 0;
    }
}


// =====================================================
// TELEGRAM BOT
// =====================================================

const BOT_TOKEN = '8578808382:AAH57YDn-XxvLvqM1alpLQ8c-3AgwJD2D5Y';

function telegram(string $method, array $data = []): array
{
    $url = 'https://api.telegram.org/bot' . BOT_TOKEN . '/' . $method;

    $ch = curl_init($url);

    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $data,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT        => 60,
    ]);

    $response = curl_exec($ch);

    if ($response === false) {
        throw new RuntimeException(
            'Telegram CURL error: ' . curl_error($ch)
        );
    }

    #curl_close($ch);

    $result = json_decode($response, true);

    if (!is_array($result)) {
        throw new RuntimeException('Некорректный ответ Telegram');
    }

    return $result;
}


function sendMessage(
    int|string $chatId,
    string $text
): void {
    /*
     * Telegram ограничивает сообщение примерно 4096 символами.
     * Поэтому большие результаты разбиваем.
     */
    $chunks = str_split($text, 4000);

    foreach ($chunks as $chunk) {
        telegram('sendMessage', [
            'chat_id' => $chatId,
            'text'    => $chunk,
        ]);
    }
}


function commandHelp(): string
{
    return <<<TXT
Доступные команды:

/help
Показать эту справку.

/motd <ip[:port]>
Получить MOTD Minecraft Bedrock сервера.

Примеры:
/motd 168.119.78.155
/motd example.com
/motd example.com:19132

/scanport <ip> [minPort] [maxPort] [timeoutMs] [batchSize] [workers]

Параметры:

ip        — IP или hostname
minPort   — начальный порт
maxPort   — конечный порт
timeoutMs — timeout в миллисекундах
batchSize — размер пачки
workers   — количество процессов

Примеры:

/scanport 168.119.78.155

/scanport 168.119.78.155 19132 19132

/scanport 168.119.78.155 19000 20000 250 300 2
TXT;
}


function handleUpdate(array $update): void
{
    if (!isset($update['message'])) {
        return;
    }

    $message = $update['message'];

    $chatId = $message['chat']['id'] ?? null;
    $text   = trim($message['text'] ?? '');

    if ($chatId === null || $text === '') {
        return;
    }

    /*
     * Разбираем команду.
     *
     * Например:
     * /scanport 127.0.0.1 19000 20000
     */
    $parts = preg_split('/\s+/', $text);

    if (!$parts || !isset($parts[0])) {
        return;
    }

    /*
     * Убираем @username бота:
     *
     * /help@MyBot
     */
    $command = strtolower($parts[0]);

    $command = explode('@', $command)[0];

    $args = array_slice($parts, 1);

    try {

        // =================================================
        // /help
        // =================================================

        if ($command === '/help' || $command === '/start') {

            sendMessage(
                $chatId,
                commandHelp()
            );

            return;
        }


        // =================================================
        // /motd
        // =================================================

        if ($command === '/motd') {

            if (!isset($args[0])) {
                sendMessage(
                    $chatId,
                    "Использование:\n/motd <ip[:port]>"
                );

                return;
            }

            $target = $args[0];

            /*
             * Поддерживаем:
             *
             * 127.0.0.1
             * 127.0.0.1:19132
             * example.com
             * example.com:19132
             */

            $host = $target;
            $port = 19132;

            /*
             * IPv4/hostname:port
             */
            if (preg_match(
                '/^(.+):(\d+)$/',
                $target,
                $m
            )) {
                $host = $m[1];
                $port = (int)$m[2];
            }

            if ($port < 1 || $port > 65535) {
                sendMessage(
                    $chatId,
                    'Некорректный порт.'
                );

                return;
            }

            sendMessage(
                $chatId,
                "Проверяю {$host}:{$port}..."
            );

            $scanner = new BedrockPing(
                $host,
                $port
            );

            $result = $scanner->motd(3000);

            /*
             * motd() возвращает либо статус,
             * либо OFFLINE.
             */
            sendMessage(
                $chatId,
                $result
            );

            return;
        }


        // =================================================
        // /scanport
        // =================================================

        if ($command === '/scanport') {

            if (!isset($args[0])) {
                sendMessage(
                    $chatId,
                    "Использование:\n" .
                    "/scanport <ip> " .
                    "[minPort] [maxPort] " .
                    "[timeoutMs] [batchSize] [workers]"
                );

                return;
            }

            $host = $args[0];

            /*
             * Значения по умолчанию.
             */
            $minPort  = isset($args[1])
                ? (int)$args[1]
                : 19000;

            $maxPort  = isset($args[2])
                ? (int)$args[2]
                : 65535;

            $timeout  = isset($args[3])
                ? (int)$args[3]
                : 250;

            $batchSize = isset($args[4])
                ? (int)$args[4]
                : 300;

            $workers = isset($args[5])
                ? (int)$args[5]
                : 2;


            /*
             * Проверяем параметры.
             */

            if ($minPort < 1 || $minPort > 65535) {
                sendMessage(
                    $chatId,
                    'Некорректный minPort.'
                );

                return;
            }

            if ($maxPort < 1 || $maxPort > 65535) {
                /*sendMessage(
                    $chatId,
                    'Некорректный maxPort.'
                );

                return;*/
                $maxPort = 65535;
            }

            if ($minPort > $maxPort) {
                sendMessage(
                    $chatId,
                    'minPort не может быть больше maxPort.'
                );

                return;
            }

            if ($timeout < 1 or $timeout > 1000) {
                sendMessage(
                    $chatId,
                    'timeoutMs должен быть больше 0 и меньше 1000.'
                );

                return;
            }

            if ($batchSize < 1) {
                sendMessage(
                    $chatId,
                    'batchSize должен быть больше 0.'
                );

                return;
            }

            if ($workers < 1 or $workers > 12) {
                sendMessage(
                    $chatId,
                    'workers должен быть больше 0 и меньше 13.'
                );

                $workers = 2;
            }


            $total = $maxPort - $minPort + 1;

            sendMessage(
                $chatId,
                "Начинаю сканирование:\n\n" .
                "Host: {$host}\n" .
                "Ports: {$minPort}-{$maxPort}\n" .
                "Количество: {$total}\n" .
                "Timeout: {$timeout} ms\n" .
                "Batch: {$batchSize}\n" .
                "Workers: {$workers}"
            );


            /*
             * Запускаем сканер.
             */

            $scanner = new BedrockPing($host);

            $result = $scanner->scanPort(
                $minPort,
                $maxPort,
                $timeout,
                $batchSize,
                $workers
            );


            /*
             * Формируем результат.
             */

            $ports = trim($result[0] ?? '');

            if ($ports === '') {

                sendMessage(
                    $chatId,
                    "Сканирование завершено.\n\n" .
                    "Открытых Bedrock UDP-портов не найдено."
                );

                return;
            }


            $stats = $scanner->scanStats;

            $text =
                "Сканирование завершено.\n\n" .
                "Host: {$host}\n" .
                "Просканировано: " .
                ($stats['scanned'] ?? $total) . "\n" .
                "Найдено: " .
                ($stats['found'] ?? 0) . "\n" .
                "Workers: " .
                ($stats['workers'] ?? $workers) . "\n" .
                "Время: " .
                ($stats['time'] ?? '?') . " сек.\n\n" .
                "Порты:\n" .
                $ports;
                

            /*
             * Добавляем MOTD каждого найденного сервера.
             */
            if (count($result) > 1 and count($result) < 16) {            	
                $text .=
                    "\n\nMOTD:\n" .
                    implode(
                        "\n",
                        array_slice($result, 1)
                    );
            }
            if (mb_strlen($text) > 1000) $text = mb_substr($text, 0, 1000)."... Больше в сообщение не влазит:(";

            sendMessage(
                $chatId,
                $text
            );

            return;
        }


        /*
         * Неизвестная команда.
         */

        /*sendMessage(
            $chatId,
            "Неизвестная команда.\n\n" .
            "Используй /help"
        );*/

    } catch (Throwable $e) {

        sendMessage(
            $chatId,
            "Ошибка:\n" . $e->getMessage()
        );
    }
}


// =====================================================
// LONG POLLING
// =====================================================

$offset = 0;

echo "Telegram bot started." . PHP_EOL;

while (true) {

    try {

        $response = telegram(
            'getUpdates',
            [
                'offset'  => $offset,
                'timeout' => 30,
            ]
        );

        if (
            !isset($response['ok']) ||
            !$response['ok']
        ) {
            sleep(2);
            continue;
        }

        foreach ($response['result'] ?? [] as $update) {

            /*
             * Следующий offset.
             */
            $offset = $update['update_id'] + 1;

            handleUpdate($update);
        }

    } catch (Throwable $e) {

        echo
            '[' . date('Y-m-d H:i:s') . '] ' .
            $e->getMessage() .
            PHP_EOL;

        /*
         * При ошибке Telegram/API ждём
         * и пробуем снова.
         */
        sleep(3);
    }
}