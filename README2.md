# 🍯 C Honeypot Listener

A small multi-port TCP honeypot written in C. It pretends to be common services (SSH, FTP, Telnet, HTTP), records who connects and what they send first, then closes the connection. It never runs or interprets anything it receives.

> ⚠️ **Authorized use only.** Run it on systems and networks you own or are allowed to monitor. It is a learning project, not a production security product.

## 🚀 Live Demo

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/ghost080864/c-honeypot-listener/blob/main/demo.ipynb)

Click the badge to compile and run the honeypot in your browser with **Google Colab**. The notebook starts the honeypot, connects to it as a pretend attacker, and shows the log. No installation needed.

## Features
- Listens on several ports at once using `poll()`
- Fake banners: SSH, FTP, Telnet login prompt, HTTP
- Logs timestamp, source IP and port, target port, and the first 256 bytes received
- Safe logging: unusual bytes are escaped (`\x00`, `\r`, `\n`), so attackers can't forge log lines
- One `fork()` per connection, with a cap of 50 at a time and a 5-second idle timeout
- Atomic appends to an `O_APPEND` log file (permissions `0600`)
- Clean shutdown on Ctrl+C with a summary

## Build
```bash
make            # or: cc -Wall -Wextra -O2 -std=c11 -o honeypot honeypot.c
```
Works with `gcc` or `clang` (Termux: `pkg install clang make`).

## Run
```bash
./honeypot                      # default ports 2222, 8080, 2121, 2323
./honeypot 2222 8080 9000       # custom ports (ports under 1024 need root)
./honeypot -b 127.0.0.1 -l my.log 2222
```

## Try it safely on your own device
Terminal 1: `./honeypot -b 127.0.0.1`
Terminal 2: `nc 127.0.0.1 2222` (or `curl http://127.0.0.1:8080/admin`), type something, then press Enter.

## Example log
```
2026-11-29 12:04:17 | 127.0.0.1:36450 -> port 2222 | ""
2026-11-29 12:04:17 | 127.0.0.1:55576 -> port 8080 | "GET /admin HTTP/1.1\r\nHost: x\r\n\r\n"
2026-11-29 12:04:03 | 127.0.0.1:56694 -> port 22222 | "root:toor\r\n\x00\x01evil\"\\"
```

## How it works
1. `socket()`, `bind()` and `listen()` are set up for each port.
2. `poll()` waits for a connection on any of them.
3. A child process sends the fake banner, waits for data (with a timeout), logs the event and exits.
4. The parent counts children with a `SIGCHLD` handler and blocks that signal around `fork()` to avoid a race.

## Security design notes
- Input is never executed, only logged
- Output is sanitized before it is stored
- Bounded reads, a timeout, and a connection cap limit resource abuse
- No dynamic memory allocation

## Ideas to extend
- IPv6 support
- Per-IP rate limiting and a block list
- JSON log output for a SIEM
- Feed the log into the [SSH log analyzer](../c-ssh-log-analyzer)

## Author
[@ghost080864](https://github.com/ghost080864)
