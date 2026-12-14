# Secure Proxy

A high-performance HTTP reverse proxy with malicious-request detection, written in C++20 on top of Linux `epoll`.

Thesis title: *Design and Implementation of a High-Performance HTTP Reverse Proxy with Malicious Request Detection* (《支持恶意请求检测的高性能 HTTP 反向代理系统设计与实现》).

## Background

Web-facing services are routinely probed with SQL injection, cross-site scripting, path traversal and abusive request floods. A Web Application Firewall (WAF) or a security gateway inspects traffic before it reaches the backend, but commercial appliances are closed and hard to measure.

This project studies two questions in one system:

1. How fast can a hand-written, event-driven reverse proxy be compared with nginx on common hardware?
2. How well can a lightweight, self-designed rule engine detect common attack payloads without hurting latency?

All core components (event loop, HTTP parsing, forwarding, rule matching, rate limiting) are implemented from scratch so that every design decision can be explained and measured in the thesis.

## Design

```
client ──► Acceptor ──► Connection ──► HttpParser ──► Router ──► upstream
                              │                        │
                              ├── Buffer (in/out)      └── Security rules (M3)
                              └── Timer / limits (M1)
```

Layers:

| Layer | Responsibility |
|---|---|
| `net` | epoll wrapper, event loop, sockets, connections, buffers |
| `http` | incremental HTTP/1.1 request parser, response serialization |
| `proxy` | upstream connection pool, header rewriting, timeouts (planned) |
| `security` | rule engine, token-bucket rate limiting, detection log (planned) |

Key decisions:

- Edge-triggered `epoll` with non-blocking sockets; read/write until `EAGAIN`.
- Handlers are copied before dispatch, so a connection can close and release itself safely inside a callback.
- HTTP parsing is incremental: headers and body may arrive across arbitrary TCP segments.
- Only `Content-Length` bodies are supported in M0; chunked encoding is out of scope.

## Layout

```
secure-proxy/
├── Makefile
└── src/
    ├── main.cpp
    ├── net/
    │   ├── Buffer.{h,cpp}
    │   ├── Epoll.{h,cpp}
    │   ├── EventLoop.{h,cpp}
    │   ├── Socket.{h,cpp}
    │   ├── Acceptor.{h,cpp}
    │   └── Connection.{h,cpp}
    └── http/
        ├── HttpParser.{h,cpp}
        └── HttpResponse.{h,cpp}
```

## Build & Run

Requires Linux (WSL2 is fine) with g++ 13+ and GNU make.

```bash
make -j
./proxy 8080
```

```bash
curl -i http://127.0.0.1:8080/
curl -i http://127.0.0.1:8080/__health
```

## Status

| Milestone | Scope | State |
|---|---|---|
| M0 | epoll loop, HTTP parser, keep-alive, 400 handling | done |
| M1 | idle timeout, access log, graceful shutdown | next |
| M2 | reverse proxy core: forwarding, upstream pool, header rewrite | planned |
| M3 | rule engine, rate limiting, detection log | planned |
| M4 | benchmarks vs nginx, detection rate / false positive rate | planned |

M0 verification: 200 sequential requests with zero failures, keep-alive reuse confirmed by curl, malformed request line answered with `400 Bad Request` and `Connection: close`.

## Roadmap Notes

- Multi-reactor mode (`SO_REUSEPORT`) for multi-core scaling.
- Rules: SQL injection, XSS, path traversal, command injection; AC automaton for multi-pattern matching.
- Benchmarks: `wrk` against nginx as baseline; report QPS, P99 latency and CPU usage.
