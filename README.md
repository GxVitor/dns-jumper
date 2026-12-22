# DNS Jumper (Sunbird / Discord Phoenix)

Routes Discord Phoenix DNS lookups (`ws2_32!getaddrinfo`) through DNS-over-HTTPS (RFC 8484) with keep-alive TLS connections, TTL caching, and automatic fallback to Windows DNS.

## Features

- Presets: Cloudflare (`1.1.1.1`), Google (`8.8.8.8`), Quad9 (`9.9.9.9`), AdGuard (`94.140.14.14`), and Custom DoH.
- Connects directly by IP (TLS SNI verified) to avoid DNS reentrancy loops.
- Automatic fallback to system DNS if DoH times out or fails.
- Simple English settings with a live **Test Connection** probe and **Clear DNS Cache**.

## Install via Sunbird

1. Open **Settings -> Sunbird -> Plugins -> + URL**.
2. Paste: `https://raw.githubusercontent.com/GxVitor/dns-jumper/main/dns-jumper.js`
3. Approve the **Native code** prompt when Sunbird asks.

## Current Release

- Version: `v0.2.0` (Windows x64)
- Native asset: `dns_jumper.dll`
- SHA-256: `bbcd1dece67430c4f9844e55ef04d641d8f378532937b3a9df5395df69c7b16f`

## Build from Source

Run `cargo build --release` inside `native/` to produce `native\target\release\dns_jumper.dll`.