# DNS Ad Blocker

A lightweight DNS-based ad blocking server that filters unwanted domains at the network level by forwarding legitimate queries to upstream DNS servers while blocking ads and trackers.

## Features

- DNS query forwarding to upstream servers (Google DNS 8.8.8.8)
- Domain blocking based on customizable blocklists
- Support for host file and plain text blocklist formats
- Subdomain and parent domain matching for comprehensive blocking
- UDP-based DNS protocol implementation
- Real-time query logging and monitoring

## How It Works

The DNS server intercepts DNS queries on port 53 and checks requested domains against a blocklist. Blocked domains receive a 0.0.0.0 response, while legitimate queries are forwarded to Google's public DNS servers. The server handles domain matching intelligently, blocking both exact matches and subdomain variations.

## Installation

Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

Start the DNS server (requires root/sudo for port 53):
```bash
sudo python3 dns_server.py
```

Configure your system to use 127.0.0.1 as the DNS server to route traffic through the ad blocker.

## Testing

Run the test script to verify blocking and forwarding functionality:
```bash
./test_dns.sh
```

## Technical Details

- Built with Python 3 and dnslib
- Supports A (IPv4) record queries
- Blocklist manager handles multiple format types
- 5-second timeout for upstream DNS queries
- 512-byte UDP packet size (standard DNS)

## Blocklist Management

Blocklists are stored in `blocklists/lists/` and support:
- Host file format (127.0.0.1 domain.com)
- Plain domain lists (one per line)
- Comments (lines starting with #)

## Requirements

- Python 3.x
- dnslib 0.9.24
- Root/administrator privileges (for port 53 binding)
