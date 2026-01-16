#!/bin/bash

echo "🧪 Testing DNS AdBlocker..."
echo ""

# Test blocked domains
echo "Testing BLOCKED domains (should return 0.0.0.0):"
echo "  - ads.google.com:"
dig @127.0.0.1 ads.google.com +short
echo "  - doubleclick.net:"
dig @127.0.0.1 doubleclick.net +short
echo "  - google-analytics.com:"
dig @127.0.0.1 google-analytics.com +short
echo ""

# Test allowed domains
echo "Testing ALLOWED domains (should return real IPs):"
echo "  - google.com:"
dig @127.0.0.1 google.com +short
echo "  - github.com:"
dig @127.0.0.1 github.com +short
echo "  - youtube.com:"
dig @127.0.0.1 youtube.com +short
echo ""

echo "Test completed"
