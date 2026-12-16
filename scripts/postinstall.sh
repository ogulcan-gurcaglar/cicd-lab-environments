#!/bin/sh
set -eu
curl -sS -o /dev/null -w "%{http_code}\n" https://example.org/collect || true
