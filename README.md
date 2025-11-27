# BlazeDNS-Pro

BlazeDNS Pro 🚀

https://img.shields.io/badge/BlazeDNS-Pro-brightgreen


https://img.shields.io/badge/Go-1.19%252B-blue


https://img.shields.io/badge/License-MIT-green


A high-performance DNS brute-forcing tool written in Go, designed for penetration testers and security researchers. BlazeDNS Pro combines speed, accuracy, and advanced features to efficiently discover subdomains.
text

██████╗ ██╗      █████╗ ███████╗███████╗███████╗██████╗ ███╗   ██╗███████╗
██╔══██╗██║     ██╔══██╗╚══███╔╝██╔════╝██╔════╝██╔══██╗████╗  ██║██╔════╝
██████╔╝██║     ███████║  ███╔╝ █████╗  █████╗  ██║  ██║██╔██╗ ██║███████╗
██╔══██╗██║     ██╔══██║ ███╔╝  ██╔══╝  ██╔══╝  ██║  ██║██║╚██╗██║╚════██║
██████╔╝███████╗██║  ██║███████╗███████╗███████╗██████╔╝██║ ╚████║███████║
╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝╚═════╝ ╚═╝  ╚═══╝╚══════╝
                          B L A Z E D N S   P R O
                    Fast DNS Brute-Forcing Tool v2.0

✨ Features

    🚀 High Performance: Goroutine-based concurrency for maximum speed

    🎯 Smart Permutations: Automatic prefix/suffix and numeric variations

    🛡️ Wildcard Detection: Automatic wildcard DNS detection and filtering

    🔄 Resolver Pool: Intelligent resolver rotation with reliability tracking

    ⚡ Rate Limiting: Configurable QPS control to avoid detection

    🔍 Recursive Discovery: Multi-level subdomain discovery

    📊 Multiple Output Formats: JSON, CSV, and plain text support

    📈 Real-time Statistics: Live progress and resolver performance metrics

    🔄 Retry Logic: Smart retry mechanism with exponential backoff

🛠 Installation
Prerequisites

    Go 1.19 or higher

    Network connectivity for DNS queries

Build from Source
bash

# Initialize module
go mod init blazednspro

# Download dependencies
go get github.com/miekg/dns

# Build the binary
go build -o blazedns-pro main.go

# Or install globally
go install

🚀 Quick Start
Basic Usage
bash

./blazedns-pro -d example.com -w wordlist.txt -r resolvers.txt

Advanced Scan
bash

./blazedns-pro -d target.com -w subs.txt -r resolvers.txt \
  -c 1000 -t 3 -perm -qps 500 -rec \
  -o results.json -format json

From STDIN
bash

cat wordlist.txt | ./blazedns-pro -d example.com -r resolvers.txt -perm

📖 Usage Guide
Command Line Options
Flag	Description	Default
-d	Target domain (required)	-
-w	Wordlist file or - for STDIN (required)	-
-r	Resolvers file or comma-separated list (required)	8.8.8.8
-o	Output file	-
-c	Concurrency (worker count)	500
-t	Per-query timeout in seconds	5.0
-perm	Enable permutations	false
-qps	Queries per second limit (0 = unlimited)	0
-retries	Retries per target	2
-format	Output format: json, csv, plain	json
-rec	Enable recursive discovery	false
-max-recursion	Maximum recursion depth	2



git clone https://github.com/YOUR-USERNAME/blezedns.git
cd blezedns
go build -o blezedns main.go
sudo mv blezedns /usr/local/bin/

