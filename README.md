# Network Scanner & SSL Certificate Checker

Scans a network for machines with a specific port open and checks their SSL certificates for expiration.

## Setup

Create a `.env` file in the same directory with the following values:

### Required
```bash
IP_RANGES="{list of ip addresses with the subnet, ei 10.32.0.0/12}"
```

### Optional
```bash
PORT=443
OUTPUTFILE="Results.txt"
LOGFILE="scan.log"
CERT_LOGFILE="cert_check.log"
```

## Usage

```bash
# Scan the network for open ports
./scan.sh

# Check SSL certificates for all found hosts
./check_certs.sh
```

## Output

Results are saved to `Results.txt` with IP addresses, hostnames, and certificate status (VALID/EXPIRED).
