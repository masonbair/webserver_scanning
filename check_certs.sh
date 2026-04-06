#!/bin/bash

# check_certs.sh - Checks SSL certificates for all hosts in Results.txt

# Get the directory where this script is located
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Load environment variables from .env file
if [[ -f "$SCRIPT_DIR/.env" ]]; then
    source "$SCRIPT_DIR/.env"
else
    echo "ERROR: .env file not found in $SCRIPT_DIR"
    echo "Please create a .env file with configuration variables."
    exit 1
fi

# Set defaults if not defined in .env
OUTPUTFILE="${OUTPUTFILE:-Results.txt}"
LOGFILE="${CERT_LOGFILE:-cert_check.log}"

# Logging function
log() {
    local level="$1"
    local message="$2"
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[$timestamp] [$level] $message" | tee -a "$LOGFILE"
}

log "INFO" "Loaded configuration from .env"
log "INFO" "  OUTPUTFILE: $OUTPUTFILE"

# Check if Results.txt exists
if [[ ! -f "$OUTPUTFILE" ]]; then
    log "ERROR" "Results.txt not found. Run scan.sh first."
    exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
    log "ERROR" "openssl not found in PATH. Please install openssl and re-run this script."
    exit 1
fi

# Function to check if IP entry has certificate info
ip_has_cert_info() {
    local ip="$1"
    # Look for Certificate: line after the IP entry
    awk -v ip="$ip" '
        $0 ~ "^"ip":" { found=1; next }
        found && /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:/ { exit }
        found && /Certificate:/ { print "yes"; exit }
    ' "$OUTPUTFILE" | grep -q "yes"
}

# Function to check SSL certificate expiration
check_ssl_cert() {
    local target="$1"
    local ip="$2"
    
    # Get certificate dates with timeout
    cert_dates=$(echo | timeout 10 openssl s_client -connect "${ip}:443" -servername "${target}" 2>/dev/null | openssl x509 -noout -dates 2>/dev/null)
    
    if [[ -z "$cert_dates" ]]; then
        echo "  Certificate: Unable to retrieve"
        log "WARN" "Unable to retrieve certificate for $ip ($target)"
        return
    fi
    
    # Extract notAfter date
    not_after=$(echo "$cert_dates" | grep "notAfter" | cut -d= -f2)
    not_before=$(echo "$cert_dates" | grep "notBefore" | cut -d= -f2)
    
    if [[ -n "$not_after" ]]; then
        # Convert expiry date to epoch for comparison
        expiry_epoch=$(date -d "$not_after" +%s 2>/dev/null)
        current_epoch=$(date +%s)
        
        if [[ -n "$expiry_epoch" ]]; then
            if [[ $current_epoch -gt $expiry_epoch ]]; then
                echo "  Certificate: EXPIRED"
                echo "    Not Before: $not_before"
                echo "    Not After:  $not_after"
                log "WARN" "EXPIRED certificate for $ip ($target)"
            else
                days_remaining=$(( (expiry_epoch - current_epoch) / 86400 ))
                echo "  Certificate: VALID ($days_remaining days remaining)"
                echo "    Not Before: $not_before"
                echo "    Not After:  $not_after"
                if [[ $days_remaining -lt 30 ]]; then
                    log "WARN" "Certificate expiring soon ($days_remaining days) for $ip ($target)"
                fi
            fi
        else
            echo "  Certificate Dates:"
            echo "    Not Before: $not_before"
            echo "    Not After:  $not_after"
        fi
    else
        echo "  Certificate: Unable to parse dates"
        log "WARN" "Unable to parse certificate dates for $ip ($target)"
    fi
}

# Function to update an existing entry with certificate info
update_entry_with_cert() {
    local ip="$1"
    local cert_info="$2"
    local tmpfile=$(mktemp)
    local in_target_block=false
    local updated=false
    
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" =~ ^${ip}: ]]; then
            in_target_block=true
            echo "$line" >> "$tmpfile"
        elif [[ "$in_target_block" == true ]] && [[ "$line" == "------------------------------------" ]]; then
            # Insert cert info before the separator
            echo "$cert_info" >> "$tmpfile"
            echo "$line" >> "$tmpfile"
            in_target_block=false
            updated=true
        else
            echo "$line" >> "$tmpfile"
        fi
    done < "$OUTPUTFILE"
    
    if [[ "$updated" == true ]]; then
        mv "$tmpfile" "$OUTPUTFILE"
    else
        rm -f "$tmpfile"
    fi
}

log "INFO" "========== Starting certificate check =========="

# Extract all IPs and hostnames from Results.txt
checked=0
updated=0
skipped=0

while IFS= read -r line; do
    # Match lines like "10.32.2.3: hostname.example.com" or "10.32.2.3: <no-reverse>"
    if [[ "$line" =~ ^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):\ (.+)$ ]]; then
        ip="${BASH_REMATCH[1]}"
        host="${BASH_REMATCH[2]}"
        
        # Use IP as target if no valid hostname
        if [[ "$host" == "<no-reverse>" ]]; then
            target="$ip"
        else
            target="$host"
        fi
        
        # Check if already has cert info
        if ip_has_cert_info "$ip"; then
            log "INFO" "Skipping $ip (already has certificate info)"
            ((skipped++))
            continue
        fi
        
        log "INFO" "Checking certificate for $ip ($target)..."
        cert_info=$(check_ssl_cert "$target" "$ip")
        update_entry_with_cert "$ip" "$cert_info"
        
        ((checked++))
        ((updated++))
    fi
done < "$OUTPUTFILE"

log "INFO" "========== Certificate check completed =========="
log "INFO" "Checked: $checked, Updated: $updated, Skipped: $skipped"
echo "Certificate check completed. Results updated in $OUTPUTFILE"
