#!/bin/bash

# scan.sh - Scans network for open port 443 and saves results

# Get the directory where this script is located
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Load environment variables from .env file
if [[ -f "$SCRIPT_DIR/.env" ]]; then
    source "$SCRIPT_DIR/.env"
else
    echo "ERROR: .env file not found in $SCRIPT_DIR"
    echo "Please create a .env file with IP_RANGES and PORT variables."
    exit 1
fi

# Set defaults if not defined in .env
OUTPUTFILE="${OUTPUTFILE:-Results.txt}"
LOGFILE="${LOGFILE:-scan.log}"
IP_RANGES="${IP_RANGES}"
PORT="${PORT:-443}"

mkdir -p "$(dirname "$OUTPUTFILE")"

# Create the files if they don't exist
if [[ ! -f "$OUTPUTFILE" ]]; then
    touch "$OUTPUTFILE"
fi

# Logging function
log() {
    local level="$1"
    local message="$2"
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[$timestamp] [$level] $message" | tee -a "$LOGFILE"
}

log "INFO" "Loaded configuration from .env"
log "INFO" "  IP_RANGES: $IP_RANGES"
log "INFO" "  PORT: $PORT"
log "INFO" "  OUTPUTFILE: $OUTPUTFILE"

# Function to convert IP to a numeric value for sorting
ip_to_int() {
    local ip="$1"
    local a b c d
    IFS='.' read -r a b c d <<< "$ip"
    echo $(( (a << 24) + (b << 16) + (c << 8) + d ))
}

# Function to check if IP already exists in results
ip_exists_in_results() {
    local ip="$1"
    grep -q "^${ip}:" "$OUTPUTFILE" 2>/dev/null
}

# Function to insert result in sorted order by IP
insert_result_sorted() {
    local new_ip="$1"
    local new_content="$2"
    local new_ip_int=$(ip_to_int "$new_ip")
    
    # If file is empty or has no IP entries, just append
    if [[ ! -s "$OUTPUTFILE" ]] || ! grep -q "^[0-9]\+\.[0-9]\+\.[0-9]\+\.[0-9]\+:" "$OUTPUTFILE"; then
        echo "$new_content" >> "$OUTPUTFILE"
        return
    fi
    
    # Create temp file
    local tmpfile=$(mktemp)
    local inserted=false
    local in_block=false
    local current_block=""
    local current_ip=""
    
    while IFS= read -r line || [[ -n "$line" ]]; do
        # Check if this line starts a new IP block
        if [[ "$line" =~ ^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+): ]]; then
            # If we have a previous block and haven't inserted yet, check if we should insert before this one
            if [[ -n "$current_block" ]]; then
                if [[ "$inserted" == false ]]; then
                    local current_ip_int=$(ip_to_int "$current_ip")
                    local line_ip="${BASH_REMATCH[1]}"
                    local line_ip_int=$(ip_to_int "$line_ip")
                    
                    if [[ $new_ip_int -lt $line_ip_int ]]; then
                        echo "$new_content" >> "$tmpfile"
                        inserted=true
                    fi
                fi
                echo "$current_block" >> "$tmpfile"
            fi
            current_ip="${BASH_REMATCH[1]}"
            current_block="$line"
            in_block=true
        elif [[ "$line" == "------------------------------------" ]] && [[ "$in_block" == true ]]; then
            current_block+=$'\n'"$line"
            in_block=false
        elif [[ "$in_block" == true ]]; then
            current_block+=$'\n'"$line"
        else
            # Non-block line (like header), write previous block first if exists
            if [[ -n "$current_block" ]]; then
                echo "$current_block" >> "$tmpfile"
                current_block=""
            fi
            echo "$line" >> "$tmpfile"
        fi
    done < "$OUTPUTFILE"
    
    # Handle the last block
    if [[ -n "$current_block" ]]; then
        if [[ "$inserted" == false ]]; then
            local current_ip_int=$(ip_to_int "$current_ip")
            if [[ $new_ip_int -lt $current_ip_int ]]; then
                echo "$new_content" >> "$tmpfile"
                inserted=true
            fi
        fi
        echo "$current_block" >> "$tmpfile"
    fi
    
    # If still not inserted, append at the end
    if [[ "$inserted" == false ]]; then
        echo "$new_content" >> "$tmpfile"
    fi
    
    mv "$tmpfile" "$OUTPUTFILE"
}

if ! command -v nmap >/dev/null 2>&1; then
    log "ERROR" "nmap not found in PATH. Please install nmap and re-run this script."
    exit 1
fi

log "INFO" "========== Starting new scan =========="
log "INFO" "Scanning port $PORT on ranges: $IP_RANGES"
log "INFO" "This may take a while. Progress will be shown below..."

# Use a temp file to capture nmap output while showing progress
TEMPFILE=$(mktemp)
log "INFO" "Running nmap scan (verbose mode)..."

# Run nmap with verbose output, show progress to terminal, save grepable output to temp file
nmap -Pn -p "$PORT" --open -T4 --min-rate 1000 -v -oG "$TEMPFILE" $IP_RANGES 2>&1 | \
    while read -r nmap_line; do
        # Show scan progress lines
        if [[ "$nmap_line" == *"Scanning"* ]] || [[ "$nmap_line" == *"Completed"* ]] || [[ "$nmap_line" == *"% done"* ]]; then
            echo "$nmap_line"
        elif [[ "$nmap_line" == *"Discovered open port"* ]]; then
            log "INFO" "$nmap_line"
        fi
    done

log "INFO" "Nmap scan finished. Processing results..."

# Process the results from temp file
hosts_found=0
while read -r line; do
    # Skip lines that don't have open ports
    [[ "$line" != *"/open/"* ]] && continue
    
    # Extract IP and hostname from grepable output
    ip=$(echo "$line" | awk '{print $2}')
    host=$(echo "$line" | awk '{print $3}' | tr -d '()')
    
    # Skip if IP already exists in results
    if ip_exists_in_results "$ip"; then
        log "INFO" "Skipping $ip (already in results)"
        continue
    fi
    
    if [[ "$host" == "$ip" ]] || [[ -z "$host" ]]; then
        host_line="$ip: <no-reverse>"
    else
        host_line="$ip: $host"
    fi
    
    # Build the result content (without certificate info - that's done by check_certs.sh)
    result_content="$host_line"
    result_content+=$'\n'"  Port $PORT/tcp open"
    result_content+=$'\n'"------------------------------------"
    
    # Insert result in sorted order
    insert_result_sorted "$ip" "$result_content"
    
    log "INFO" "Found and added: $ip"
    ((hosts_found++))
done < "$TEMPFILE"

# Cleanup
rm -f "$TEMPFILE"

log "INFO" "Scan completed. Found $hosts_found new hosts with port $PORT open."
log "INFO" "Run ./check_certs.sh to check SSL certificates for all hosts."
echo "nmap completed. Results saved in $OUTPUTFILE"