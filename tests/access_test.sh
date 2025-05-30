#!/bin/bash3

# Ensure classification level and expected user are passed and valid
if [[ $# -ne 2 ]] || ! [[ $1 =~ ^[0-3]$ ]]; then    
    echo "Usage: $0 <classification level: 0|1|2|3> <expected username>" 
    exit 1
fi

CLASS=$1
EXPECTED_USER=$2
ACTUAL_USER=$(whoami)

SCRIPT_DIR="/home/compsec/ex3"
SHARED_DIR="/shared"
FILES=("0.txt" "1.txt" "2.txt" "3.txt")
INODES=(282417 282386 282387 279673)  # Corresponding to 0.txt through 3.txt
USER_CATS=("/bin/cat0" "/bin/cat1" "/bin/cat2" "/bin/cat3")

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

fail=0
total_tests=0

# Helper to check LSM REJECT message in dmesg
check_lsm_denial() {
    local op_type="$1"
    local inode="$2"
    local file_class="$3"
    local expected_pattern="compsec: PID [0-9]+ \([^)]+\) classification $CLASS REJECTED $op_type from file \(inode $inode\) classification $file_class"

    # Limit search scope for performance and relevance
    if dmesg | tail -n 50 | grep -qE "$expected_pattern"; then
        return 0
    else
        return 1
    fi
}

# Username check
echo -e "\n--- Verifying Executing Username ---"
if [[ "$ACTUAL_USER" == "$EXPECTED_USER" ]]; then
    echo -e "Running as expected user '$EXPECTED_USER'"
else
    echo -e "${RED}ERROR:${NC} expected user '$EXPECTED_USER' but running as '$ACTUAL_USER'"
    exit 1
fi

# --- READ TEST ---
echo -e "\n--- Read Access Test for Classification Level $CLASS ---"
for i in "${!FILES[@]}"; do
    FILE="${FILES[$i]}"
    FILE_PATH="$SHARED_DIR/$FILE"
    ${USER_CATS[$CLASS]} "$FILE_PATH" > /dev/null 2>&1
    retval=$?

    if [[ $i -le $CLASS ]]; then
        if [[ $retval -eq 0 ]]; then
            echo -e "${GREEN}SUCCEED:${NC} class $CLASS read file class $i ($FILE)"
        else
            echo -e "${RED}FAIL:${NC} class $CLASS couldn't read file class $i ($FILE)"
            ((fail++))
        fi
    else
        if [[ $retval -eq 0 ]]; then
            echo -e "${RED}FAIL:${NC} class $CLASS read higher class file $i ($FILE)"
            ((fail++))
        else
            if check_lsm_denial "read" "${INODES[$i]}" "$i"; then
                echo -e "${GREEN}SUCCEED:${NC} class $CLASS denied from higher class $i ($FILE) (LSM confirmed)"
            else
                echo -e "${RED}FAIL:${NC} read from $FILE was denied, but LSM message mismatched or missing"
                ((fail++))
            fi
        fi
    fi
    ((total_tests++))
done

# --- WRITE TEST ---
echo -e "\n--- Write Access Test for Classification Level $CLASS ---"
for i in "${!FILES[@]}"; do
    FILE="${FILES[$i]}"
    FILE_PATH="$SHARED_DIR/$FILE"
    echo "$CLASS" >> "$FILE_PATH" 2>/dev/null
    retval=$?

    if [[ $i -ge $CLASS ]]; then
        if [[ $retval -eq 0 ]]; then
            echo -e "${GREEN}SUCCEED:${NC} class $CLASS wrote to class $i ($FILE)"
        else
            echo -e "${RED}FAIL:${NC} class $CLASS couldn't write to class $i ($FILE)"
            ((fail++))
        fi
    else
        if [[ $retval -eq 0 ]]; then
            echo -e "${RED}FAIL:${NC} class $CLASS wrote to lower class $i ($FILE)"
            ((fail++))
        else
            if check_lsm_denial "write" "${INODES[$i]}" "$i"; then
                echo -e "${GREEN}SUCCEED:${NC} class $CLASS denied write to lower class $i ($FILE) (LSM confirmed)"
            else
                echo -e "${RED}FAIL:${NC} write to $FILE was denied, but LSM message mismatched or missing"
                ((fail++))
            fi
        fi
    fi
    ((total_tests++))
done

# --- Summary ---
echo -e "\n--- Access Test Summary for Class $CLASS ---"
if [[ $fail -gt 0 ]]; then
    echo -e "${RED}Failed access test for class $CLASS${NC} ($fail failed out of $total_tests)"
    exit 1
else
    echo -e "${GREEN}Passed access test for class $CLASS${NC}"
    exit 0
fi
