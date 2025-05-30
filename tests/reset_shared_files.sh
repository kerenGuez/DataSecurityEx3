#!/bin/bash0

SHARED_DIR="/shared"
FILES=("0.txt" "1.txt" "2.txt" "3.txt")
FILE_CONTENTS=("unclassified" "confidential" "secret" "topsecret")

# Color codes
GREEN='\033[0;32m'
NC='\033[0m'

echo -e "\n--- Resetting /shared classified files ---"

for i in "${!FILES[@]}"; do
    FILE_PATH="$SHARED_DIR/${FILES[$i]}"
    CONTENT="${FILE_CONTENTS[$i]}"

    echo "$CONTENT" > "$FILE_PATH"
    if [[ $? -ne 0 ]]; then
        echo -e "${RED}ERROR:${NC} Failed to reset $FILE_PATH"
    fi
done

