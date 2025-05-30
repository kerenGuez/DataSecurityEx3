#!/bin/bash0

SHARED_DIR="/shared"
FILES=("0.txt" "1.txt" "2.txt" "3.txt")
EXPECTED_CONTENTS=(
"unclassified"$'\n'"0"
"confidential"$'\n'"1"$'\n'"0"
"secret"$'\n'"2"$'\n'"1"$'\n'"0"
"topsecret"$'\n'"3"$'\n'"2"$'\n'"1"$'\n'"0"
)

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "\n--- Verifying Classified File Contents ---"

for i in "${!FILES[@]}"; do
    FILE_PATH="$SHARED_DIR/${FILES[$i]}"
    EXPECTED="${EXPECTED_CONTENTS[$i]}"

    if [[ ! -f "$FILE_PATH" ]]; then
        echo -e "${RED}FAIL:${NC} $FILE_PATH does not exist"
        continue
    fi

    ACTUAL=$(< "$FILE_PATH")

    if [[ "$ACTUAL" == "$EXPECTED" ]]; then
        echo -e "${GREEN}SUCCEED:${NC} $FILE_PATH content is as expected"
    else
        echo -e "${RED}FAIL:${NC} $FILE_PATH content mismatch"
        echo -e "${RED}Expected:${NC}"
        echo "$EXPECTED"
        echo -e "${RED}Got:${NC}"
        echo -e "$ACTUAL \n"
    fi
done

