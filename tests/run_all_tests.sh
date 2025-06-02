#!/bin/bash

LSM_REGISTRATION_MSG="compsec: registered with the kernel"
SCRIPT_DIR="/home/compsec/ex3"
SHARED_DIR="/shared"

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "\n=============================="
echo -e "MASTER TESTER: STARTING TESTS"
echo -e "==============================\n"

fail_count=0
total_tests=0

# STEP 0: Check LSM registration
if dmesg | grep -q "$LSM_REGISTRATION_MSG"; then
    echo -e "${GREEN}INFO:${NC} compsec LSM is registered."
else
    echo -e "${RED}ERROR:${NC} compsec LSM is NOT registered. Exiting test."
    exit 1
fi

# STEP 1: Initial file reset using user0
/bin/su3 -l user0 -c "/bin/bash0 $SCRIPT_DIR/reset_shared_files.sh"

# STEP 1.5: Sanity check – ensure correct classifications
echo -e "\n--- MASTER TESTER: Sanity Check – File Classifications ---"
FILES=("0.txt" "1.txt" "2.txt" "3.txt")
for i in {3..0}; do
    FILE="$SHARED_DIR/${FILES[$i]}"
    expected=$i
    actual=$("$SCRIPT_DIR/getfclass" "$FILE" 2>/dev/null)

    if [[ "$actual" == "$expected" ]]; then
        echo -e "${GREEN}OK:${NC} $FILE classified as $actual"
    else
        echo -e "${RED}SANITY FAIL:${NC} $FILE expected classification $expected but got $actual"
        echo -e "${RED}Aborting tests due to misclassified file.${NC}"
        exit 2
    fi
done

# STEP 2: READ + WRITE ACCESS TESTS (class 3 ➝ class 0)
for (( CLASS=3; CLASS>=0; CLASS-- )); do
    ((total_tests++))
    /bin/su3 -l user$CLASS -c "/bin/bash$CLASS $SCRIPT_DIR/access${CLASS}_test.sh $CLASS user$CLASS"
    if [[ $? -ne 0 ]]; then
        ((fail_count++))
    fi
done

# STEP 3: Content check
echo -e "\n--- Verifying Classified File Contents ---"

FILES=("0.txt" "1.txt" "2.txt" "3.txt")
EXPECTED_CONTENTS=(
"unclassified"$'\n'"0"
"confidential"$'\n'"1"$'\n'"0"
"secret"$'\n'"2"$'\n'"1"$'\n'"0"
"topsecret"$'\n'"3"$'\n'"2"$'\n'"1"$'\n'"0"
)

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

# STEP 4: Final cleanup
/bin/su3 -l user0 -c "/bin/bash0 $SCRIPT_DIR/reset_shared_files.sh"

# Final Summary
if [[ $fail_count -eq 0 ]]; then
    echo -e "\n=============================="
    echo -e "${GREEN}MASTER TESTER: ALL TESTS SUCCEEDED${NC}"
    echo -e "=============================="
else
    echo -e "\n=============================="
    echo -e "${RED}MASTER TESTER: $fail_count tests failed out of $total_tests${NC}"
    echo -e "=============================="
fi

