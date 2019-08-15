#!/bin/bash

. ../../../prepare.inc.sh
. ../../../toolbox.inc.sh


# ---- do the actual testing ----

result=PASS
echo "++++ BEGINNING TEST" >$OUTPUTFILE

marker "NO ARGS"
expect_args_error keyctl grant

marker "ONE ARG"
expect_args_error keyctl grant 0

marker "TWO ARGS"
expect_args_error keyctl grant 0 0

marker "FOUR ARGS"
expect_args_error keyctl grant 0 0 0 0

echo "++++ FINISHED TEST: $result" >>$OUTPUTFILE

# --- then report the results in the database ---
toolbox_report_result $TEST $result
