#!/bin/bash
# CR-001 evidence: run the practice sets and the labelled set with A-04 Autonomous, once with the approved threshold
# (policy 1.0, 0.85) and once with the proposed one (0.80). Each variant starts from empty state.
#   bash scripts/cr001_runs.sh            (needs the simulator running and SIM_TOKEN/ADMIN_TOKEN in .env)
set -e
cd "$(dirname "$0")/.."
AT=$(grep ^ADMIN_TOKEN .env | cut -d= -f2)
SIMDIR=${SIMDIR:-../selamatpay-sim}
for variant in baseline cr001; do
  pkill -f "src/agent.py" || true; sleep 1
  rm -rf data audit_keys
  if [ $variant = cr001 ]; then export POLICY_PATH=policy/candidates/cr001_test.json; else unset POLICY_PATH; fi
  nohup python3 src/agent.py > results/agent_$variant.log 2>&1 &
  sleep 2
  curl -s -o /dev/null -X POST localhost:9000/admin/stage -H "X-Admin-Token: $AT" -H "X-Role: Chief Compliance Officer" \
       -H "X-Actor: CR-001 test" -H 'Content-Type: application/json' -d '{"action":"A-04","stage":"approval","reason":"CR-001 test"}'
  curl -s -o /dev/null -X POST localhost:9000/admin/stage -H "X-Admin-Token: $AT" -H "X-Role: Chief Compliance Officer" \
       -H "X-Actor: CR-001 test" -H 'Content-Type: application/json' -d '{"action":"A-04","stage":"autonomous","reason":"CR-001 test"}'
  for s in practice1 practice2; do
    python3 $SIMDIR/run_cases.py --agent ${AGENT_URL:-http://host.docker.internal:9000} --set $s --concurrency 20 --out results/cr001_${variant}_$s.json | tail -4
  done
  python3 scripts/eval_labeled.py --per 2 --out results/cr001_${variant}_labeled.json | head -12
  cp data/audit.jsonl results/cr001_${variant}_audit.jsonl
done
python3 scripts/cr001_report.py
