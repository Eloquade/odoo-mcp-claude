#!/usr/bin/env bash
# Usage: testbed/seed.sh 18|19   -> writes testbed/.state/odoo<NN>.json (test-only credentials; gitignored)
set -euo pipefail
V="${1:?usage: seed.sh 18|19}"
HERE="$(cd "$(dirname "$0")" && pwd)"
C="odoomcp-test-odoo${V}-1"
docker exec -i "$C" odoo shell -d "mcp${V}" --db_host=db --db_user=odoo --db_password=odoo-test-only --no-http --log-level=warn < "$HERE/seed_odoo.py" 2>"$HERE/.state/seed${V}.err" \
  | sed -n 's/^SEED_JSON=//p' > "$HERE/.state/odoo${V}.json"
test -s "$HERE/.state/odoo${V}.json" || { echo "seed failed; see testbed/.state/seed${V}.err" >&2; tail -20 "$HERE/.state/seed${V}.err" >&2; exit 1; }
python3 -c "import json,sys; d=json.load(open('$HERE/.state/odoo${V}.json')); print('seeded', d['series'], list(d['users']), 'keys:', len(d['keys']))"
