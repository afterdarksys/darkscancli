#!/bin/sh
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
CGO_ENABLED=0 go build -o "$d/darkscan" ./cmd/darkscan
export HOME="$d"
cd "$d"
./darkscan keygen publisher
./darkscan keygen analyst
printf 'ordinary file' > sample
./darkscan scan --offline --clamav=false --attest record --signing-key analyst.key -o json sample > first.json
./darkscan receipt verify record --trust analyst.pub > verified.json
./darkscan scan --offline --clamav=false --incremental record --receipt-key analyst.pub -o json sample > second.json
python3 - <<'PY'
import json,hashlib
assert json.load(open('second.json'))['Summary']['reused_builtin']>0
assert json.load(open('first.json'))==json.load(open('verified.json'))['Report']
json.dump([dict(sha256=hashlib.sha256(b'ordinary file').hexdigest(),name='Test.Marker',severity='high')],open('rules.json','w'))
PY
./darkscan definitions sign rules.json bundle --key publisher.key --version 1 --ttl 24h
./darkscan definitions install bundle --trust publisher.pub
code=0
./darkscan scan --offline --clamav=false --incremental record --receipt-key analyst.pub --definitions-key publisher.pub -o json sample > third.json || code=$?
test "$code" = 2
rm -f sample
code=0
./darkscan retrospect record --receipt-key analyst.pub --definitions-key publisher.pub >retro.json || code=$?
test "$code" = 2
python3 - <<'PY'
import json
r=json.load(open('third.json'))['Summary']
assert r['reused_builtin']==0 and r['infected_files']==1
assert json.load(open('retro.json'))['Matches'][0]['Names']==['Test.Marker']
print('verified both signatures, reuse, rule invalidation, retrospective match')
PY
