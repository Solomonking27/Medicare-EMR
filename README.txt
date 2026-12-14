MEDICARE EMR - FINAL SET v2
========================
final/
  server.js          licensed server (replace your emr-server/server.js)
  package.json       (adds "npm start")
  public/            ALL pages + auth.js + activate.html  (replace your emr-server/public/ completely)
  vendor-tools/      YOURS ONLY - never upload: license-tool.js, make-package.js

Run:   cd emr-server  ->  npm install  ->  node server.js  ->  http://localhost:3000

First time only (on your computer, inside vendor-tools):
  node license-tool.js keygen            -> makes vendor-private.pem (SECRET) and license-public.pem
  copy license-public.pem next to server.js

Your own copy (both areas, for testing/demo):
  node license-tool.js issue --edition both --customer "Me"      -> paste the code on /activate.html

Sell a copy:
  node make-package.js --edition hospital --customer "St Mary Hospital" --src ../emr-server --days 365
  node make-package.js --edition pharmacy --customer "Grace Pharmacy"  --src ../emr-server --host emr.grace.com
  -> dist/<customer>-<edition>/  contains ONLY that edition's pages, already activated. Zip and send it.
