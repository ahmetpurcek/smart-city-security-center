import urllib.request
import json

# Check the generated HTML
with open('/srv/http/hackhathon/templates/index.html', 'r') as f:
    html = f.read()
    print("modalZoneTitle in HTML:", "modalZoneTitle" in html)

# Check app.js
with open('/srv/http/hackhathon/static/js/app.js', 'r') as f:
    js = f.read()
    print("showZoneDetails in JS:", "showZoneDetails" in js)
