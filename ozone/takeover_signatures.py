from __future__ import annotations

from typing import Dict, List

# ═══════════════════════════════════════════════════════════════
# TAKEOVER SIGNATURES  (extended)
# ═══════════════════════════════════════════════════════════════


TAKEOVER_SIGS: Dict[str, List[str]] = {
    "github":      ["github.io", "github.com"],
    "heroku":      ["herokuapp.com"],
    "cloudfront":  ["cloudfront.net"],
    "s3":          ["s3.amazonaws.com", "s3-website"],
    "azure":       ["azurewebsites.net", "cloudapp.net", "azureedge.net"],
    "fastly":      ["fastly.net"],
    "shopify":     ["myshopify.com"],
    "surge":       ["surge.sh"],
    "bitbucket":   ["bitbucket.io"],
    "readme":      ["readme.io"],
    "ghost":       ["ghost.io"],
    "tumblr":      ["tumblr.com"],
    "wordpress":   ["wordpress.com"],
    "strikingly":  ["strikingly.com"],
    "unbounce":    ["unbounce.com"],
    "pantheon":    ["pantheonsite.io"],
    "netlify":     ["netlify.app", "netlify.com"],
    "vercel":      ["vercel.app"],
    "render":      ["onrender.com"],
    "fly":         ["fly.dev"],
    "railway":     ["railway.app"],
    "koyeb":       ["koyeb.app"],
    "gitbook":     ["gitbook.io"],
    "hubspot":     ["hubspot.com", "hs-sites.com"],
    "zendesk":     ["zendesk.com"],
    "intercom":    ["custom.intercom.help"],
    "cargo":       ["cargocollective.com"],
    "webflow":     ["webflow.io"],
}

TAKEOVER_BODY_HINTS: Dict[str, List[str]] = {
    "github":   ["There isn't a GitHub Pages site here"],
    "heroku":   ["no such app", "herokucdn"],
    "s3":       ["NoSuchBucket", "The specified bucket does not exist"],
    "azure":    ["404 Web Site not found"],
    "fastly":   ["Fastly error: unknown domain"],
    "shopify":  ["Sorry, this shop is currently unavailable"],
    "netlify":  ["Not Found - Request ID"],
    "vercel":   ["The deployment you are looking for"],
}
