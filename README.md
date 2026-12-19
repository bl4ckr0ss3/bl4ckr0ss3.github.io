# 0xblack.dev

Personal site of 0xblack. Vulnerability research and reverse engineering.
Hugo, no theme, hand-written layouts. Deployed to GitHub Pages by
`.github/workflows/` on push to `main`.

## Layout

```
content/research/   long-form work: vuln analysis, RE, malware breakdowns
content/notes/      shorter posts: CTF write-ups, tooling, lab notes
layouts/            baseof, home, section, page, term, taxonomy, 404
static/css/main.css the whole design system, ~600 lines, no build step
```

Old `/reports/` and `/blog/` URLs are preserved via front-matter `aliases`.

## Writing

```bash
hugo new content research/some-finding.md
hugo server -D            # http://localhost:1313
hugo --minify             # build to ./public
```

### Front matter

Everything below is optional; the page template renders whatever is present.

```yaml
---
title: "..."
date: 2026-01-01
description: "One or two sentences, shown in the list and in meta tags."
tags: [heap, windows]

# advisory fields
cve:      "CVE-2026-0000"
vendor:   "Acme"
product:  "Widget 4.2"
affected: "< 4.2.7"
class:    "Heap out-of-bounds write"
severity: "high"
cvss:     "8.1 / AV:L/AC:L/..."
status:   "fixed in 4.2.7"

# malware fields
malware_family: "RedLine / Win32"
platform: "Windows 10 x64"
sha256: "..."
md5: "..."
iocs:
  - { type: "C2", value: "1.2.3[.]4:80" }
mitre:
  - { id: "T1555.003", name: "Credentials from Web Browsers" }
---
```

Advisory fields render as a datasheet block above the article body; `mitre`
becomes linked ATT&CK chips; `iocs` become a defanged indicator table.

## Design notes

- Two type families only: Source Serif 4 for prose, JetBrains Mono for
  everything structural (nav, meta, labels, code).
- Light is the default surface; dark follows `prefers-color-scheme` and can be
  pinned with the masthead toggle (persisted in `localStorage`).
- One accent colour, used only for links, section numbers, and severity.
- Prose sits at a ~34rem measure; screenshots and code blocks break out to the
  full page width so evidence stays readable.
