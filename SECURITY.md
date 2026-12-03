# Security scope

Use the tool only on systems you own or have written permission to assess. The live audit reads a page and follows scoped redirects. A capture audit reads a file supplied by the operator. Endpoint and form entries are observations for review.

Keep the UI on a trusted local network. Require `UI_PASSWORD` outside a direct localhost session and use TLS for remote access. Keep report files private because observed URLs and form metadata can be sensitive. Prefer a sanitized capture export.

If you find a flaw in the application, report the affected version, expected behavior, and a minimal local test case to the project maintainer. Remove credentials and unrelated captures before sharing.
