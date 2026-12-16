The service is reachable from the internet (directly, through a reverse proxy, or through a tunnel). Assume that anyone can send it requests.

- Flaws reachable over the network in the exposed component are the priority: remote code execution, authentication bypass, SSRF, request smuggling, path traversal, file upload and file write, and denial of service in the exposed service (at least FIX_SOON).
- Local-only issues (local privilege escalation, anything that needs a shell inside the container) matter mainly as the second step after another compromise. Keep them below network-reachable ones, unless the container runs as root and the image shows other weaknesses.
- A vulnerability listed in KEV in an exposed component is FIX_NOW.
- Libraries and operating-system components that are not on the request path (for example only used by a command-line tool inside the image) are less urgent. Say what the reader should verify to be sure.