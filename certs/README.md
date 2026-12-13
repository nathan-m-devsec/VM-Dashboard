# certs/

Optional. If the network the container runs on inspects TLS (re-signs outbound
HTTPS with its own root CA), put that root CA here as a PEM file ending in
`.crt` (for example `org-root-ca.crt`) before building the container.

A desktop OS usually trusts such a CA already, which is why the dashboard can
work on a laptop; a fresh Linux container does not, and without it every
external feed (NVD, GitHub, CISA, the vendor APIs) fails its certificate check.
The Dockerfile copies this folder into the image's trust store at build time.

- It is a public certificate, not a secret, but `.crt` and `.pem` files here
  are git-ignored anyway: supply the one for your own network at build time.
- If the network does not inspect TLS, leave this folder empty.
