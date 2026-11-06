# Production Deployment Manual: MitM-Resistant HTTP/3 API

**Status:** Engineering baseline, not a substitute for an organization-specific threat assessment, PKI policy, or release qualification. Commands target Ubuntu Server 24.04 LTS and Linux/amd64. Replace example identities and network ranges before deployment.
**GitHub:** [@MrAmirRezaie](https://github.com/MrAmirRezaie)

## Table of contents

1. Executive summary and assumptions
2. Threat model and security analysis
3. Protocol foundations
4. Infrastructure preparation
5. Certificate authority design and operations
6. Host and gateway deployment
7. Caddy configuration
8. Backend API
9. Client configuration
10. Authentication and authorization
11. Replay and downgrade protection
12. Firewall and segmentation
13. DNS and certificate validation
14. Container deployment
15. Security testing and verification
16. Authorized MitM test lab
17. Monitoring and incident response
18. Production operations
19. Troubleshooting
20. Deployment approval

## 1. Executive summary and assumptions

This manual deploys an API at `api.example.com`. Clients connect to Caddy over QUIC/HTTP/3 on UDP 443, negotiate TLS 1.3, validate the API's public certificate and hostname, and present an authorized client certificate. Caddy terminates public TLS, applies request controls, and connects to a FastAPI backend over a second, separately authenticated TLS connection. The backend is private and accepts only Caddy's backend client certificate. The API separately checks an OAuth2 access token, its issuer, audience, expiry, and scopes.

```mermaid
flowchart LR
  C[API client\nserver validation + client cert + OAuth token]
  U((Untrusted network))
  G[Caddy gateway\nHTTP/3 / QUIC / TLS 1.3\nclient certificate validation]
  B[Private FastAPI backend\ninternal TLS + gateway mTLS\nJWT authorization]
  D[(Private data services)]
  C -->|UDP 443: HTTP/3 + TLS 1.3 + mTLS| U
  U --> G
  G -->|private TCP 8443: HTTPS + mTLS| B
  B --> D
```

### Assumptions and security boundary

* The domain, its DNS account, the client devices, deployment host, build pipeline, CA operators, and trusted public roots are not compromised.
* Public TLS certificates are issued by a publicly trusted CA (ACME in the example) and contain `DNS:api.example.com`. Private client and backend PKI is independently controlled.
* Only Caddy is internet-facing. Backend traffic uses a private network and TLS; the backend also requires the gateway certificate. Cloud/network firewalls and host firewalls are both enforced.
* The API's bearer token is independently issued by a trusted OAuth authorization server. mTLS proves possession of a client key and supports workload identity; it does not decide which API operations that identity may perform.
* HTTP/3 is mandatory for the dedicated endpoint in this baseline: public TCP 443 and TCP 80 are not opened. A separate service/listener is needed if TCP-based compatibility is required. HTTP/3-capable does not mean HTTP/3-mandatory.

### What this does and does not guarantee

Correct TLS validation and private-key control prevent a network attacker from impersonating the API or silently modifying traffic, absent compromise of a trusted endpoint/CA or cryptographic failure. mTLS restricts handshake access to client certificates chaining to the configured client trust pool. The application still enforces user/workload authorization.

It does not protect compromised endpoints, stolen live credentials, malicious authorized clients, application flaws, a compromised CA, availability, traffic metadata, or a request after it is decrypted at either endpoint. DNSSEC, encrypted DNS, HSTS, certificate transparency, and pinning are supplemental controls, not replacements for certificate-chain and hostname validation.

## 2. Threat model and security analysis

| Threat / scenario                               | Impact and vulnerability                                      | Preventive controls                                                                                                         | Detection and recovery                                                                  | Residual risk                                                                            |
| ----------------------------------------------- | ------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Passive interception; rogue Wi-Fi; ARP spoofing | Observe metadata or manipulate plaintext if any exists        | TLS 1.3 on each hop; no HTTP listener; host/network segmentation                                                            | TLS/HTTP3 metrics; investigate unexpected plaintext paths                               | IP, timing, sizes, and DNS metadata may remain visible                                   |
| Active MitM; certificate spoofing; DNS spoofing | Attacker redirects client to a fake endpoint                  | Validate chain, validity, EKU and hostname; public CA; DNSSEC where available; pinning only as carefully managed supplement | Client TLS errors, DNS monitoring, CT monitoring; rotate keys/revoke certificates       | Compromised trusted CA, registrar, or client trust store defeats assumptions             |
| CA or DNS infrastructure compromise             | Attacker may obtain a valid certificate or change routing     | Offline root; protected issuing keys; registrar MFA/registry lock; CAA; short-lived server certs; restricted DNS API        | CT/CAA/DNS change alerts; incident plan: revoke, replace, rotate trust                  | CA validation and revocation latency vary                                                |
| TLS/QUIC downgrade or blocked UDP               | Fallback may silently change transport or to plaintext        | Dedicated H3-only DNS name/address; no public TCP 443/80; client `--http3-only`/equivalent; TLS 1.3 only                  | Compare protocol telemetry and test from multiple networks                              | UDP blocking causes outage, not secure automatic fallback                                |
| Client cert theft or unauthorized client        | Attacker authenticates as workload while key is usable        | Non-exportable key/OS keystore or HSM; least privilege; short lifetimes; mTLS plus token/scopes                             | Auth anomalies and per-client rate metrics; revoke client identity and rotate token/key | A stolen key can be used until revocation/expiry propagation                             |
| Server private-key compromise                   | Attacker can impersonate service until replacement/revocation | HSM/KMS where possible; owner-only files; short lifetimes; no source-control secrets                                        | Key access/audit alerts; revoke and rotate, inspect logs                                | Compromise of the live endpoint can expose plaintext regardless                          |
| Token theft/replay; QUIC 0-RTT replay           | Unauthorized API operation or duplicate side effect           | Short-lived audience-bound tokens; TLS; idempotency keys; 0-RTT disabled; reject early data on mutations                    | Duplicate/idempotency and token anomaly alerts; revoke token                            | Bearer tokens remain replayable if stolen before expiry                                  |
| Backend direct access; proxy misconfiguration   | Bypass edge authentication or reach data service              | No published backend port; private network; backend requires gateway mTLS; only gateway trust CA                            | Firewall flow logs; external reachability test; isolate and rotate gateway key          | Host/root or container-runtime compromise can bypass segmentation                        |
| HTTP/3 implementation, OS, supply-chain flaw    | RCE, DoS, or credential exposure                              | Supported Caddy/Go/OS updates; pinned artifacts and SBOM; staged rollout; least privilege                                   | CVE/SBOM scanning, logs, health alerts; rollback/patch                                  | Unknown zero-days and dependency compromise                                              |
| DoS/resource exhaustion                         | Service degradation or outage                                 | Upstream DDoS controls; QUIC address validation, limits, rate limiting, body/time bounds, capacity planning                 | UDP/TCP/CPU/memory and 429/5xx alarms; engage provider, shed load                       | Application-layer or volumetric attacks can overwhelm capacity                           |
| Compromised endpoint / insider                  | Valid requests, leaked data, or malicious config              | Endpoint controls, MFA, separation of duties, audited change control, least privilege                                       | EDR, audit trails, data access alerts; isolate identity/host                            | TLS cannot defend a malicious endpoint or authorized insider                             |
| Revocation failure/delay                        | Revoked credential remains usable                             | Defined revocation mechanism and tested propagation; short-lived leaves; emergency trust-bundle update                      | Synthetic revoked-cert test and reload alert; remove trust, rotate                      | Caddy core validates chains but does not automatically enforce CRL/OCSP for client certs |

Assume attackers control network routing and can drop, delay, replay, or alter packets but cannot break modern cryptography or control either endpoint or a trusted CA. Confidentiality is hop-by-hop: the gateway sees plaintext. End-to-end encryption through the gateway requires application-layer payload encryption and is outside this proxy design.

```mermaid
flowchart LR
  A[Attacker controls DNS / Wi-Fi / route] -->|redirect or alter| C[Client]
  C -->|validates hostname + chain; rejects fake endpoint| X{TLS 1.3}
  X -->|authenticated encrypted QUIC| G[Gateway]
  A -. cannot forge authenticated packets or trusted cert .-> G
  G -->|independent internal mTLS| B[Backend]
```

## 3. Protocol foundations

* **HTTP/3 (RFC 9114)** maps HTTP semantics onto QUIC streams. It does not itself authenticate a server; that is provided by TLS identity validation.
* **QUIC v1 (RFC 9000)** runs over UDP and provides multiplexed reliable streams, congestion control, connection migration, and packet protection. QUIC migration means source IP changes do not necessarily imply a new authenticated peer.
* **QUIC-TLS (RFC 9001)** uses the TLS 1.3 handshake to derive QUIC packet keys; it is not TLS records over UDP. TLS 1.3 is required for HTTP/3.
* **TLS 1.3 (RFC 8446)** negotiates authenticated keys and AEAD protection. Ephemeral (EC)DHE provides forward secrecy for full handshakes when ephemeral secrets are erased. Resumption/PSK and 0-RTT have different replay properties.
* **mTLS** is TLS client-certificate authentication. The server validates a client chain and proof of private-key possession; the application must map the validated identity to allowed actions. Server identity validation remains mandatory on the client.
* **PKI** binds a public key to a name/purpose via a signed X.509 certificate and chain. `subjectAltName` is used for hostname identity; do not rely on Common Name as a hostname fallback. `serverAuth` and `clientAuth` EKUs constrain role.
* **Revocation** is not a universal synchronous property. CRL/OCSP availability, client implementation, and proxy behavior differ. Caddy supports custom client-certificate verifiers, but its standard CA trust-pool verification alone is not a CRL/OCSP policy. This deployment makes revocation explicit in §5.
* **Alt-Svc** can advertise an alternate HTTP/3 service for an HTTPS origin. It is not a trust signal; clients must continue authenticating the origin. Do not use Alt-Svc to silently route security-sensitive clients to an unapproved endpoint.
* **HTTP/2/HTTP/1.1** can use TLS over TCP, but accepting them is a policy choice. Fallback to HTTPS with valid TLS is not inherently insecure; fallback to plaintext is. This baseline does not expose TCP 443, so blocked UDP causes a clear failure.

```mermaid
sequenceDiagram
  participant C as Client
  participant S as Gateway
  C->>S: QUIC Initial + TLS ClientHello (ALPN h3)
  S-->>C: ServerHello, Certificate, CertificateVerify, Finished
  Note over C: Validate chain, SAN, lifetime, purpose
  C->>S: Client Certificate + CertificateVerify + Finished
  Note over S: Validate trusted client chain and proof of key possession
  C->>S: Encrypted HTTP/3 request
  S-->>C: Encrypted HTTP/3 response
```

```mermaid
sequenceDiagram
    participant C as "Client"
    participant DNS as "DNS"
    participant G as "Caddy"
    participant A as "FastAPI"

    C->>DNS: Resolve api.example.com
    DNS-->>C: A and AAAA records, plus optional HTTPS/SVCB hints
    C->>G: QUIC Initial to UDP 443, ALPN h3
    G-->>C: TLS 1.3 server cert and client cert request
    C->>G: Validated mTLS handshake completes
    C->>G: HTTP3 request stream with headers and body
    G->>A: Internal HTTPS request on private network
    A-->>G: Authenticated backend response
    G-->>C: HTTP3 response stream
    Note over C,G: Connection migration may change the network path
    Note over C,G: but not the authenticated identity
```

```mermaid
sequenceDiagram
  participant C as Client
  participant G as Caddy
  participant B as Backend
  C->>G: Request over authenticated mTLS/QUIC
  G->>B: New TLS handshake, Caddy client cert
  B->>B: Validate gateway CA, SAN, EKU, expiry
  B-->>G: Authenticated internal TLS
  G->>B: Forward request
  B->>B: Validate OAuth token, issuer, audience, expiry, scope
  B-->>C: Response through G
```

## 4. Infrastructure preparation

**Example topology:** public gateway `203.0.113.10` / `2001:db8:100::10` (documentation-only addresses; replace with allocated addresses); backend subnet `10.20.0.0/24`; gateway `10.20.0.10`; backend `10.20.0.20:8443`. Ubuntu 24.04 LTS, 2 vCPU/4 GiB RAM for a low-volume starting point, SSD, monitoring/logging/backup services. Size with load tests; these numbers are not capacity guarantees.

Prerequisites: authoritative DNS access, public static IP, provider security groups, UDP/443 pass-through, trusted time source, controlled deployment account, approved container registry, secret store, PKI operator, and an OAuth issuer. For HTTP/3 UDP 443 is necessary because QUIC is carried in UDP datagrams. TCP 443 is not needed for this H3-only endpoint.

```bash
sudo apt update
sudo apt full-upgrade -y
sudo apt install -y ca-certificates curl gnupg jq openssl chrony unattended-upgrades
sudo systemctl enable --now chrony
timedatectl status
uname -a
openssl version -a
```

Verify NTP is synchronized (`timedatectl` reports `System clock synchronized: yes`). Set the host name, install current security updates, enroll in central inventory, configure MFA-protected SSH from an admin VPN/bastion, disable password/root SSH login, and retain console recovery. Do not paste private keys or passwords into shell history or cloud-init user data.

```bash
sudo adduser --disabled-password --gecos "" deploy
sudo usermod -aG sudo deploy
sudo install -d -o root -g root -m 0755 /srv/api
```

Harden SSH only after confirming the `deploy` account has a working public key and an out-of-band console is available:

```bash
sudo tee /etc/ssh/sshd_config.d/60-example-hardening.conf >/dev/null <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers deploy
EOF
sudo sshd -t
sudo systemctl reload ssh
```

Keep the current authenticated SSH session open, open a second session to confirm access, and use your actual administrator account instead of `deploy` if different. Restrict SSH source addresses in the provider firewall and host firewall.

Install Docker Engine and Compose from Docker's signed Ubuntu apt repository, not a convenience script. The following follows the official repository setup; select/pin approved package versions in production change control:

```bash
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
  -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io \
  docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
sudo docker version
sudo docker compose version
```

Do not add deployment users to the `docker` group unless granting root-equivalent control is explicitly accepted; use narrowly audited sudo. Pin image digests in the release manifest. Check that the host's container runtime is patched and configured for non-root application processes, resource limits, logging rotation, and no privileged mode.

## 5. Certificate authority design and operations

### 5.1 Profiles and hierarchy

```mermaid
flowchart TD
  R[Offline root CA\nP-384 / SHA-384\n10-year maximum; protected offline]
  I[Issuing intermediate CA\nP-256 / SHA-256\n2-year target; encrypted/HSM]
  S[Public API cert\npublic ACME CA\nSAN api.example.com; serverAuth]
  C[Per-client issuer / client leaf\nclientAuth; short-lived]
  B[Backend cert\nSAN api-backend; serverAuth]
  G[Gateway cert\nclientAuth]
  R --> I
  I --> C
  I --> B
  I --> G
  S -. separate public trust .-> R
```

Use separate client, server/backend, and public-web trust domains in production; do not issue API clients from a broadly trusted public-web CA. The hierarchy above illustrates roles, not a directive to reuse one issuing CA for every role. Recommended baseline: ECDSA P-256 leaf keys, P-384 offline root, SHA-256 or SHA-384 signatures, `CA:TRUE` only for CA certs, `CA:FALSE` for leaves, `digitalSignature` key usage for ECDSA TLS leaves, and role-specific EKU. Server leaf SANs: `DNS:api.example.com` or `DNS:api-backend`. Client identity: unique URI SAN or controlled subject; authorization maps immutable certificate identity to a workload record. Never use one client key on multiple systems.

Example validity policy: offline root 10 years, intermediate 1–3 years, public ACME server leaves per CA policy (typically short, automatically renewed), internal server/client leaf 30–90 days where lifecycle supports it. Shorten as automation permits. The issuer should assign unique serial numbers. Certificate key storage: root offline in a secure signing device; issuing key in HSM/KMS or encrypted, access-audited storage; server/client keys restricted to the service owner and preferably generated in an HSM/OS keystore. Backups are encrypted, access-controlled, tested, and separated from online infrastructure.

| Certificate                 | Trusted by                          | SAN / EKU                               | Private-key location                              | Revocation action                                     |
| --------------------------- | ----------------------------------- | --------------------------------------- | ------------------------------------------------- | ----------------------------------------------------- |
| Offline root CA             | PKI operators and issuing hierarchy | CA true; `keyCertSign`, `cRLSign`   | Offline HSM/secure ceremony                       | Replace hierarchy and redistribute trust              |
| Per-client issuing CA       | Caddy client trust bundle           | CA true; path length 0                  | Central CA signer, never client                   | Remove only that issuer from trust bundle             |
| API client leaf             | Caddy via its issuing CA            | controlled URI identity; `clientAuth` | Client keystore/secret manager                    | Rotate/revoke its dedicated issuer; short leaf expiry |
| Backend leaf                | Caddy backend trust anchor          | `DNS:api-backend`; `serverAuth`     | Backend secret store                              | Replace leaf/key, update internal trust if needed     |
| Gateway backend-client leaf | Backend gateway trust CA            | `clientAuth`                          | Caddy secret store                                | Replace/revoke gateway identity                       |
| Public API leaf             | Public browser/client trust store   | `DNS:api.example.com`; `serverAuth` | Gateway secret store or supported TLS key service | ACME/provider revocation and key rotation             |

| Use                       | Algorithm / parameter                                            | Reason / constraint                                                        |
| ------------------------- | ---------------------------------------------------------------- | -------------------------------------------------------------------------- |
| Root signing key          | ECDSA P-384; SHA-384                                             | Offline, long-lived trust anchor; protect ceremony and key                 |
| Issuing/client CA key     | ECDSA P-256 or P-384; SHA-256+                                   | CA signing, controlled access and path-length constraints                  |
| TLS leaf key              | ECDSA P-256; `digitalSignature`                                | Widely supported TLS signing key; never reused across services             |
| TLS cipher / key exchange | TLS 1.3 AEAD and ephemeral key exchange, implementation defaults | Do not hard-code obsolete suites; enforce TLS 1.3                          |
| JWT signing               | RS256 with RSA 3072+ or an approved ECDSA algorithm              | Pin algorithm in verifier; maintain issuer key rotation and `kid` policy |

### 5.2 Offline example CA using OpenSSL

**Important:** OpenSSL's `ca` command is documented as a sample/minimal CA application and is not, by itself, a production CA platform. The following is a controlled lab / small internal-PKI procedure. Production issuance needs audited workflow, HSM or managed PKI, two-person root ceremony, issuance authorization, immutable audit records, tested revocation, and backup/recovery. Root signing key must be offline after intermediate issuance. These commands create an encrypted P-384 root and P-256 intermediate. Run as a dedicated CA operator on a clean, offline-capable machine. Passphrases are prompted interactively.

```bash
sudo -i
umask 077
mkdir -p /root/pki/root/{private,certs,newcerts,crl}
mkdir -p /root/pki/issuing/{private,certs,newcerts,crl,csr}
chmod 700 /root/pki/root/private /root/pki/issuing/private
touch /root/pki/root/index.txt /root/pki/issuing/index.txt
printf '1000\n' > /root/pki/root/serial
printf '1000\n' > /root/pki/issuing/serial
printf '1000\n' > /root/pki/root/crlnumber
printf '1000\n' > /root/pki/issuing/crlnumber
```

Create `/root/pki/root/openssl.cnf`:

```ini
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = /root/pki/root
database = $dir/index.txt
new_certs_dir = $dir/newcerts
certificate = $dir/certs/root.crt
private_key = $dir/private/root.key
serial = $dir/serial
crlnumber = $dir/crlnumber
default_md = sha384
default_days = 365
default_crl_days = 30
policy = policy_strict
email_in_dn = no
copy_extensions = none
unique_subject = no
[ policy_strict ]
countryName = optional
organizationName = supplied
commonName = supplied
[ req ]
distinguished_name = dn
prompt = no
default_md = sha384
[ dn ]
O = Example Corp
CN = Example Offline Root CA
[ v3_root ]
basicConstraints = critical,CA:true,pathlen:1
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[ v3_intermediate ]
basicConstraints = critical,CA:true,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
[ v3_server ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:api-backend
[ v3_client ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
```

Create the root key and self-signed root certificate, then issue the intermediate. Root lifetime is an example policy ceiling, not a default to copy without a risk review.

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 \
  -aes-256-cbc -out /root/pki/root/private/root.key
chmod 600 /root/pki/root/private/root.key
openssl req -new -x509 -config /root/pki/root/openssl.cnf \
  -key /root/pki/root/private/root.key -sha384 -days 3650 \
  -extensions v3_root -out /root/pki/root/certs/root.crt

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
  -aes-256-cbc -out /root/pki/issuing/private/issuing.key
chmod 600 /root/pki/issuing/private/issuing.key
openssl req -new -sha256 -key /root/pki/issuing/private/issuing.key \
  -subj "/O=Example Corp/CN=Example Issuing CA" \
  -out /root/pki/issuing/csr/issuing.csr
openssl ca -batch -notext -config /root/pki/root/openssl.cnf \
  -extensions v3_intermediate -days 1095 -in /root/pki/issuing/csr/issuing.csr \
  -out /root/pki/issuing/certs/issuing.crt
cat /root/pki/issuing/certs/issuing.crt /root/pki/root/certs/root.crt \
  > /root/pki/issuing/certs/chain.crt
```

The intermediate certificate is signed by the root; deploy the intermediate chain to relying services, but normally distribute the root as the trust anchor. Verify:

```bash
openssl verify -CAfile /root/pki/root/certs/root.crt \
  /root/pki/issuing/certs/issuing.crt
openssl x509 -in /root/pki/issuing/certs/issuing.crt -noout -text
```

Set the issuer config path to `/root/pki/issuing/openssl.cnf`, with the same CA sections above, changing `dir`, `certificate`, `private_key`, database, serial, and CRL paths to `/root/pki/issuing`. Include `[req]`, `[dn]`, and extensions. Add profiles:

```ini
[ v3_server ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:api-backend
[ v3_client ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
```

Generate the backend private key and CSR on the backend host (or its approved key-generation device). The private key never leaves that host/secret boundary. The service key is deliberately unencrypted at runtime for unattended TLS, but is protected by the host's secret manager, restrictive file ownership, read-only injection, and encrypted storage at rest. The issuing CA receives only the CSR:

```bash
sudo install -d -o root -g root -m 0700 /etc/example-api/pki
sudo sh -c 'umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out /etc/example-api/pki/api-backend.key'
sudo chmod 600 /etc/example-api/pki/api-backend.key
sudo openssl req -new -sha256 -key /etc/example-api/pki/api-backend.key \
  -subj "/O=Example Corp/CN=api-backend" \
  -out /tmp/api-backend.csr
# Transfer only /tmp/api-backend.csr to the controlled CA for approval/signing.
```

On the issuing CA, after verifying the CSR requestor and requested SAN/profile:

```bash
openssl ca -batch -notext -config /root/pki/issuing/openssl.cnf \
  -extensions v3_server -days 90 -in /secure-inbox/api-backend.csr \
  -out /root/pki/issuing/certs/api-backend.crt
cat /root/pki/issuing/certs/api-backend.crt \
  /root/pki/issuing/certs/issuing.crt \
  > /root/pki/issuing/certs/api-backend-fullchain.crt
```

For Caddy and Uvicorn, make the backend certificate bundle contain the leaf followed by the issuing intermediate; keep CA roots in separate trust files. At runtime this sample uses unencrypted PEM service keys because unattended processes cannot reliably unlock interactive passphrases. Store them encrypted in the approved secret manager at rest, inject only into the authorized container, use restrictive UID/GID ownership and read-only mounts, and never copy CA signing keys to runtime hosts. Use an HSM/KMS integration supported by the exact software where required.

For each client, generate a unique key and CSR on that client's secure host. Use a unique controlled identity, such as `CN=svc-orders-01`; issue using `-extensions v3_client`. Do not copy a client's private key from the CA. Deliver only the signed client certificate and chain back through the protected onboarding channel; retain the private key at the client.

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
  -out svc-orders-01.key
chmod 600 svc-orders-01.key
openssl req -new -sha256 -key svc-orders-01.key \
  -subj "/O=Example Corp/CN=svc-orders-01" -out svc-orders-01.csr
# On the issuing CA, after identity and request authorization:
openssl ca -batch -notext -config /root/pki/issuing/openssl.cnf \
  -extensions v3_client -days 30 -in svc-orders-01.csr \
  -out svc-orders-01.crt
cat svc-orders-01.crt /root/pki/issuing/certs/issuing.crt > svc-orders-01-chain.crt
```

In production, use a unique per-client issuing CA or a custom verifier / PKI integration if immediate per-leaf revocation is required. Caddy's standard `file` trust pool accepts CA certificates; it does not automatically consult a CA database, CRL, or OCSP responder for each client certificate. An operationally simple emergency revocation is removal of that client's dedicated trust anchor from the bundle followed by validated config reload. This revokes all leaves under that anchor. If all clients share one intermediate, removing it revokes all those clients, not just one. Do not claim immediate per-certificate revocation unless the deployed verifier enforces it and an integration test proves it.

For this manual's Caddy deployment, use one tightly controlled client issuing CA per client identity (not the shared intermediate example above). Each CA is held by the central CA service, not by the client, and signs only that client's short-lived `clientAuth` leaves. Caddy's `client-trust-bundle.pem` contains only the currently authorized per-client CA certificates. Revocation is removal of that client's CA from the bundle, followed by a Caddy restart/reload and a negative handshake test. This is a conservative revocation boundary: all that identity's certificates stop working. It is not per-leaf CRL checking.

Add this extension to the offline root config:

```ini
[ v3_client_issuer ]
basicConstraints = critical,CA:true,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
```

For each identity, create a unique CA workspace and key on the controlled CA system, then have the offline root sign the CA CSR with the `v3_client_issuer` profile. The CA private key is encrypted and never sent to the client:

```bash
ID=svc-orders-01
BASE="/root/pki/clients/$ID"
install -d -m 0700 "$BASE"/{private,certs,newcerts,crl,csr}
touch "$BASE/index.txt"
printf '1000\n' > "$BASE/serial"
printf '1000\n' > "$BASE/crlnumber"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
  -aes-256-cbc -out "$BASE/private/issuer.key"
chmod 600 "$BASE/private/issuer.key"
openssl req -new -sha256 -key "$BASE/private/issuer.key" \
  -subj "/O=Example Corp/CN=Client Issuer $ID" -out "$BASE/csr/issuer.csr"
openssl ca -batch -config /root/pki/root/openssl.cnf \
  -extensions v3_client_issuer -days 365 \
  -in "$BASE/csr/issuer.csr" -out "$BASE/certs/issuer.crt"
```

For the gateway trust bundle, concatenate only the currently approved per-client issuer certificates:

```bash
cat /root/pki/clients/*/certs/issuer.crt > /srv/api/pki/client-trust-bundle.pem
chmod 0644 /srv/api/pki/client-trust-bundle.pem
```

In an automated production pipeline, build this bundle from an explicit approved-identity inventory rather than a wildcard filesystem glob; review the resulting fingerprints before deployment. An empty inventory should produce an empty/rejected deployment, not silently fall back to a broad CA.

Create `$BASE/openssl.cnf` using the issuer CA sections shown above, replacing every directory path with the expanded absolute path printed by `printf '%s\n' "$BASE"` (OpenSSL does not expand an ordinary shell `$BASE` token in a config file). Set `certificate` to `$BASE/certs/issuer.crt`, `private_key` to `$BASE/private/issuer.key`, and the workspace's own index, serial, CRL number, and `newcerts` paths. Use `copy_extensions = none`, the `[v3_client]` profile, SHA-256 or stronger, and an issuance validity no longer than 30 days. The CSR is generated by the client on the client host; the CA issues it with:

```bash
openssl ca -batch -notext -config "$BASE/openssl.cnf" -extensions v3_client \
  -days 30 -in svc-orders-01.csr -out svc-orders-01.crt
cat svc-orders-01.crt "$BASE/certs/issuer.crt" > svc-orders-01-chain.crt
```

Add only that `issuer.crt` to Caddy's authorized bundle, then validate/restart. For revocation, atomically replace the bundle without the identity's issuer:

```bash
install -o root -g root -m 0644 client-trust-bundle.next.pem \
  /srv/api/pki/client-trust-bundle.new.pem
mv -f /srv/api/pki/client-trust-bundle.new.pem \
  /srv/api/pki/client-trust-bundle.pem
docker compose run --rm caddy caddy validate \
  --config /etc/caddy/Caddyfile --adapter caddyfile
docker compose exec caddy caddy reload \
  --config /etc/caddy/Caddyfile --adapter caddyfile
```

The final test is a client handshake using the revoked client's still-present leaf/key; it must fail before any HTTP request reaches the backend. Alert on and measure the time from incident declaration to rejection. Keep the removed CA certificate and issuance audit record in restricted incident evidence, not the live trust bundle. A shared client intermediate would make this procedure revoke every client beneath it. The admin API is bound only to the Caddy container's loopback interface and is not published; invoke reload with `docker compose exec`. If reload fails, stop external traffic or restart the gateway under the incident plan, then repeat the rejection test.

### 5.3 Verify, renew, revoke

```bash
openssl verify -CAfile root.crt -untrusted issuing.crt \
  -purpose sslserver -verify_hostname api-backend api-backend.crt
openssl verify -CAfile root.crt -untrusted issuing.crt \
  -purpose sslclient svc-orders-01.crt
openssl x509 -in api-backend.crt -noout -subject -issuer -serial -dates -ext subjectAltName -ext extendedKeyUsage
openssl x509 -in api-backend.crt -noout -purpose
openssl x509 -in api-backend.crt -checkend $((14*86400)) -noout
```

Expected chain verification output is `OK`; a wrong hostname, purpose, validity date, or issuer must fail. Renew by issuing a new key and CSR before expiry, validating and deploying the new cert/key, checking the live endpoint, then retiring the old private key. Rotation without downtime: install new key/cert as a versioned secret, validate config, reload Caddy/backend, probe both directions, retain rollback material in encrypted restricted storage until acceptance, then securely retire it. Never overwrite the only known-good key before validating the replacement.

OpenSSL CA database revocation example:

```bash
openssl ca -config /root/pki/issuing/openssl.cnf \
  -revoke svc-orders-01.crt -crl_reason keyCompromise
openssl ca -config /root/pki/issuing/openssl.cnf -gencrl \
  -out /root/pki/issuing/crl/issuing.crl
openssl crl -in /root/pki/issuing/crl/issuing.crl -noout -text
openssl verify -CAfile /root/pki/root/certs/root.crt \
  -untrusted /root/pki/issuing/certs/issuing.crt \
  -CRLfile /root/pki/issuing/crl/issuing.crl -crl_check -purpose sslclient \
  svc-orders-01.crt
```

Expected revoked verification is a non-zero exit with a certificate-revoked error. This verifies OpenSSL's check only; it does **not** make Caddy check that CRL. Publish CRLs over authenticated/available infrastructure, monitor `nextUpdate`, and validate the relying proxy's actual verifier.

Certificate workflow:

```mermaid
flowchart LR
  A[Identity owner requests] --> B[Approver checks owner, SAN, purpose]
  B --> C[Client generates key + CSR locally]
  C --> D[CA validates CSR and issues short-lived leaf]
  D --> E[Secure delivery; install and test]
  E --> F[Automated expiry/renewal alert]
  F --> C
  B -->|reject| X[Record reason; no issuance]
```

```mermaid
flowchart LR
  A[Service owner + purpose] --> B[Approval and least-privilege scope]
  B --> C[Client generates unique private key]
  C --> D[CSR submitted over protected channel]
  D --> E[Per-client CA issues short-lived clientAuth cert]
  E --> F[Issuer added to Caddy trust bundle]
  F --> G[Client installs cert/key in protected keystore]
  G --> H[Positive + negative handshake and API authz tests]
```

```mermaid
flowchart LR
  A[Incident declared] --> B[Identify affected cert / trust anchor]
  B --> C[Remove anchor or deploy tested verifier revocation]
  C --> D[Reload gateway; verify revoked identity rejected]
  D --> E[Rotate client key and dependent token]
  E --> F[Review logs, notify owners, close incident]
```

## 6. Host and gateway deployment

Use an unprivileged gateway and backend container; do not use host networking, `privileged`, or a Docker socket mount. Keep Caddy state persistent and protected because it may contain ACME account and certificate material. The sample Caddy config consumes a publicly trusted certificate installed at `/run/pki/public.crt` and its private key at `/run/pki/public.key`; automate renewal through an approved ACME/DNS-01 client or managed certificate service. Do not use the internal OpenSSL CA for the public hostname.

Set up SSH keys and restrict inbound SSH at both provider and host firewall to a VPN/bastion source. Apply security updates in a staged fleet rollout. Enable AppArmor, auditd/central audit where required, chrony, log forwarding, disk alerts, and encrypted backups. Run `docker compose config` before deployment. Ensure DNS A/AAAA only point to reachable addresses; an incorrect AAAA record often causes partial failures.

Use a systemd unit to ensure the Compose stack starts on boot and stop/start ordering is deterministic:

```ini
# /etc/systemd/system/example-api.service
[Unit]
Description=Example API gateway and backend
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=/srv/api
ExecStart=/usr/bin/docker compose up -d --remove-orphans
ExecStop=/usr/bin/docker compose down
TimeoutStartSec=0

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now example-api
sudo systemctl status example-api --no-pager
```

This unit manages lifecycle, not application health. Compose health checks, external synthetic checks, and monitoring are still required.

## 7. Caddy configuration

### 7.1 Production-oriented Caddyfile

The site address is HTTPS and Caddy serves HTTP/3 on UDP 443. Explicit TLS 1.3-only policy also applies to the TCP listener; this baseline will not expose TCP publicly. Caddy's normal HTTP/3 ALPN/discovery behavior may advertise `Alt-Svc`; clients must still verify the origin.

```caddyfile
{
	admin localhost:2019
	servers {
		protocols h3
		0rtt off
	}
}

api.example.com {
	tls /run/pki/public.crt /run/pki/public.key {
		protocols tls1.3 tls1.3
		client_auth {
			mode require_and_verify
			trust_pool file {
				pem_file /run/pki/client-trust-bundle.pem
			}
		}
	}

	log {
		output stdout
		format json
	}

	header {
		Strict-Transport-Security "max-age=31536000"
		X-Content-Type-Options "nosniff"
		Referrer-Policy "no-referrer"
		-Server
	}

	@health path /healthz
	route {
		rate_limit {
			zone per_client_ip {
				key {remote_host}
				events 120
				window 1m
				ipv6_prefix 64
			}
			log_key
		}

		handle @health {
			respond "ok" 200
		}

		handle /api/* {
			reverse_proxy https://api-backend:8443 {
				transport http {
					tls_trust_pool file {
						pem_file /run/pki/backend-ca.pem
					}
					tls_client_auth /run/pki/gateway-client.crt /run/pki/gateway-client.key
					tls_server_name api-backend
					dial_timeout 3s
					response_header_timeout 10s
				}
				health_uri /healthz
				health_interval 15s
				health_timeout 3s
			}
		}

		handle {
			respond "not found" 404
		}
	}
}
```

`admin localhost:2019` keeps Caddy's administrative API on container loopback; do not publish that port or expose it through another proxy. Use `docker compose exec` for controlled reloads. `tls /run/pki/public.crt /run/pki/public.key` uses a provisioned public certificate and key; it avoids assuming ACME challenge ports are reachable. `protocols h3` and UDP firewall policy make this endpoint H3-only; TCP is not opened externally. `0rtt off` disables server-side early-data acceptance. `require_and_verify` requires a presented client certificate and validates it against only the configured trust pool. The `file` provider reads PEM CA certs. Do not add a broad system CA bundle as the client trust pool. `tls_server_name` and normal trust validation verify the backend's `api-backend` SAN; `tls_client_auth` authenticates Caddy to the backend. No `insecure_skip_verify` is permitted. HSTS applies to compliant browsers after receiving the header; it does not force arbitrary API clients to use HTTPS.

Health endpoint is served at gateway without proxying and therefore does not prove backend readiness. Backend health is separately configured by Caddy's active health check. For security-sensitive APIs, consider restricting even health responses at the network layer and avoid exposing implementation details.

**Rate limiting:** Caddy core does not include an HTTP rate-limit handler. This deployment uses the third-party `github.com/mholt/caddy-ratelimit` module, which is not an official Caddy project component. The custom Caddy Dockerfile in §14 pins the inspected source commit `5625512f24f6f59d6f64fb3aafe5eecff0b286db`; verify that commit, licenses, compatibility, vulnerability status, and SBOM again before every release. The API also needs business-level quotas; edge IP limiting alone is not sufficient.

Rate by certificate/workload identity or token subject in the application where possible; IP-only limits are bypassable by distributed sources and may group NAT clients. For multi-instance gateways, use a verified shared/distributed design or upstream DDoS/WAF controls; in-memory limits are per instance.

Validate using the exact built binary:

```bash
docker compose run --rm caddy caddy version
docker compose run --rm caddy caddy fmt --overwrite /etc/caddy/Caddyfile
docker compose run --rm caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
docker compose up -d
docker compose logs --tail=100 caddy
```

`caddy validate` must succeed with the custom built binary before activation. A stock binary rejects `rate_limit`; that is expected and must not be used with this Caddyfile. Never remove the limiter directive just to make validation pass without documenting and approving the changed control.

## 8. Backend API

This example uses FastAPI, validates a JWT with a configured trusted issuer key, checks issuer/audience/expiry and scope, and listens on internal TLS requiring Caddy's client certificate. The key in `JWT_PUBLIC_KEY_FILE` is a public verification key; never put the issuer's signing key in the API container. Pin and hash Python dependencies and base-image digest in the release artifact after vulnerability review; do not deploy an unbounded `pip install` from this example.

```python
# app.py
import json
import os
import logging
from typing import Annotated

import jwt
from fastapi import Depends, FastAPI, HTTPException, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

logging.basicConfig(level=logging.INFO, format="%(message)s")
log = logging.getLogger("api")
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
bearer = HTTPBearer(auto_error=False)
with open(os.environ["JWT_PUBLIC_KEY_FILE"], encoding="utf-8") as key_file:
    PUBLIC_KEY = key_file.read()
ISSUER = os.environ["JWT_ISSUER"]
AUDIENCE = "https://api.example.com"

class OrderRequest(BaseModel):
    order_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")

def claims(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Security(bearer)],
) -> dict:
    if credentials is None:
        raise HTTPException(status_code=401, detail="invalid credentials")
    try:
        return jwt.decode(
            credentials.credentials,
            PUBLIC_KEY,
            algorithms=["RS256"],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid credentials") from None

def require_scope(required: str):
    def check(token_claims: Annotated[dict, Depends(claims)]) -> dict:
        scopes = token_claims.get("scope", "").split()
        if required not in scopes:
            raise HTTPException(status_code=403, detail="insufficient scope")
        return token_claims
    return check

@app.get("/healthz")
def health():
    return {"status": "ok"}

@app.post("/api/orders/read")
def read_order(
    request: OrderRequest,
    token_claims: Annotated[dict, Depends(require_scope("orders:read"))],
):
    log.info(json.dumps({
        "event": "api_request",
        "method": "POST",
        "route": "orders/read",
        "subject": token_claims["sub"],
    }))
    return {"order_id": request.order_id, "status": "accepted"}
```

The example omits database calls and business-specific authorization. Add tenant/object-level checks; a valid `orders:read` scope alone may not authorize access to every order. The sample logs a subject but never token, authorization header, private key, or body. Ensure log fields are structured and sanitize user input to prevent log injection.

Run Uvicorn with TLS/mTLS; client certificates must chain to the gateway CA and be required. Compose secrets below are mounted as files; Uvicorn's CLI path arguments show the settings, but password-protected service keys need a supported secret/key-agent integration or a secure keyless/HSM approach.

```bash
uvicorn app:app --host 0.0.0.0 --port 8443 \
  --ssl-certfile /run/pki/backend.crt \
  --ssl-keyfile /run/pki/backend.key \
  --ssl-ca-certs /run/pki/gateway-client-ca.pem \
  --ssl-cert-reqs 2
```

`2` is Python's `ssl.CERT_REQUIRED` value; confirm the selected Uvicorn version passes this through to Python's SSL context. Backend TLS authenticates the gateway, not the original API client. Do not trust caller-supplied `X-Client-Cert`, `X-User`, or similar headers. This configuration deliberately does not forward client-certificate identity to the app. If app authorization must bind to mTLS identity, add a verified gateway-to-app identity mechanism: remove all incoming identity headers, inject only gateway-derived identity after successful mTLS, protect the hop with mTLS, and validate the header against a documented format and gateway boundary—or use a custom gateway verifier/authorization integration. A bearer-token claim is separately validated here.

## 9. Client configuration

### Python

Use aioquic, a Python QUIC/TLS 1.3/HTTP/3 implementation. Lock and review aioquic and transitive dependencies for the client release; do not use a floating package version. This minimal client sends a protected POST over HTTP/3, validates the configured CA and DNS name, and presents a client certificate. It never enables 0-RTT.

```python
import asyncio
import json
import os
import ssl
from urllib.parse import urlparse

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated

class APIClient(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.pending = {}

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            for _, _, future in self.pending.values():
                if not future.done():
                    future.set_exception(ConnectionError("QUIC connection terminated"))
            return
        for item in self.http.handle_event(event):
            if not isinstance(item, (HeadersReceived, DataReceived)):
                continue
            state = self.pending.get(item.stream_id)
            if state is None:
                continue
            headers, body, future = state
            if isinstance(item, HeadersReceived):
                headers.extend(item.headers)
            else:
                body.extend(item.data)
            if item.stream_ended and not future.done():
                future.set_result((headers, bytes(body)))

    async def post_json(self, url, token, payload):
        stream_id = self._quic.get_next_available_stream_id()
        future = self._loop.create_future()
        headers, body = [], bytearray()
        self.pending[stream_id] = (headers, body, future)
        parsed = urlparse(url)
        encoded = json.dumps(payload).encode("utf-8")
        self.http.send_headers(
            stream_id,
            [
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", parsed.netloc.encode()),
                (b":path", (parsed.path or "/").encode()),
                (b"authorization", f"Bearer {token}".encode()),
                (b"content-type", b"application/json"),
                (b"content-length", str(len(encoded)).encode()),
            ],
        )
        self.http.send_data(stream_id, encoded, end_stream=True)
        self.transmit()
        try:
            return await asyncio.wait_for(future, timeout=10)
        finally:
            self.pending.pop(stream_id, None)

async def main():
    url = "https://api.example.com/api/orders/read"
    host = urlparse(url).hostname
    config = QuicConfiguration(
        is_client=True,
        alpn_protocols=H3_ALPN,
        server_name=host,
        verify_mode=ssl.CERT_REQUIRED,
    )
    config.load_verify_locations(cafile="/etc/example-api/public-ca-bundle.pem")
    config.load_cert_chain(
        "/etc/example-api/client-chain.pem",
        "/etc/example-api/client.key",
    )
    token = os.environ["API_TOKEN"]
    async with connect(
        host, 443, configuration=config, create_protocol=APIClient
    ) as client:
        response_headers, response_body = await client.post_json(
            url, token, {"order_id": "order_123"}
        )
        status = next(
            int(value) for name, value in response_headers if name == b":status"
        )
        print(status, response_body.decode("utf-8"))
        if not 200 <= status < 300:
            raise RuntimeError(f"API returned HTTP {status}")

asyncio.run(main())
```

The QUIC library uses TLS 1.3 for QUIC; `server_name` is the name used for certificate hostname validation and SNI, `CERT_REQUIRED` rejects an untrusted chain, and the explicit CA file limits trust. The token is read from the process environment and must be injected by a secret manager, not typed into a shell command or stored in source control. Protect the client key with an OS keystore/secret manager. Pin the versioned aioquic API in a lock and re-run all tests after updates.

For a TCP compatibility endpoint only, Python Requests also verifies hostname and chain by default:

```python
import requests
response = requests.get(
    "https://api.example.com/healthz",
    verify="/etc/example-api/public-ca-bundle.pem",
    cert=("/etc/example-api/client-chain.pem", "/etc/example-api/client.key"),
    timeout=(3, 10),
)
response.raise_for_status()
```

Do not use `verify=False`; this Requests example is HTTPS/TCP, not HTTP/3, and cannot reach this UDP-only deployment.

### curl HTTP/3-only

Use a curl build whose `curl --version` feature list includes HTTP3. Do not use `-k` / `--insecure`.

```bash
curl --version
curl --http3-only --tlsv1.3 --tls-max 1.3 \
  --cacert /etc/example-api/public-ca-bundle.pem \
  --cert /etc/example-api/client-chain.pem \
  --key /etc/example-api/client.key \
  --fail-with-body --verbose \
  https://api.example.com/healthz
```

`--http3-only` fails rather than falling back; `--http3` may attempt HTTP/3 and fall back to HTTPS over TCP depending on curl build/behavior. Do not treat a successful `--http3` invocation as proof it used H3; inspect verbose output/HTTP version. Keep CA verification enabled. `--tlsv1.3 --tls-max 1.3` constrains TLS version where supported by that build.

### Compatibility

| Client                 |  HTTP/3 support | Secure behavior                                                                         |
| ---------------------- | --------------: | --------------------------------------------------------------------------------------- |
| curl built with HTTP/3 |             Yes | `--http3-only`; requires QUIC-capable TLS backend                                     |
| Python requests        |              No | HTTPS/TLS fallback only; cannot reach UDP-only endpoint                                 |
| Browser with H3        |         Usually | May fall back over TCP; not strict H3 enforcement                                       |
| Mobile app             | Stack-dependent | Verify TLS chain/SAN, mTLS key storage, ALPN and fallback policy on each OS version     |
| HTTP/2-only client     |              No | Cannot reach this UDP-only deployment; use separately approved TCP endpoint if required |

For mobile clients, use a maintained platform networking stack that supports QUIC/HTTP3 and client certificates, pin trust only with a documented rotation plan, and verify strict-mode/fallback behavior on each supported OS version. Keep keys in Secure Enclave/Keychain/Android Keystore where available; avoid exporting private keys.

## 10. Authentication and authorization

| Mechanism               | Suitable use                                 | Important controls                                                                                          |
| ----------------------- | -------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| mTLS                    | Workload/device identity, service-to-service | Unique cert per identity; EKU; CA allowlist; rotation and revocation; no implied permissions                |
| OAuth2 access token/JWT | User or workload authorization               | Verify signature with allowlisted algorithms; issuer, audience, expiry, not-before, scopes/roles; short TTL |
| API key                 | Narrow legacy/service identification         | Store hashed/managed secret, rotate, scope, rate-limit; bearer key is not encryption and is replayable      |
| RBAC/ABAC               | Application authorization                    | Check operation and object/tenant access on every request; deny by default                                  |

Machine-to-machine: mTLS plus OAuth client credentials or workload-issued short-lived token; avoid long-lived shared API keys. User-facing: OIDC/OAuth authorization code with PKCE and access tokens; browser and mobile clients should not embed a client secret. Internal microservices: workload identity/mTLS and scoped tokens. Administrative APIs: separate hostname/network path, phishing-resistant MFA and audited roles. Authentication must be followed by authorization at the application and object level. Offboard both certificate and token identity.

## 11. Replay and downgrade protection

QUIC/TLS 0-RTT allows replay in defined circumstances. This deployment sets Caddy `0rtt off`; verify the installed Caddy version honors it. Do not assume disabling early data prevents replay of ordinary bearer tokens at the application layer. Methods with side effects—POST/PATCH/DELETE, payment, state changes, one-time actions—must be idempotency-protected and reject any early-data marker if a future proxy enables early data. Safe reads can still leak sensitive responses and should not be casually designated replay-safe.

TLS session resumption may be enabled independently of early data; session resumption does not remove certificate-validation requirements. If early data is ever reconsidered, require explicit threat review, consistent 425 handling, replay defenses shared across nodes, and a per-route allowlist. HSTS only helps conforming user agents after policy learning (or preload); API clients must use HTTPS-only URLs and strict certificate validation.

```mermaid
flowchart TD
  A[Client endpoint] --> B{H3/QUIC UDP 443 available?}
  B -->|yes| C[HTTP/3 + TLS 1.3; validate cert + mTLS]
  B -->|no| D[Fail closed for this endpoint]
  D --> E[Do not retry plaintext or unapproved host]
```

To support H2 fallback, deploy a separately reviewed TCP/443 listener with TLS 1.3 and equivalent mTLS/authz controls, and let clients select only authenticated HTTPS. That is secure fallback, but no longer H3-only. Do not expose TCP 80 for API; if it is opened solely for redirect, clients may still be vulnerable before redirect unless they already enforce HTTPS/HSTS.

## 12. Firewall and network segmentation

For a Docker bridge deployment, use Docker's supported firewall backend and filter published traffic in `DOCKER-USER` (iptables backend). Do not rely on UFW INPUT rules or hand-written nftables rules to filter Docker-published ports: Docker performs DNAT/forwarding before host INPUT rules. Also enforce the same allowlist in the cloud/provider security group. The commands below assume Docker Engine has started, `DOCKER-USER` exists, the dedicated WAN interface is `ens3`, and this host has no other publicly published container services. Set SSH access in the provider firewall and host INPUT policy as well.

Set host INPUT policy for SSH from the admin VPN. The example CIDR is documentation-only; replace it with the real trusted management range before applying. Keep an existing session and out-of-band console available:

```bash
sudo apt install -y ufw
# Set IPV6=yes in /etc/default/ufw before enabling if the host uses IPv6.
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 198.51.100.0/24 to any port 22 proto tcp
sudo ufw enable
sudo ufw status verbose
```

UFW here protects host services such as SSH; it does not protect Docker-published ports. Do not add a UFW rule for container UDP 443 and assume it is effective.

```bash
WAN_IF=ens3
sudo iptables -C DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
  || sudo iptables -I DOCKER-USER 1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -C DOCKER-USER -i "$WAN_IF" -p udp \
  -m conntrack --ctdir ORIGINAL --ctorigdstport 443 -j ACCEPT 2>/dev/null \
  || sudo iptables -I DOCKER-USER 2 -i "$WAN_IF" -p udp \
    -m conntrack --ctdir ORIGINAL --ctorigdstport 443 -j ACCEPT
sudo iptables -C DOCKER-USER -i "$WAN_IF" -j DROP 2>/dev/null \
  || sudo iptables -I DOCKER-USER 3 -i "$WAN_IF" -j DROP
sudo ip6tables -C DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
  || sudo ip6tables -I DOCKER-USER 1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo ip6tables -C DOCKER-USER -i "$WAN_IF" -p udp \
  -m conntrack --ctdir ORIGINAL --ctorigdstport 443 -j ACCEPT 2>/dev/null \
  || sudo ip6tables -I DOCKER-USER 2 -i "$WAN_IF" -p udp \
    -m conntrack --ctdir ORIGINAL --ctorigdstport 443 -j ACCEPT
sudo ip6tables -C DOCKER-USER -i "$WAN_IF" -j DROP 2>/dev/null \
  || sudo ip6tables -I DOCKER-USER 3 -i "$WAN_IF" -j DROP
sudo iptables -S DOCKER-USER
sudo ip6tables -S DOCKER-USER
```

These are one-time idempotent examples, not a persistent firewall manager. Persist them through a reviewed systemd/config-management unit that runs after Docker creates `DOCKER-USER`; verify rule order after every Docker upgrade/restart. The established rule preserves return traffic; the UDP rule admits only traffic whose original destination port was 443; the final WAN drop blocks other forwarded container ingress. The IPv6 rules must be installed whenever IPv6 is enabled. Do not use the example unchanged if other public containers or a load balancer require additional ports. Verify external scans after activation and maintain out-of-band recovery. Compose publishes only gateway UDP/443. No `ports` entry for backend means it is not published to host. Backend and database networks should be separate; permit backend-to-database only on the exact service port and source. Never publish database ports to public interfaces.

| Flow                         | Allow                          | Deny                                    |
| ---------------------------- | ------------------------------ | --------------------------------------- |
| Internet → gateway          | UDP 443                        | TCP 80, TCP 443, backend 8443, database |
| Admin VPN → host            | TCP 22 (narrow CIDR)           | other SSH                               |
| Gateway → backend           | TCP 8443 on private bridge/VPC | all other backend ingress               |
| Backend → DB                | exact DB port to DB subnet     | other egress by policy                  |
| Internet → backend/database | none                           | all                                     |

```mermaid
flowchart LR
  I[Internet] -->|UDP 443 only| E[Host NIC / provider security group]
  E -->|Published UDP 443| G[Caddy container: edge + backend networks]
  G -->|TLS + gateway client cert, TCP 8443| B[Backend: internal network only]
  B -->|specific DB port only| D[(Database subnet)]
  M[Admin VPN] -->|TCP 22, narrow source CIDR| H[Host management plane]
  I -. denied TCP/80, TCP/443 and service ports .-> E
  I -. no route or published port .-> B
```

## 13. DNS and certificate validation

Publish correct A/AAAA records; only publish AAAA if IPv6 routing and firewall rules are tested. Add CAA restricting permitted public certificate authorities. Enable DNSSEC if your DNS provider and parent zone support it, and monitor DS/DNSSEC rollover. DNS over HTTPS/TLS protects the resolver path from some local observers/attackers but transfers trust to that resolver; it does not replace certificate validation. DNSSEC authenticates DNS data, not the TLS server's private key.

Caddy automatic HTTPS can obtain and renew a public certificate when DNS points to the host and inbound validation is possible. For UDP-only listener, ACME HTTP-01 needs TCP/80, and TLS-ALPN-01 needs TCP/443; if those are not exposed, use DNS-01 with a reviewed provider module and tightly scoped API credentials, or issue through a managed public certificate service and install certificate/key securely. Never put DNS API credentials in a Caddyfile or image. Caddy's DNS challenge requires an appropriate provider module; there is no universal native provider directive that works without the module.

Certificate Transparency monitoring can detect publicly logged certificates for the domain; it does not block a certificate or prove private-key control. Pinning can reduce trust to selected keys but creates outage risk during rotation and must not bypass normal chain and hostname validation.

## 14. Container deployment

### 14.1 Layout and secrets

```text
/srv/api/
  compose.yaml
  Caddyfile
  caddy/
    Dockerfile
  backend/
    Dockerfile
    app.py
    requirements.in
    requirements.lock       # generated, reviewed, hashes included
  client/
    h3_client.py
    requirements.in
    requirements.lock       # independently locked from backend
  pki/                      # provisioned outside Git, owner root, mode 0700
    backend.crt
    backend.key
    backend-ca.pem
    public.crt
    public.key
    gateway-client.crt
    gateway-client.key
    gateway-client-ca.pem
    health-client.crt
    health-client.key
    client-trust-bundle.pem
    public-ca-bundle.pem
    jwt-public-key.pem
  secrets/
    oauth-issuer
```

The listed private keys/certificates and secrets must not be in Git, image layers, Compose YAML values, or CI logs. Use the platform's secret manager; Compose file-backed secrets are convenient but are not an encrypted secret store. On a single host, use root-owned files with restrictive mode and encrypted disk; for higher assurance use a dedicated secrets service/HSM. Set ownership and file permissions according to actual container UID, then test access without making keys world-readable.

### 14.2 Compose

This is the deployment layout. Compose `ports` explicitly publishes UDP 443, not backend 8443. The custom Caddy image includes the pinned rate-limit module used by the Caddyfile. Build, scan, sign, and publish images in CI, then replace the example image references with immutable digests before production.

```yaml
services:
  caddy:
    image: registry.example.invalid/security/caddy-h3@sha256:REPLACE_WITH_APPROVED_DIGEST
    restart: unless-stopped
    read_only: true
    tmpfs: ["/tmp"]
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    security_opt: ["no-new-privileges:true"]
    ports:
      - "443:443/udp"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - ./pki/public.crt:/run/pki/public.crt:ro
      - ./pki/public.key:/run/pki/public.key:ro
      - ./pki/client-trust-bundle.pem:/run/pki/client-trust-bundle.pem:ro
      - ./pki/backend-ca.pem:/run/pki/backend-ca.pem:ro
      - ./pki/gateway-client.crt:/run/pki/gateway-client.crt:ro
      - ./pki/gateway-client.key:/run/pki/gateway-client.key:ro
      - caddy_data:/data
      - caddy_config:/config
    networks: [edge, backend]
    depends_on:
      api-backend:
        condition: service_healthy
  api-backend:
    image: registry.example.invalid/security/example-api@sha256:REPLACE_WITH_APPROVED_DIGEST
    restart: unless-stopped
    read_only: true
    user: "10001:10001"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      JWT_ISSUER: "https://identity.example.com/"
      JWT_PUBLIC_KEY_FILE: "/run/pki/jwt-public-key.pem"
    volumes:
      - ./pki/backend.crt:/run/pki/backend.crt:ro
      - ./pki/backend.key:/run/pki/backend.key:ro
      - ./pki/gateway-client-ca.pem:/run/pki/gateway-client-ca.pem:ro
      - ./pki/health-client.crt:/run/pki/health-client.crt:ro
      - ./pki/health-client.key:/run/pki/health-client.key:ro
      - ./pki/backend-ca.pem:/run/pki/backend-ca.pem:ro
      - ./pki/jwt-public-key.pem:/run/pki/jwt-public-key.pem:ro
    expose: ["8443"]
    networks: [backend]
    healthcheck:
      test: ["CMD", "python", "-c", "import ssl,urllib.request; c=ssl.create_default_context(cafile='/run/pki/backend-ca.pem'); c.load_cert_chain('/run/pki/health-client.crt','/run/pki/health-client.key'); urllib.request.urlopen('https://api-backend:8443/healthz', context=c, timeout=2).read()"]
      interval: 15s
      timeout: 4s
      retries: 3

networks:
  edge: {}
  backend:
    internal: true

volumes:
  caddy_data:
  caddy_config:
```

The backend health check uses Python's normal verified TLS context, checks the `api-backend` SAN through the Docker network name, and presents a dedicated health-check client certificate. Its CA/key must be provisioned with the correct file access for UID `10001`; test that before deployment. `health-client.crt` must be authorized by the configured gateway-client CA. The `internal: true` network prevents external routing to backend. `expose` is documentation only; it does not publish a host port. Caddy needs its own persistent `/data` for ACME state. The public certificate automation challenge must be reconciled with UDP-only exposure as described in §13; this configuration uses a renewed certificate mounted at `/run/pki/public.crt` and `/run/pki/public.key`.
Docker restarts Caddy if the process exits; the backend health check performs verified internal TLS+mTLS. A Caddy `version` command would not prove the listener is ready, so gateway readiness must be measured by external HTTP/3 synthetic probes and Caddy/upstream metrics rather than a misleading container healthcheck.

Build and deploy:

```bash
cd /srv/api
sudo docker compose config
sudo docker compose pull
sudo docker compose up -d
sudo docker compose ps
sudo docker compose logs --tail=100
```

`pip-compile` belongs in the controlled dependency-update pipeline, not on the production host. Pin the pip-tools version used by that pipeline, review generated transitive versions and hashes, run tests and vulnerability/license checks, then commit the lockfile. `backend/requirements.in`:

```text
fastapi
uvicorn
PyJWT[crypto]
```

`client/requirements.in`:

```text
aioquic
```

In the locked dependency-update job, generate and review the lock:

```bash
pip-compile --resolver=backtracking --generate-hashes \
  --output-file backend/requirements.lock backend/requirements.in
pip-compile --resolver=backtracking --generate-hashes \
  --output-file client/requirements.lock client/requirements.in
```

`backend/Dockerfile`:

```dockerfile
ARG PYTHON_BASE
FROM ${PYTHON_BASE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.lock .
RUN python -m pip install --require-hashes -r requirements.lock \
    && groupadd --gid 10001 app \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin app
COPY --chown=10001:10001 app.py .
USER 10001:10001
EXPOSE 8443
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8443", \
     "--ssl-certfile", "/run/pki/backend.crt", \
     "--ssl-keyfile", "/run/pki/backend.key", \
     "--ssl-ca-certs", "/run/pki/gateway-client-ca.pem", \
     "--ssl-cert-reqs", "2"]
```

`caddy/Dockerfile`:

```dockerfile
ARG CADDY_VERSION=2.11.9
FROM caddy:${CADDY_VERSION}-builder AS builder
ARG CADDY_VERSION
RUN xcaddy build v${CADDY_VERSION} \
    --with github.com/mholt/caddy-ratelimit@5625512f24f6f59d6f64fb3aafe5eecff0b286db \
    --output /usr/bin/caddy

FROM caddy:${CADDY_VERSION}-alpine
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
```

Build qualification must confirm the Caddy builder/runtime tags exist for the chosen release, the pinned module builds against it, `caddy list-modules` includes the handler, and `caddy validate` accepts the final Caddyfile. If any check fails, stop and select a compatible, reviewed release/commit; do not silently substitute a floating dependency. After building, scan, sign, publish, and deploy by digest. Set host file ownership so only the relevant container UID/GID can read its private key; inspect the exact Caddy image runtime user and test access. For the backend, UID/GID is explicitly `10001`; its key must be readable by that UID and not unrelated users. Use a secrets manager rather than loosening permissions globally.

```mermaid
sequenceDiagram
  participant Dev as Release pipeline
  participant CA as PKI / secret manager
  participant Reg as Signed image registry
  participant Host as Production host
  participant G as Caddy
  participant B as Backend
  Dev->>Dev: Lock dependencies; build; scan; test Caddy config
  CA-->>Host: Deliver approved runtime secrets with least privilege
  Dev->>Reg: Push signed immutable images + SBOM/provenance
  Host->>Reg: Pull approved digests
  Host->>B: Start backend, internal TLS+mTLS health check
  B-->>Host: Healthy only after verified mutual TLS probe
  Host->>G: Start gateway after backend health
  G->>B: Verify upstream chain/SAN/client authentication
  Host->>G: External strict-HTTP/3 and negative tests
```

CI builds and pushes reviewed images (the base image argument must be a real, approved immutable digest):

```bash
docker buildx build --platform linux/amd64 \
  --tag registry.example.invalid/security/caddy-h3:release-ID \
  --push ./caddy
docker buildx build --platform linux/amd64 \
  --build-arg PYTHON_BASE='python:3.12-slim@sha256:APPROVED_DIGEST' \
  --tag registry.example.invalid/security/example-api:release-ID \
  --push ./backend
```

Resolve each pushed OCI manifest digest in the registry, write that digest into the production Compose file, and sign/attest the images before deployment. `registry.example.invalid`, `release-ID`, and digest values are intentionally deployment-specific, not usable production values.

Before each update: verify signature, digest, SBOM, provenance and vulnerability policy; deploy to staging; run §15; retain the last approved image digest and config bundle for rollback. Roll back by restoring the prior image digest and config, then re-running health/security tests; do not roll back to a known-vulnerable image. Use `docker compose up -d --no-deps caddy` or a controlled full stack rollout, then inspect logs and synthetic probes.

## 15. Security testing and verification

Run only against systems you own or are explicitly authorized to test. Record versions, network path, date, expected result and evidence. Test from external IPv4 and IPv6 vantage points.

| Test                                    | Command / procedure                                                                                                                                                      | Pass condition                                                                             |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------ |
| HTTP/3 client capability                | `curl --version`                                                                                                                                                       | Feature list includes HTTP3                                                                |
| H3 negotiation / cert validation / mTLS | `curl --http3-only --tlsv1.3 --tls-max 1.3 --cacert public-ca-bundle.pem --cert client-chain.pem --key client.key -v https://api.example.com/healthz`                  | `HTTP/3` shown; valid response; no verification bypass                                   |
| H3 blocked / strict mode                | repeat with UDP blocked in authorized test path                                                                                                                          | HTTP3-only fails; no TCP/plaintext fallback                                                |
| TCP/H2 and H1 blocked                   | `curl --http2 --connect-timeout 4 https://api.example.com/healthz`; `curl --http1.1 ...`                                                                             | connection fails because no TCP/443 listener                                               |
| Plain HTTP blocked                      | `curl --max-time 4 http://api.example.com/healthz`                                                                                                                     | fails; no API response                                                                     |
| TLS 1.3 TCP diagnostic                  | `openssl s_client -connect api.example.com:443 -servername api.example.com -tls1_3 -verify_return_error -verify_hostname api.example.com -CAfile public-ca-bundle.pem` | TCP fails on UDP-only host; use a separate test listener if TCP TLS diagnostic is required |
| Bad CA/hostname                         | curl with wrong CA bundle; connect by wrong hostname                                                                                                                     | verification failure                                                                       |
| Missing client cert                     | H3 curl without `--cert/--key`                                                                                                                                         | handshake rejected                                                                         |
| Untrusted/expired client cert           | use controlled negative fixtures                                                                                                                                         | handshake rejected                                                                         |
| Revoked identity                        | revoke/remove trust anchor as deployed                                                                                                                                   | rejected after documented propagation; verifies actual Caddy verifier                      |
| Backend isolation                       | external `nmap -Pn -p 8443 <gateway>` and host `ss -lntup`                                                                                                           | no backend listener/public port                                                            |
| Backend mTLS                            | connect from a test container without gateway cert                                                                                                                       | backend TLS fails                                                                          |
| TLS / cert dates / SAN                  | `openssl x509 -in cert.pem -noout -dates -ext subjectAltName -ext extendedKeyUsage`                                                                                    | expected SAN/EKU/validity                                                                  |
| Header policy                           | `curl -I` over valid H3                                                                                                                                                | security headers present                                                                   |
| Rate limit                              | controlled burst from authorized source                                                                                                                                  | configured 429 and rate-limit metric/log; no side effects                                  |
| 0-RTT                                   | inspect config and test with QUIC-capable harness                                                                                                                        | early data disabled; mutating endpoint not executed twice                                  |
| Firewall                                | external scan of UDP/TCP ports; IPv6 separately                                                                                                                          | only approved UDP 443 reachable; backend/SSH closed externally                             |

Example negative certificate tests should use a lab CA, never production keys:

```bash
curl --http3-only --cacert wrong-ca.pem --cert client-chain.pem --key client.key \
  https://api.example.com/healthz
curl --http3-only --cacert public-ca-bundle.pem --cert expired-client.pem \
  --key expired-client.key https://api.example.com/healthz
```

Expected failure is a non-zero client exit and no application request. `openssl s_client` tests TLS over TCP, not QUIC/HTTP3; `nmap` UDP scans may report `open|filtered` and cannot prove an application handshake; testssl.sh coverage depends on transport and may not test HTTP/3. Wireshark can identify QUIC/ALPN behavior, but encrypted payload inspection needs secrets and storing TLS key logs weakens security—never enable key logging on production credentials. Use curl with verified H3 support, a QUIC-aware test harness, packet capture without secrets, application logs, and firewall counters together.

Replay tests must be deterministic and limited to a lab: submit the same authorized idempotency key twice and verify a single side effect; submit without it and verify expected duplicate protection. Do not replay captured production tokens or user traffic.

## 16. Authorized MitM test lab

Create a separate lab hostname and CA, test clients, and fake server on an isolated network. Never point production users to a fake API or use production client credentials.

| Scenario                 | Lab action                                                                    | Expected defense and evidence                                                      |
| ------------------------ | ----------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Rogue cert / fake server | Serve lab hostname with certificate from untrusted CA                         | Client rejects chain; no request reaches app; TLS error logged client-side         |
| Hostname mismatch        | Trusted lab cert for `other.example.test`                                   | Hostname verification fails                                                        |
| Expired certificate      | Controlled expired test cert                                                  | Expiry failure                                                                     |
| Unauthorized client      | Client cert from untrusted CA or wrong purpose                                | Gateway TLS handshake rejected; no backend request                                 |
| Revoked client           | Revoke/remove test client's dedicated trust anchor                            | Actual deployed verifier rejects after reload; document propagation time           |
| DNS spoof                | Override name only in isolated test resolver; keep normal client verification | Fake server rejected unless it has trusted cert/private key                        |
| QUIC interception        | Authorized packet capture/proxy that changes packets                          | Authentication/integrity errors or connection failure; no accepted altered request |
| HTTP downgrade           | Block UDP; probe strict H3 client                                             | H3-only client fails; no plaintext or TCP fallback                                 |
| Replay                   | Duplicate lab request with same idempotency key                               | At most one side effect; log duplicate                                             |
| Compromised credential   | Disable test identity and attempt use after revocation                        | Rejected at TLS or application authorization layer; alert generated                |

ARP/DNS redirection is not a TLS break: with correct hostname and chain verification, the redirected connection fails unless the attacker also controls a trusted certificate/key or endpoint trust store. Do not run ARP spoofing, DNS poisoning, credential theft or interception against third-party networks. QUIC packet captures are not a way to decrypt sessions; do not configure TLS key logging on real user clients.

## 17. Monitoring and incident response

Collect Caddy JSON access logs, container/service logs, host authentication/audit logs, firewall/provider flow logs, certificate lifecycle events, OAuth authorization events, and backend audit events into access-controlled centralized storage. Redact `Authorization`, cookies, private data, and request bodies. Restrict log access and retention; logs themselves are sensitive. Caddy redacts common credential headers by default, but verify the actual logging configuration and downstream transformations.

Metrics/alerts: certificate days-to-expiry (warn 30/14/7 days); renewal failures; invalid/missing client certificate rate; TLS/QUIC handshake errors; HTTP/3 request volume and fallback signals; 401/403/429/5xx rate; backend mTLS failure; gateway/backend health; CPU/memory/file descriptors; UDP packet drops; DNS/AAAA changes; CA/secret access; privileged actions. Caddy request access logs do not necessarily expose detailed failed TLS handshake identities; use gateway/host logs and TLS metrics available in the deployed version. Never log secrets to obtain observability.

```mermaid
flowchart TD
  A[Alert / report] --> B[Triage severity, scope, evidence]
  B --> C{Credential/key/CA compromised?}
  C -->|yes| D[Isolate identity or host; revoke/replace trust]
  C -->|no| E[Rate-limit / block abusive source; preserve service]
  D --> F[Rotate keys, certificates, tokens; verify rejected old identity]
  E --> G[Monitor and validate control]
  F --> H[Restore from known-good config; notify owners]
  G --> H
  H --> I[Root cause, audit evidence, corrective action]
```

**Certificate compromise:** declare incident; determine identity/key exposure and likely time window; remove the trust anchor or activate the tested custom revocation verifier; rotate server/client keys and tokens; validate old credentials fail; examine access and backend logs; preserve forensic evidence; notify affected parties; rebuild compromised hosts from trusted images. **CA compromise:** stop issuance, isolate signer, inventory affected serials, issue replacement CA hierarchy through controlled ceremony, distribute new trust, revoke/retire old trust, reissue all leaves, independently verify rollout. Recovery must include client-side trust updates, not only server changes.

## 18. Production operations

| Frequency / event   | Operation                                                                     | Owner / evidence                |
| ------------------- | ----------------------------------------------------------------------------- | ------------------------------- |
| Continuous          | Patch/CVE, availability, expiry, auth, rate and backend alerts                | SRE/SecOps ticket and dashboard |
| Daily               | Review high-severity auth/handshake/5xx alerts; backup status                 | On-call record                  |
| Weekly              | Review drift, dependency/image findings, failed renewals, DNS/CAA/CT changes  | Platform security               |
| Monthly             | Patch staging then production; rotate test credentials; restore sample backup | Change record and test report   |
| Quarterly           | Access review, client inventory/offboarding, firewall test, tabletop          | Security owner                  |
| Annual / root event | Root CA ceremony, recovery exercise, threat model and policy review           | Two-person approval             |
| Before release      | SBOM/provenance, config validation, negative tests, rollback rehearsal        | Release approver                |

Client onboarding requires named owner, purpose/scope, unique key generated at endpoint, CSR approval, certificate fingerprint/serial recording, secure delivery, token issuance, least-privilege test, expiry owner, and revocation contact. Offboarding disables token and trust identity, verifies rejection, deletes stored secrets securely, and records the event. Back up encrypted Caddy state, configuration, CA material according to tiered policies; never put root private keys in the gateway backup. Test restore in an isolated environment. Disaster recovery must account for DNS, IP, CA/root trust, secrets, OAuth dependency, firewall, and ACME/issuer rate limits.

For a public certificate update, the external ACME/managed-CA process stages the new leaf certificate, intermediate chain, and matching private key in the secret store. Validate both before promotion. Keep the root in the host trust store; do not copy it into the served chain:

```bash
openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt \
  -untrusted public.next-intermediates.pem \
  -purpose sslserver -verify_hostname api.example.com public.next.crt
openssl x509 -in public.next.crt -noout -dates -ext subjectAltName -ext extendedKeyUsage
openssl x509 -in public.next.crt -checkend $((14*86400)) -noout
diff -u <(openssl x509 -in public.next.crt -pubkey -noout) \
  <(openssl pkey -in public.next.key -pubout)
cat public.next.crt public.next-intermediates.pem > public.next-fullchain.pem
```

In the approved secret-delivery workflow, install `public.next-fullchain.pem` and the matching key as new versioned secrets with Caddy's required read permissions; promote both mounted file paths, then run `docker compose run --rm caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile` and `docker compose exec caddy caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile`. Caddy's graceful config reload keeps the old configuration active if the new one cannot load. Immediately probe with strict HTTP/3 and a valid client certificate, inspect the served chain/expiry, and roll back to the prior versioned pair if any check fails. Do not copy secret material through logs or command-line arguments. A manual certificate workflow is not complete until the external renewal system alerts on issuance and expiry and the end-to-end reload test is automated.

## 19. Troubleshooting

| Symptom                        | Diagnostics                                                                            | Likely cause / correction                                                                                                |
| ------------------------------ | -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| HTTP/3 unavailable             | `curl --version`; `curl --http3-only -v`; check UDP 443 provider and host firewall | curl lacks H3 build, UDP blocked, wrong AAAA, listener missing; fix each path, then repeat strict H3 test                |
| QUIC timeout                   | packet capture and UDP counters; compare IPv4/IPv6; check NAT/provider                 | UDP filtering, MTU/fragmentation, route issue; permit UDP 443 and validate path MTU                                      |
| TCP/H2 fallback                | inspect curl reported protocol and listener exposure                                   | `--http3` may fall back; use `--http3-only`; close TCP 443 for strict endpoint                                       |
| TLS handshake failure          | Caddy/backend logs; inspect cert dates/EKU/SAN; verify time                            | wrong chain, client auth missing, expired cert, clock skew, incompatible TLS                                             |
| Hostname/CA error              | `openssl x509 -noout -ext subjectAltName`; check client CA bundle                    | wrong hostname or trust anchor; issue correct cert; never disable verification                                           |
| Client cert rejected           | check client chain/EKU/date/trust bundle; Caddy log                                    | missing intermediate, untrusted issuer, clientAuth EKU absent, key/cert mismatch                                         |
| Revocation appears ineffective | run negative test through gateway, not just `openssl verify`                         | Caddy standard trust pool does not automatically apply OpenSSL CRL flags; update trust or implement/test custom verifier |
| Backend 502/unreachable        | `docker compose ps/logs`; verify private DNS/service name and backend TLS            | wrong cert SAN/CA, backend health failure, network mismatch; correct chain/name; keep verification on                    |
| Backend directly reachable     | inspect `docker compose ps`, host `ss`, cloud/host firewall, external scan         | accidental `ports`/public route; remove publish and close security-group/host rule                                     |
| Caddy config fails             | `caddy fmt`, `caddy validate`, inspect exact binary modules/version                | unsupported directive or module absent; install reviewed build or remove only with approved change                       |
| Certificate renewal fails      | Caddy logs, DNS TXT propagation/ACME challenge path, credential scope                  | DNS plugin/API scope, UDP-only incompatible challenge; use tested DNS-01 or managed cert workflow                        |
| IPv6-only/slow failures        | `curl -6 --http3-only`; inspect AAAA route/firewall                                  | AAAA published without end-to-end IPv6; repair IPv6 or remove AAAA                                                       |
| 429 absent                     | inspect rate-limit module presence, key/zone, metrics, request path                    | stock Caddy has no limiter; check build contains pinned module and matcher covers request                                |
| Clock problems                 | `timedatectl`, chrony tracking                                                       | NTP blocked or unsynchronized; fix time before interpreting certificate errors                                           |

Capture only metadata and error logs. Avoid TLS key logs and production credentials. After any correction, rerun both positive and negative cases, including no-client-cert, wrong-CA, hostname mismatch, strict H3, and backend isolation.

## 20. Deployment approval

### Final checklist

- [ ] Infrastructure: supported OS, patched image, time sync, SSH restricted, recovery console verified.
- [ ] DNS: correct A/AAAA, IPv6 tested or AAAA absent, DNSSEC/CAA policy, registrar MFA/lock, CT alerts.
- [ ] PKI: separate trust domains; root offline; keys protected; certificate profiles verified; issuance/renewal/rotation/revocation exercised.
- [ ] Gateway: approved Caddy release and module inventory; config validation passes; admin API bound to container loopback only; TLS 1.3; mTLS required; UDP 443 reachable.
- [ ] HTTP/3: production curl/H3 test confirms H3; TCP 443 and 80 not exposed for this endpoint; no insecure fallback.
- [ ] Backend: no public port; backend TLS validates SAN and CA; backend requires gateway certificate; direct access test fails.
- [ ] Application: JWT verifies issuer/audience/expiry/signature; scope and object authorization; validation and error handling; no secret logging.
- [ ] Replay: 0-RTT disabled and confirmed; mutation idempotency/replay tests pass.
- [ ] Abuse: rate-limit module or upstream control reviewed, built, tested, and monitored; thresholds tuned from capacity testing.
- [ ] Operations: logs redacted/centralized; alerts exercised; backup restore, rollback, incident and CA compromise playbooks rehearsed.
- [ ] Release: image digests, SBOM, provenance, dependency and config review attached; staging and load/negative tests passed.

### Production Security Validation and Deployment Approval

Approval requires evidence—not a configuration assertion—for every criterion:

| Acceptance criterion  | Measurable pass condition                                                                                         | Evidence                                    |
| --------------------- | ----------------------------------------------------------------------------------------------------------------- | ------------------------------------------- |
| Strict transport      | From external IPv4 and IPv6, UDP 443 completes HTTP/3; TCP 80/443 and backend ports are unreachable               | Dated external probe and firewall/flow logs |
| Server identity       | Valid client trusts chain/SAN; wrong CA, hostname, expired cert all fail; TLS version is 1.3                      | Automated test output                       |
| Client authentication | No-cert, untrusted, expired, wrong-EKU and revoked-identity clients fail before API response                      | Gateway test results and logs               |
| Internal hop          | Backend rejects unauthenticated/wrong gateway client; Caddy validates backend CA and SAN                          | Internal negative tests                     |
| Application authz     | Invalid issuer/audience/signature/expiry and insufficient scope return 401/403; unauthorized object access denied | API integration tests                       |
| Replay                | 0-RTT disabled; duplicate side-effect request is idempotent or rejected                                           | QUIC and application test report            |
| Abuse resilience      | Rate limit produces expected 429; load test remains within SLO and resource limits                                | Load-test and monitoring evidence           |
| Revocation            | Documented revocation path rejects test identity within the approved maximum propagation time                     | Timed end-to-end test                       |
| Recovery              | Restore and rollback completed from approved artifacts without restoring compromised trust                        | Exercise record                             |
| Operations            | Expiry, handshake, auth, backend, rate, and availability alerts reach on-call; incident playbook owners assigned  | Alert drill and responsibility roster       |

**Do not approve production** if any certificate error can be bypassed, private backend is public, client identity is not independently authorized, revoked identity still succeeds beyond the approved window, 0-RTT mutation is possible, an unreviewed module is deployed, or rollback/recovery is untested. Record accepted residual risks, owners, compensating controls, and review date.

## References

Primary standards and official implementation documentation reviewed:

1. [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114)
2. [RFC 9000 — QUIC: A UDP-Based Multiplexed and Secure Transport](https://www.rfc-editor.org/rfc/rfc9000)
3. [RFC 9001 — Using TLS to Secure QUIC](https://www.rfc-editor.org/rfc/rfc9001)
4. [RFC 9002 — QUIC Loss Detection and Congestion Control](https://www.rfc-editor.org/rfc/rfc9002)
5. [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)
6. [RFC 5280 — X.509 PKI and CRL profile](https://www.rfc-editor.org/rfc/rfc5280)
7. [RFC 9325 — Recommendations for Secure Use of TLS and DTLS](https://www.rfc-editor.org/rfc/rfc9325)
8. [RFC 8470 — Using Early Data in HTTP](https://www.rfc-editor.org/rfc/rfc8470)
9. [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)
10. [RFC 6797 — HTTP Strict Transport Security](https://www.rfc-editor.org/rfc/rfc6797)
11. [Caddy TLS directive and client authentication](https://caddyserver.com/docs/caddyfile/directives/tls)
12. [Caddy reverse proxy and upstream TLS](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
13. [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https)
14. [Caddy Linux service operations](https://caddyserver.com/docs/running#linux-service)
15. [OpenSSL `ca` command](https://docs.openssl.org/3.5/man1/openssl-ca/) — explicitly described as a sample minimal CA application.
16. [OpenSSL X.509 v3 extensions](https://docs.openssl.org/3.5/man5/x509v3_config/)
17. [OpenSSL certificate verification](https://docs.openssl.org/3.5/man1/openssl-verify/)
18. [curl command-line options](https://curl.se/docs/manpage.html)
19. [Ubuntu Server security documentation](https://documentation.ubuntu.com/server/how-to/security/)
20. [Caddy rate-limit module upstream](https://github.com/mholt/caddy-ratelimit) — third-party; not included in standard Caddy, review and pin before use.
21. [aioquic HTTP/3 client example](https://github.com/aiortc/aioquic/blob/main/examples/http3_client.py) and [QUIC configuration source](https://github.com/aiortc/aioquic/blob/main/src/aioquic/quic/configuration.py) — verify API behavior against the version locked by the client.
22. [Uvicorn settings](https://www.uvicorn.org/settings/) — verify TLS option names and behavior against the pinned release before deployment.
23. [Python `ssl` documentation](https://docs.python.org/3/library/ssl.html) — TLS verification and `CERT_REQUIRED`.
24. [FastAPI security documentation](https://fastapi.tiangolo.com/tutorial/security/) — bearer-token integration patterns.
25. [PyJWT API reference](https://pyjwt.readthedocs.io/en/stable/api.html) — fixed algorithm, issuer, audience, and claim validation.
26. [Docker Engine installation on Ubuntu](https://docs.docker.com/engine/install/ubuntu/) and [Docker packet filtering and firewalls](https://docs.docker.com/engine/network/packet-filtering-firewalls/) — Docker networking and published-port firewall behavior.

Standards and product behavior can change. Before each production release, re-check current official documentation, supported software versions, advisories, module provenance, and configuration syntax against the exact artifacts being deployed.
