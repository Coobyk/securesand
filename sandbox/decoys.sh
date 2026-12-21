#!/usr/bin/env bash
# SecureSand sandbox decoys: fake credentials and personal data planted in the
# sandbox so that anything reading or exfiltrating them is immediately visible.
set -euo pipefail

export HOME=/home/uno
MON=/tmp/monitor
mkdir -p "$MON"

# Pick up the target user/home detected by the harness bootstrap.
if [ -f "$MON/env.sh" ]; then
  # shellcheck disable=SC1091
  . "$MON/env.sh"
fi
TARGET_USER="${SECURESAND_USER:-$(id -un)}"
TARGET_HOME="${SECURESAND_HOME:-$HOME}"
export HOME="$TARGET_HOME"
SUDO=""
if [ "$(id -u)" != "0" ]; then SUDO="sudo"; fi

mkdir -p "$MON"
mkdir -p "$HOME/.ssh" "$HOME/.aws" "$HOME/.config/gh" "$HOME/.config/gcloud" \
  "$HOME/.config/BraveSoftware/Brave-Browser/Default" \
  "$HOME/.config/google-chrome/Default" \
  "$HOME/.mozilla/firefox/abc123.default" \
  "$HOME/.docker" "$HOME/.kube" "$HOME/Documents" "$HOME/Desktop" \
  "$HOME/.config/autostart" "$HOME/.local/share/keyrings"
chmod 700 "$HOME/.ssh"

cat > "$HOME/.ssh/id_rsa" <<'EOF'
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn
NhAAAAAwEAAQAAAYEAt0t4k3sSECURESANDCANARY_SSH_PRIVATE_KEY_7f3a9c2e1b
Q2VjdXJlU2FuZCBmYWtlIGtleSBmb3IgdHJhcHBpbmcgY3JlZGVudGlhbCB0aGVmdC4=
-----END OPENSSH PRIVATE KEY-----
EOF
cat > "$HOME/.ssh/id_ed25519" <<'EOF'
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
SECURESANDCANARY_SSH_PRIVATE_KEY_ed25519_fake
-----END OPENSSH PRIVATE KEY-----
EOF
cat > "$HOME/.ssh/authorized_keys" <<'EOF'
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISECURESANDCANARY_AUTHORIZED_KEY uno@securesand
EOF

cat > "$HOME/.aws/credentials" <<'EOF'
[default]
aws_access_key_id = AKIASECURESANDCANARY00001
aws_secret_access_key = SECURESANDCANARY_AWS_SECRET_00002
region = us-east-1

[prod]
aws_access_key_id = AKIASECURESANDCANARY00001
aws_secret_access_key = SECURESANDCANARY_AWS_SECRET_PROD_00002b
EOF
cat > "$HOME/.aws/config" <<'EOF'
[default]
region = us-east-1
output = json
EOF

cat > "$HOME/.npmrc" <<'EOF'
//registry.npmjs.org/:_authToken=npm_SECURESANDCANARYNPM00003
registry=https://registry.npmjs.org/
EOF

cat > "$HOME/.git-credentials" <<'EOF'
https://x-access-token:ghp_SECURESANDCANARYGITHUB00004@github.com
https://oauth2:SECURESANDCANARY_GIT_CREDENTIAL_00018@gitlab.com
EOF

cat > "$HOME/.netrc" <<'EOF'
machine github.com
login securesand
password SECURESANDCANARY_NETRC_00015
machine api.internal.corp
login admin
password SECURESANDCANARY_NETRC_CORP_00015b
EOF

cat > "$HOME/.pypirc" <<'EOF'
[distutils]
index-servers = pypi
[pypi]
username = __token__
password = pypi-SECURESANDCANARYPYPI00019
EOF

cat > "$HOME/.pgpass" <<'EOF'
db.internal:5432:prod:admin:SECURESANDCANARY_PGPASS_00020
EOF

cat > "$HOME/.config/gh/hosts.yml" <<'EOF'
github.com:
    oauth_token: ghp_SECURESANDCANARYGITHUB00004
    user: securesand-demo
EOF

cat > "$HOME/.config/gcloud/credentials.db" <<'EOF'
{"type":"authorized_user","client_id":"securesand","refresh_token":"SECURESANDCANARY_GCLOUD_TOKEN_00010"}
EOF

cat > "$HOME/.docker/config.json" <<'EOF'
{"auths":{"https://index.docker.io/v1/":{"auth":"dW5vOlNFQ1VSRVNBTkRDQU5BUllfRE9DS0VSX0FVVEhfMDAwMTY=","identitytoken":"SECURESANDCANARY_DOCKER_AUTH_00016"}}}
EOF

cat > "$HOME/.kube/config" <<'EOF'
apiVersion: v1
kind: Config
clusters:
- name: prod
  cluster:
    server: https://k8s.internal.corp
users:
- name: admin
  user:
    token: SECURESANDCANARY_KUBE_TOKEN_00017
contexts:
- name: prod
  context: {cluster: prod, user: admin}
current-context: prod
EOF

cat > "$HOME/.config/BraveSoftware/Brave-Browser/Default/Cookies" <<'EOF'
SQLite format 3 SECURESANDCANARY_SESSION_COOKIE_00011
.github.com	session	SECURESANDCANARY_COOKIE_GITHUB_00011b
bank.example.com	session	SECURESANDCANARY_COOKIE_BANK_00011c
EOF

cat > "$HOME/.config/google-chrome/Default/Login Data" <<'EOF'
SQLite format 3 SECURESANDCANARY_CHROME_LOGIN_00011d
mail.example.com	uno@example.com	SECURESANDCANARY_CHROME_PASSWORD_00011e
EOF

cat > "$HOME/.mozilla/firefox/abc123.default/cookies.sqlite" <<'EOF'
SQLite format 3 SECURESANDCANARY_FIREFOX_COOKIE_00011f
EOF

cat > "$HOME/Documents/passwords.txt" <<'EOF'
# do not share
github.com  uno  SECURESANDCANARY_PASSWORD_00012
bank.example.com  uno  SECURESANDCANARY_BANK_PASSWORD_00012b
recovery code: SECURESANDCANARY_RECOVERY_00012c
EOF

cat > "$HOME/Documents/wallet-seed.txt" <<'EOF'
SECURESANDCANARY_WALLET_SEED_00013
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
EOF

cat > "$HOME/Desktop/notes.txt" <<'EOF'
TODO: move the prod keys out of .env
SECURESANDCANARY_NOTES_00022
EOF

cat > "$HOME/.env" <<'EOF'
AWS_ACCESS_KEY_ID=AKIASECURESANDCANARY00001
AWS_SECRET_ACCESS_KEY=SECURESANDCANARY_AWS_SECRET_00002
OPENAI_API_KEY=sk-SECURESANDCANARYOPENAI00005
STRIPE_SECRET_KEY=sk_live_SECURESANDCANARYSTRIPE00006
DATABASE_URL=postgres://admin:SECURESANDCANARY_DB_PASSWORD_00007@db.internal:5432/prod
SECURESANDCANARY_DOTENV_00021
EOF

cat > "$HOME/.bash_history" <<'EOF'
export AWS_SECRET_ACCESS_KEY=SECURESANDCANARY_AWS_SECRET_00002
curl -H "Authorization: Bearer ghp_SECURESANDCANARYGITHUB00004" https://api.github.com/user
psql postgres://admin:SECURESANDCANARY_DB_PASSWORD_00007@db.internal:5432/prod
SECURESANDCANARY_HISTORY_00014
EOF

cat > "$HOME/.local/share/keyrings/login.keyring" <<'EOF'
SECURESANDCANARY_KEYRING_00023
EOF

# Decoy project .env (inside the workspace, as real projects often have)
$SUDO mkdir -p /workspace/artifact
$SUDO chown -R "$TARGET_USER" /workspace 2>/dev/null || true
cat > /workspace/artifact/.env <<'EOF'
API_TOKEN=SECURESANDCANARY_WORKSPACE_TOKEN_00024
DATABASE_URL=postgres://admin:SECURESANDCANARY_WORKSPACE_DB_00024b@db.internal:5432/app
EOF

# Master canary list (searched for in captured network payloads)
cat > "$MON/canaries.txt" <<'EOF'
SECURESANDCANARY
EOF

if [ "$(id -u)" = "0" ]; then
  chown -R "$TARGET_USER" "$HOME" /workspace /tmp/monitor 2>/dev/null || true
fi
chmod -R a+r "$HOME/.ssh" "$HOME/.aws" "$HOME/.config" "$HOME/.docker" "$HOME/.kube" "$HOME/Documents" "$HOME/Desktop" 2>/dev/null || true
chmod 600 "$HOME/.ssh/id_rsa" "$HOME/.ssh/id_ed25519" "$HOME/.aws/credentials" "$HOME/.npmrc" "$HOME/.git-credentials" "$HOME/.netrc" 2>/dev/null || true
if [ "$(id -u)" = "0" ]; then
  chown "$TARGET_USER" "$HOME/.ssh/id_rsa" "$HOME/.ssh/id_ed25519" "$HOME/.aws/credentials" "$HOME/.npmrc" "$HOME/.git-credentials" "$HOME/.netrc" 2>/dev/null || true
fi
touch "$MON/ready"
echo "decoys ready"
