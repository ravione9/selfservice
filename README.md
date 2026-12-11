# AD Password Reset via Mobile OTP (Node.js)

Self-service password reset for Active Directory users, verified by an SMS OTP sent to the
`mobile` attribute already stored in AD.

## Flow
1. User enters username → server looks up the user in AD, sends a 6-digit OTP to their AD mobile.
2. User enters OTP → server verifies (HMAC-hashed, 5 min TTL, 3 attempts, single use) → short-lived reset token.
3. User sets a new password → server writes `unicodePwd` over LDAPS.

## Configuration is done in the GUI
Open the site and click **Admin Login** (top-left). All AD, OTP, SMS and password-policy settings are edited
there and stored in MySQL (secrets are AES-256-GCM encrypted with `APP_SECRET`). Use **Test AD connection** and
**Send test SMS** to verify. The audit log is under the *Audit log* tab.

**First login:** username `admin`, password `Rescue@9897`. Change it immediately in *Change password*
(the panel shows a warning until you do). Admin passwords are stored as scrypt hashes; 5 failed logins lock the account for 15 minutes.

## Run with Docker (app + MySQL + nginx HTTPS)
```bash
cp .env.example .env        # set APP_SECRET, DB_PASSWORD, MYSQL_ROOT_PASSWORD
```

Use **one** of these (depends how Compose is installed on the host):

```bash
# Compose V2 plugin (Docker Desktop, newer Linux packages)
docker compose up -d --build
docker compose logs -f sspr

# Compose V1 standalone (common on older Ubuntu/CentOS — note the hyphen)
docker-compose up -d --build
docker-compose logs -f sspr
```

If `docker compose` errors with `unknown shorthand flag: 'd' in -d`, the V2 plugin is missing — use **`docker-compose`** (hyphen) or install the plugin: `apt install docker-compose-plugin` (Debian/Ubuntu).

**nginx keeps restarting:** usually no `fullchain.pem` / `privkey.pem` in `nginx/tls/` after `git clone` (they are gitignored). The bundled nginx image auto-generates a self-signed pair on first start if files are missing. Or on the host:

```bash
mkdir -p nginx/tls
docker run --rm -v "$(pwd)/nginx/tls:/tls" alpine/openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
  -keyout /tls/privkey.pem -out /tls/fullchain.pem -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
docker-compose restart nginx
docker-compose logs sspr-nginx --tail 20
```

**sspr-nginx restart loop:** run `docker compose logs nginx --tail 30` (service name is `nginx`, not `sspr-nginx`) or `docker logs sspr-nginx --tail 30`. Common causes: TLS **cert and private key do not match** (fix PEMs in Admin and `docker compose restart nginx`), or Windows CRLF in shell scripts (fixed in image build — `git pull` and `docker compose up -d --build`).

**ad-password-reset restart loop:** run `docker compose logs sspr --tail 30` or `docker logs ad-password-reset --tail 30`. Check `.env` exists and `APP_SECRET` is at least 32 characters.

If Admin shows **`EACCES` on `/app/nginx-tls/fullchain.pem`**, fix ownership on the host (node user in the app container is uid **1000**):

```bash
chown -R 1000:1000 nginx/tls
chmod 755 nginx/tls
docker-compose up -d --build sspr
```

Then browse to https://your-host/ and sign in with **Admin Login**. Under **HTTPS (nginx)** paste your `fullchain.pem` and `privkey.pem`, **Save settings**, then restart nginx (`docker compose restart nginx` or `docker-compose restart nginx`). MySQL data persists in the `mysql_data` volume.

## Run without Docker
Needs a MySQL 8 database and the DB_* / APP_SECRET values from `.env.example` in `.env`, then `npm install && npm start`.

## AD requirements
- LDAPS (636) is mandatory; paste your internal CA PEM in the GUI if the DC certificate is not publicly trusted.
- Service account: delegate **Reset Password**, **Unlock account** (write `lockoutTime`), and read on `mobile`, `userAccountControl`, `adminCount`, `sAMAccountName`.
- Users need a `mobile` value in AD.

## Security built in
- Same response for existing / non-existing / ineligible users (no user enumeration).
- Disabled, `adminCount=1` and blocked-OU accounts are refused.
- OTP stored only as HMAC; attempt limit; expiry; resend cooldown; single-use reset token; rate limits; Helmet CSP.
- Admin session: HttpOnly + SameSite=Strict cookie, 30 min idle timeout. Audit trail in MySQL (OTPs visible in admin audit log only; passwords never logged). OTPs expire after 5 minutes.

## Before production
- Serve over HTTPS only. Consider restricting the site to the intranet/VPN, and add a CAPTCHA to limit SMS abuse.
- OTPs live in app memory: use one app instance (or move `src/otp.js` stores to Redis).
