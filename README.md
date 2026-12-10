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
docker compose up -d --build
docker compose logs -f sspr
```
Then browse to https://your-host/ and sign in with **Admin Login**. Under **HTTPS (nginx)** paste your `fullchain.pem` and `privkey.pem`, **Save settings**, then run `docker compose restart nginx` so nginx picks up the cert. (You can also copy files into `nginx/tls/` manually before first start.) MySQL data persists in the `mysql_data` volume.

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
