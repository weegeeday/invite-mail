# Cloudflare Worker: Invite-Only Email Signup

Runs 100% on **Cloudflare Workers + KV (Free Tier)** with zero extra load on your OCI mail VM.
Creates `@barbequechickenalert.com` mailboxes with a **1 GB (`1073741824` bytes)** quota using **single-use invite codes**.

---

## 1. Create a Cloudflare Access Service Token (so the Worker can call Stalwart)
Because `admin.barbequechickenalert.com` is protected by Cloudflare Access:
1. Go to **Cloudflare Zero Trust → Access → Service Auth → Service Tokens → Create Service Token**.
2. Name it `mail-invite-worker` and copy the **`CF-Access-Client-Id`** and **`CF-Access-Client-Secret`**.
3. Open your **`admin.barbequechickenalert.com`** Access Application → **Add a policy**:
   - **Action:** `Service Auth`
   - **Include:** `Service Token` → `mail-invite-worker`

## 2. Create a Stalwart Admin API Key (or Basic Auth)
In **Stalwart Admin** (`https://admin.barbequechickenalert.com/admin/`):
- Go to **Management → Directory → Accounts** (or **Settings → Authentication → API Keys**) and create an admin API key, OR use your Stalwart admin `username:password` base64-encoded as `Basic <base64>`.

## 3. Deploy the Worker
From `C:\Users\simon\.gemini\antigravity\scratch\oci-mail-server\cloudflare-invite-worker`:

```powershell
npx wrangler login
npx wrangler kv namespace create INVITES
```
Paste the returned KV `id` into `wrangler.toml`, then set your encrypted secrets:
```powershell
npx wrangler secret put ADMIN_SECRET
npx wrangler secret put CF_ACCESS_CLIENT_ID
npx wrangler secret put CF_ACCESS_CLIENT_SECRET
npx wrangler secret put STALWART_AUTH_HEADER
```
*(For `STALWART_AUTH_HEADER`, enter `Bearer <your-stalwart-api-key>` or `Basic <base64(admin:password)>`.)*

Deploy:
```powershell
npx wrangler deploy
```

## 4. Attach a Custom Subdomain
In **Cloudflare Dashboard → Workers & Pages → `mail-invite-signup` → Settings → Domains & Routes → Add → Custom Domain**:
- Add e.g. **`signup.barbequechickenalert.com`**.

## 5. Generate & Share Single-Use Invites
- Open **`https://signup.barbequechickenalert.com/admin`**, enter your `ADMIN_SECRET`, and click **Create Invite Link**.
- Share the generated `https://signup.barbequechickenalert.com/signup?code=...` link—once used to create a mailbox, the code is deleted from KV immediately.
