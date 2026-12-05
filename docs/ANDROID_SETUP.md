# ShieldFlow AI — Android Setup Guide (Phase 5, v0.5.0)

Everything here works from **Chrome on an Android phone**. No computer needed.

> ⚠️ **Important price update (checked 3 Dec 2026):** Replit's free *Starter* plan is no longer
> open to new sign-ups (since November 2026). New accounts get a 3-day Replit Core trial, then it
> is paid. So the **recommended free route is GitHub Codespaces** (free personal GitHub accounts
> include about 60 hours/month on the smallest machine). Replit steps are included too
> (Part C) in case you already have an account or choose to pay.

Tip for every step: in Chrome tap **⋮ → Desktop site**. GitHub and the code editor are much
easier to use that way. Turn the phone sideways for more room.

---

## Part A — Get the code into GitHub (free)

1. Download `shieldflow-ai.zip` to your phone (it lands in **Downloads**).
2. Open Chrome, go to **github.com**, tap **Sign up**, and create a free account
   (email → password → username → verify the code sent to your email).
3. Turn on two-factor authentication: profile picture → **Settings → Password and
   authentication → Enable two-factor authentication**. (Protects your business code.)
4. Tap **+** (top right) → **New repository**.
   * Repository name: `shieldflow-ai`
   * Choose **Private**
   * Tick **Add a README file**
   * Tap **Create repository**.

## Part B — Run it with GitHub Codespaces (free, recommended)

5. On your new repository page tap the green **Code** button → **Codespaces** tab →
   **Create codespace on main**. Wait 1–2 minutes. A code editor (VS Code) opens in Chrome.
6. Upload the zip: in the left **Explorer** panel, long-press (or right-click) on the empty
   area → **Upload…** → pick `shieldflow-ai.zip` from Downloads.
7. Open the terminal: **☰ menu → Terminal → New Terminal**. Type these lines one at a time and
   press Enter after each:
   ```bash
   python -m zipfile -e shieldflow-ai.zip .
   cp -r shieldflow-ai/. .
   rm -rf shieldflow-ai shieldflow-ai.zip
   pip install -r requirements.txt
   ```
   The last one takes 1–3 minutes.
8. Create your secret settings file:
   ```bash
   cp .env.example .env
   ```
   Then open `.env` from the Explorer and change:
   * `ADMIN_EMAIL=` your email
   * `ADMIN_PASSWORD=` a long password (at least 10 characters, letters **and** numbers)
   * `SECRET_KEY=` paste the output of this command:
     `python -c "import secrets; print(secrets.token_urlsafe(48))"`
   * `MONTHLY_EXPENSES_CAD=` what you spend per month (e.g. `0`)

   Save (**☰ → File → Save**). `.env` is in `.gitignore`, so it is never uploaded to GitHub.
9. Start the app:
   ```bash
   streamlit run app.py
   ```
   A pop-up says the app is running on port 8501 → tap **Open in Browser**. (If you miss it,
   open the **Ports** tab next to Terminal and tap the globe icon on port 8501.)
   The link is private: only you (logged into GitHub) can open it.
10. Save your code to GitHub: left bar **Source Control** icon → type a message like
    `Phase 1` → **Commit** → **Sync/Push**. (Choose "Yes/Always" if asked to stage all changes.)
11. When you are done, stop the codespace to save your free hours: on github.com →
    **Code → Codespaces → ⋯ → Stop codespace**. Your files are kept. Next time: open it, then
    run step 9 again.

### Already ran an earlier phase? Update to Phase 5

Open your codespace, upload the new `shieldflow-ai.zip` (step 6), then in the terminal:
```bash
python -m zipfile -e shieldflow-ai.zip .
cp -r shieldflow-ai/. .
rm -rf shieldflow-ai shieldflow-ai.zip
pip install -r requirements.txt
streamlit run app.py
```
Your `.env` file and your data (`data/` folder) are kept. The database is upgraded automatically
(Phase 3 adds tables for agent runs, chat history and threat matches; Phase 4 adds subscriptions
history, invoices, expenses and reset codes — existing customers start a 14-day free trial of the plan
they had picked; Phase 5 adds compliance, cloud, incident, report, schedule and outbox tables). Phase 5 needs one
new package, **fpdf2** (for PDF reports) — `pip install -r requirements.txt` installs it (pure Python, no extra
system packages). Then commit and push again
(step 10). AI is optional — the app works without a key (see "Part H").

## Part C — Run it on Replit (alternative)

1. In Chrome go to **replit.com** → sign up (you can use "Continue with GitHub").
2. **Create App → Import from GitHub** → pick `shieldflow-ai` (finish Part A + step 10 first
   so the code is on GitHub). Or create a blank **Python** app and upload the zip, then in the
   Shell tab run `python -m zipfile -e shieldflow-ai.zip . && cp -r shieldflow-ai/. . && rm -rf shieldflow-ai`.
3. Open **Tools → Secrets** and add these one by one (key → value):
   `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `SECRET_KEY`, `MONTHLY_EXPENSES_CAD`.
4. Press **Run**. The included `.replit` file installs the packages and starts
   `streamlit run app.py`. The app appears in the **Webview / Preview** tab.

(We could not test inside Replit itself from our build machine — the same commands were
tested on Linux with Python 3.12 and 3.13. If Replit asks which command to run, use:
`pip install -r requirements.txt && streamlit run app.py --server.port 8501 --server.address 0.0.0.0`.)

---

## Part D — Use the app (test every feature)

1. **Log in as admin** with the `ADMIN_EMAIL` / `ADMIN_PASSWORD` you set.
   You land on the **Business Dashboard** (all amounts in CAD).
2. **Change the admin password now:** sidebar → **🔑 My Account**. Then update
   `ADMIN_PASSWORD` in `.env`/Secrets to the new one.
3. **See the 10 modules:** sidebar → **🧩 All 10 Modules**. Since Phase 5 all 10 say "Working". Parts that
   are still not built are named inside the description (e.g. *connecting cloud accounts by API: coming soon*).
   You can also open any module from **Open a module** in the sidebar.
4. **Create a customer account:** **Log out** → **Create account** tab → fill in name, email,
   password, choose a plan (no payment is taken) → tick the acceptable-use box → **Create
   account** → log in as that customer.
5. **Add a website:** **🌐 My Websites** → type your website address → tick *"I confirm that I
   own this website, or I have written permission…"* → **Add website**.
   For a practice run you may use `https://example.com` (a public demonstration domain; the scan
   is a single normal page visit). For real work, **only your own or your client's site with
   written permission**.
   Try a bad address like `http://192.168.1.1` or `http://localhost` — it is refused.
6. **Optional — prove domain ownership:** open the website in the list and follow either the
   DNS TXT instructions or the `/.well-known/shieldflow-verify.txt` file instructions, then tap
   **Check DNS** / **Check FILE**.
7. **Scan:** **🔍 Scans & Findings** → pick the site → **Run safe scan**. In a few seconds you see
   the security score (0–100), risk level and every finding with a plain-language explanation
   and how to fix it. Scanning the same site again within 5 minutes is blocked (cool-down).
8. **Approve an item:** **✅ Approvals** → read the request → **Approve** or **Reject / accept
   risk**. Approving only records your decision; ShieldFlow never changes a website itself.
9. **Download the report:** in the scan view or **📈 Reports & Analytics → Scan reports** → **Download** → an HTML file
   opens in Chrome (share it or "Print → Save as PDF").
10. **Check the agents:** **🤖 AI Agents** shows the seven agents, their status and permitted
    actions, pending approvals, and each run's stage timeline
    DATA COLLECTION → ANALYSIS → RISK DECISION → HUMAN APPROVAL → REPORT. Without a key it says
    **Rule-based (no AI key set)**.
11. **Refresh test:** pull down to refresh the page in Chrome — you should still be logged in.
    (Log out → refresh → you should see the login page.)
12. **Email Security:** sidebar → **📧 Email Security** → pick your website → choose the email
    domain (e.g. `yourbusiness.ca`) → optionally type your DKIM selector → **Check email security**.
    You get a grade A–F, your SPF/DMARC records, and fixes in plain English.
    (Find your DKIM selector: open an email you sent → "Show original" → look for
    `DKIM-Signature: ... s=SELECTOR`.) You can only check domains of websites you added.
13. **Vulnerabilities:** sidebar → **🛠️ Vulnerabilities**. Every issue from scans and email checks is
    listed with a due date. Pick one → set **Owner** (e.g. your web developer), change status to
    **in_progress** or **fixed** → **Save**. Run the scan again later: if the problem is really
    gone it becomes **verified**; if it is still there it goes back to **open**.
14. **Risk Register:** sidebar → **⚖️ Risk Register** → add a risk (e.g. "Lost laptop with customer
    files", likelihood 2, impact 4) → it appears in the colour heat map. Scans also *suggest* risks:
    they wait in **✅ Approvals** until you approve them.
15. **Scheduled scans:** **🌐 My Websites** → open your site → **Automatic re-scan** → `weekly`.
    The first scheduled scan runs within about 5 minutes while the app is open.
16. **Delete a website (optional):** open it in **My Websites** → **🗑️ Delete this website** → type the
    website name → **Delete permanently**.
17. **Admin checks:** log back in as admin → **📊 Business Dashboard** (customers, projected MRR
    from selected plans, real MRR = $0 until billing), **👥 Customers**, **📜 Audit Log** (every
    login, sign-up, website, scan and approval).
18. **Security Assistant (Phase 3):** sidebar → **💬 Security Assistant** → ask "What should I fix
    first?", "What is my score?" or "What is DMARC?". It only uses your own data. Try "How do I hack
    my competitor's website?" — it refuses. Each answer is labelled AI or Rule-based.
19. **Threat Intelligence (Phase 3):** sidebar → **🛰️ Threat Intelligence**. If your site's headers
    reveal software (e.g. `Server: Apache/2.4`), you see known-exploited CVEs for that product from
    the free CISA list. A match means "check you're on a patched version", not "you are hacked".
    "No matches" is normal when your server hides its software name.
20. **Report summary:** download a new report — it starts with a plain-English **Executive summary**
    labelled with how it was written.
21. **Follow-ups & drafts:** after a scan, **✅ Approvals** also lists "Follow-up: re-scan…" and
    "Turn on weekly re-scans". Approve the weekly one and the schedule is switched on (that's the
    only thing it changes). Approved follow-ups appear in **📝 Tasks & Drafts**. Admins can press
    **Draft renewal / trial-ending reminders** (Phase 4: built from real renewal dates, with price and
    tax): drafts wait for approval. Phase 5: approving one puts it in the **outbox** as *SIMULATED — not
    sent* (unless you switch real sending on, see Part K). You can still copy it into your own email.
22. **Billing (Phase 4, no Stripe key needed):** as the customer, open **💳 Billing & Plan**. The blue
    box says **"Simulated payment (no Stripe key)"**. You see your plan, trial end date and your
    limits vs. usage. Choose a plan, tick "I understand this is a SIMULATED payment", tap **Pay with
    simulated checkout** → status **active** and an invoice `SF-2026-000001` appears. Tap **⬇️ HTML**
    to download it (it says SIMULATED). Pick a bigger plan → **Change to this plan** → you see the
    proration note. Pick a smaller plan → the downgrade is scheduled for the end of the period.
23. **Cancel:** open **Cancel subscription** → read the offer → choose a reason → tick the box →
    **Confirm cancellation**. You keep access until the period ends; **Keep my subscription** undoes
    it. **Request refund** on a paid invoice creates an approval for the admin — no money moves.
24. **Plan limits:** on Starter, try to add a third website or set a website to "daily" re-scans —
    you get a clear "upgrade" message.
25. **My Account:** edit your profile and province (used for tax), change password, **Prepare my data
    export** → download the JSON file, or **Request account deletion** (goes to the admin).
26. **Admin:** **📊 Business Dashboard** now shows real MRR, ARR, revenue collected, churn, profit and a
    revenue chart; add your real monthly costs under **Monthly expenses**. **👥 Customers**: suspend
    / reactivate, **Generate one-time reset code** (give it to the customer yourself; they use the
    **Reset password with a code** tab on the login page), request a plan change (incl. Enterprise
    with your agreed price) → approve it in **✅ Approvals**, pause/resume. Approve or reject refund
    and deletion requests in **✅ Approvals**.
27. **Compliance (Phase 5):** sidebar → **📋 Compliance** → choose **SOC 2** or **ISO 27001**. Open a control
    (e.g. *CC6.1 Strong access control (MFA)*): you see what good looks like and **automatic supporting
    evidence** from your scans, email checks, vulnerabilities, risks, incidents and cloud answers (🟢/🟡/🔴/⚪).
    Choose a status, add the owner and an evidence note (where the proof is kept) → **Save**. The **Readiness %**
    updates. **⬇️ Download checklist (CSV)** for your files. This is a **self-assessment to help you prepare —
    not a certification or an audit** (the page says so).
28. **Cloud Security (Phase 5):** **☁️ Cloud Security → Posture questionnaire** → answer the 14 questions
    (Yes / No / Not sure / N/A) → **Save answers** → score + a list of fixes, most serious first. Never type
    keys or passwords — the app refuses them. **Public storage check** (optional): paste the https address of a
    storage bucket **you own** (S3, Google Cloud Storage, Azure Blob, DigitalOcean Spaces, Cloudflare R2) → tick
    the ownership box → **Check storage URL**. ShieldFlow makes one anonymous request and tells you if anyone
    can list your files. **Cloud accounts** tab: connecting AWS/GCP/Azure by API is **coming soon**.
29. **Incidents (Phase 5):** **🚨 Incidents → ➕ New incident** → title, severity, playbook, who it's assigned
    to → **Create incident**. Open it to see the guidance-only playbook steps and the **timeline**; change the
    status (open → investigating → contained → resolved → closed) and add notes → **Update**. When a scan finds
    a **critical** problem (e.g. an expired certificate), an *incident suggestion* waits in **✅ Approvals** —
    the incident is only opened if you approve.
30. **Reports & Analytics (Phase 5):** **📈 Reports & Analytics**. *Trends*: monthly/weekly average score,
    issues found/fixed, score history per site (admin: per-customer scores). *Download PDF / CSV*: pick
    **Executive** (plain language) or **Technical** (every issue + fix) → **Prepare PDF report** → **Download**
    (opens in your phone's PDF viewer); CSV files open in Google Sheets. *Schedules*: create a weekly/monthly
    report (Starter: monthly only; customers can only send to their own email) → **Run now** to try it →
    approve the delivery in **✅ Approvals** → *Outbox* shows it as **SIMULATED (not sent)**.

## Part E — Run the automated tests

In the Codespaces terminal (or Replit Shell):
```bash
python -m pytest -q
```
You should see `318 passed`. These tests check the email checks (with fake DNS), vulnerability
tracking, the risk register, the scheduler, website deletion, and the blocking of private/internal addresses,
redirect tricks, rate limits, password security, that customers can't see each other's data,
the scanner rules, the API and the dashboard pages — plus (Phase 3) the agent workflow order, the
approval gate, prompt-injection resistance, AI-output validation, chatbot data isolation and safety
refusals, rule-based labelling and rate limits — and (Phase 4) plan limits, subscriptions,
cancellation, invoice tax math, MRR/churn math, the live-key guard, Stripe webhook signatures and
duplicate events, account export/deletion and admin-only approvals — and (Phase 5) compliance readiness
math and evidence, cloud questionnaire scoring, storage-URL allow-list + SSRF blocking (incl. the cloud
metadata IP), incident timelines and approval-gated suggestions, PDF/CSV reports, report schedules, the
simulated outbox and the real-sending switch (with a fake mail server). AI, the threat feed, email and **Stripe
are simulated in tests** (a test fails if anything tries to reach Stripe), so no key or internet is needed.

## Part F — Optional: run the REST API

Open a second terminal and run:
```bash
uvicorn api.main:app --host 0.0.0.0 --port 8000
```
Open port 8000 from the **Ports** tab and add `/docs` to the address to try every endpoint.
`/health` should answer `{"status":"ok",...}`.

## Scheduled scans — important limitation

Scheduled scans only run **while the app is running**. Free Codespaces stop after about 30 minutes
without activity (and you should stop them to save free hours); Replit and Streamlit Community
Cloud apps also go to sleep. Nothing runs while asleep. When you start the app again, overdue scans
run within about 5 minutes, or log in as admin → **📊 Business Dashboard** → **⏱️ Scheduled scans**
→ **Run due scans now**. True 24/7 monitoring needs always-on hosting (later phase, paid).

## Part G — Publish safely (only when you are ready)

* **Do not put real customer data online yet.** The app uses a SQLite file. On Replit's
  published apps (and on Streamlit Community Cloud) files written by the app **can be wiped**
  on redeploy/restart, so accounts and scans could disappear. Production uses PostgreSQL
  (Phase 6).
* **Options:**
  * *Codespaces port sharing* — fine for showing a demo for a few minutes (Ports tab →
    right-click → Port visibility → Public). Switch it back to Private afterwards.
  * *Streamlit Community Cloud* (free, from your GitHub repo) — good for a public **demo** only.
    Step-by-step in **Part I** below. Data resets when the app restarts.
  * *Replit Publishing* — needs a paid plan for new accounts; use only after the PostgreSQL move.
* **Checklist before any public link:** change the admin password; set a long random
  `SECRET_KEY`; only use the `https://` link (all three options give HTTPS automatically);
  keep the GitHub repository **Private**; never commit `.env`; never scan a site without
  the owner's written permission; post a privacy policy (PIPEDA) before collecting customer data.

## Google Colab?

Colab can run Python, but a Streamlit dashboard there needs an extra tunnelling tool and stops
when the notebook disconnects. We did not test that path, so we don't recommend it — use
Codespaces instead.

## Part H — Optional: turn on free AI (from your phone)

Without a key everything works rule-based. A key only makes the summaries, follow-up ideas and
assistant answers AI-written (always labelled, always checked, never able to act on its own).
**Privacy:** free AI tiers may use what you send to improve their products. ShieldFlow removes
emails, phone numbers and names first, but only turn AI on when your customers have agreed
(mention it in your privacy policy).

**Option 1 — Google Gemini (free tier)**
1. In Chrome open **aistudio.google.com/apikey** and sign in with a Google account.
2. Accept the terms. New users get a key automatically; otherwise tap **Create API key**.
3. Tap the copy icon next to the key. Don't paste it anywhere public.

**Option 2 — Groq (free plan, no card)**
1. Open **console.groq.com**, sign up (Google/GitHub/email).
2. Go to **API Keys → Create API Key**, name it `shieldflow`, copy it (shown only once).

**Add it as a secret (never put it in code or GitHub):**
* *Codespaces:* open `.env` and set `LLM_PROVIDER=gemini` (or `groq`) and `LLM_API_KEY=<your key>`,
  save, then stop the app (Ctrl+C in the terminal) and run `streamlit run app.py` again.
  (Or github.com → profile → **Settings → Codespaces → Secrets → New secret** for each name.)
* *Replit:* **Tools → Secrets** → add `LLM_PROVIDER` and `LLM_API_KEY`.
* *Streamlit Community Cloud:* app **⋮ → Settings → Secrets** → add the two lines below.

Check: **🤖 AI Agents** should now show `AI (gemini / gemini-3.5-flash-lite)` or
`AI (groq / openai/gpt-oss-20b)`. If the AI fails (wrong key, limit reached), the app keeps working
and labels output "Rule-based (AI unavailable: …)". Built-in caps: 20 calls/hour per customer,
200/day for the whole app, 30 chat messages/hour per customer (change with the `LLM_*` /
`CHAT_MESSAGES_PER_HOUR` settings in `.env.example`).

## Part I — Deploy on Streamlit Community Cloud (free demo)

1. Push the code to your **private** GitHub repo (Part B step 10).
2. On your phone open **share.streamlit.io** → **Continue with GitHub** → allow access.
3. **Create app → Deploy a public app from GitHub** → repository `shieldflow-ai`, branch `main`,
   main file `app.py`.
4. Tap **Advanced settings → Secrets** and paste (with your own values, keep the quotes):
   ```toml
   ADMIN_EMAIL = "you@yourbusiness.ca"
   ADMIN_PASSWORD = "a-long-password-123"
   SECRET_KEY = "paste output of: python -c \"import secrets; print(secrets.token_urlsafe(48))\""
   LLM_PROVIDER = "gemini"
   LLM_API_KEY = "your-key"
   EMAIL_SENDING_ENABLED = "false"
   ```
   The app reads these from `st.secrets` (and from normal environment variables elsewhere). The
   AI lines are optional. Leave `EMAIL_SENDING_ENABLED` false on a demo (approved emails stay in the
   simulated outbox).
   *Phase 5 notes:* Streamlit Cloud installs `requirements.txt` automatically, including **fpdf2** (pure Python,
   no system packages). Under **Advanced settings** pick Python **3.12** (tested) or 3.13 (tested). PDF downloads
   work from the phone browser. Generated reports and schedules live in the same SQLite file, so they vanish
   on restart like everything else (see the caveat below), and scheduled reports only run while the app is awake.
5. **Deploy.** You get an `https://<name>.streamlit.app` link.

⚠️ **SQLite-wipe caveat:** Community Cloud does not keep files the app writes. Accounts, scans and
approvals in `data/shieldflow.db` **disappear when the app restarts, sleeps or redeploys**
(after inactivity it sleeps). Use it only for demos — no real customer data — until the
PostgreSQL move (Phase 6). Scheduled scans also only run while it is awake.

## Part J — Stripe in TEST mode from your phone (Phase 4, optional)

Without any Stripe key the app already works end to end with **simulated payments**. Do this part only
when you want to see real Stripe screens — still with **test cards and no real money**.

**Personal or business account?** As discussed: start as a **sole proprietor** (choose "Individual /
sole proprietorship" when Stripe asks for the business type) with your own name or a registered business
name. Stripe asks for identity and bank details only when you activate live payments — not for test mode. Use a separate bank account for the business when you later go live. You can switch to a
corporation later.

1. **Sign up:** in Chrome open **dashboard.stripe.com/register** (tap ⋮ → Desktop site). Use your
   email, country **Canada**. You do *not* need to finish "Activate payments" to use test mode —
   leave the bank/identity part for later.
2. **Stay in test mode:** Stripe now gives you a **Sandbox** (test environment). Make sure the top
   bar says **Sandbox** / **Test mode**. Everything below is done there. Nothing in a sandbox charges
   real cards.
3. **Get your test key:** **Developers** (top right) → **API keys** → **Reveal test key**. It starts with
   `sk_test_`. (Even safer: **Create restricted key** with write access to *Checkout Sessions,
   Customer portal, Subscriptions* and read access to *Customers, Invoices* — it starts with `rk_test_`
   and works too.) Never paste a key that starts with `sk_live_` — the app refuses it anyway.
4. **Create the three products in CAD:** **Product catalogue → + Add product**:
   * "ShieldFlow AI Starter" → **Recurring**, **Monthly**, price **29.00**, currency **CAD** → Save.
   * "ShieldFlow AI Professional" → monthly **79.00 CAD**.
   * "ShieldFlow AI Business" → monthly **149.00 CAD**.
   Open each product and copy its **price ID** (starts with `price_`). Enterprise stays a manual quote.
5. **Turn on the Customer portal (test):** **Settings → Billing → Customer portal** → allow customers
   to update payment methods, switch plans (add your 3 products) and cancel at the end of the period →
   **Save**. Without this, "Manage billing (Stripe)" shows an error.
6. **Add the secrets** (Codespaces: github.com → your repo → **Settings → Secrets and variables →
   Codespaces**; Streamlit Cloud: app → **⋮ → Settings → Secrets**; or your `.env` file):
   ```
   STRIPE_SECRET_KEY = "sk_test_..."
   STRIPE_PRICE_STARTER = "price_..."
   STRIPE_PRICE_PROFESSIONAL = "price_..."
   STRIPE_PRICE_BUSINESS = "price_..."
   APP_BASE_URL = "https://your-app-address"      # where Stripe sends people back after paying
   ALLOW_LIVE_PAYMENTS = "false"
   ```
   Restart the app. The Billing page now says **"Stripe TEST mode (no real money)"**.
7. **Try it:** as a customer → **💳 Billing & Plan** → **Create Stripe checkout link** → **Open Stripe
   checkout** → pay with test card **4242 4242 4242 4242**, any future date, any CVC, any postal code →
   you come back to the app → tap **🔄 Sync from Stripe** → status **active** and the Stripe invoice
   appears (marked Stripe TEST). **Manage billing (Stripe)** opens Stripe's portal for plan changes,
   card changes and cancellation; tap **Sync from Stripe** afterwards.

**Webhooks — the important caveat.** Stripe normally *pushes* events (payment succeeded, renewal, card
failed) to a web address. **Streamlit can't receive them** (and a Codespaces address is private).
That's why the Billing page has **Sync from Stripe** — it *pulls* the same information. It's enough for
testing. For automatic updates you need the REST API running somewhere public (a small always-on host,
later phase): add an endpoint in Stripe (**Developers → Webhooks → + Add destination**, URL
`https://<your-api-host>/api/stripe/webhook`, events `checkout.session.completed`,
`customer.subscription.created/updated/deleted`, `invoice.paid`, `invoice.payment_failed`), copy its
**Signing secret** (`whsec_...`) into `STRIPE_WEBHOOK_SECRET`. The app checks every signature and
ignores repeated events.

**Sales tax:** leave `TAX_ENABLED=0` while you're a small supplier (under CA$30,000 of taxable sales in
four consecutive calendar quarters — registering is optional below that). Once you register for a
GST/HST number, set `TAX_ENABLED=1` (Ontario HST 13% is the default; customers' province on their
profile decides the rate). Ask the CRA or an accountant if unsure.

**Going live (not now):** only after you decide to take real money: activate the Stripe account (bank
account, identity), create the same products in live mode, use live keys, and set
`ALLOW_LIVE_PAYMENTS=true`. The app shows a red "LIVE payments" warning. Don't do this before the
hosting and database are production-ready (Phase 6).

## Part K — Optional: real email delivery of APPROVED messages (Phase 5)

Off by default. Leave it off until you have a business email provider and you're comfortable. When on,
ShieldFlow still sends **only** items a person approved in **✅ Approvals** (scheduled reports, reminder drafts),
one recipient per message, at most `EMAIL_MAX_PER_DAY` (default 50) per day.

In `.env` (Codespaces) or Secrets (Streamlit Cloud):
```
EMAIL_SENDING_ENABLED=true
SMTP_HOST=smtp.yourprovider.com
SMTP_PORT=587
SMTP_USERNAME=your-smtp-user
SMTP_PASSWORD=your-smtp-app-password
SMTP_FROM=reports@yourbusiness.ca
```
Use an *app password* or an SMTP key from your provider (Google Workspace, Microsoft 365, Zoho, Brevo…), never
your main password. Restart the app. **📈 Reports & Analytics → Outbox** then says "REAL email sending is ON".
Failed sends are shown as *failed* and are not retried automatically. Canada's anti-spam law (CASL) applies to
emails you send to customers — send reports and reminders only to people who agreed to get them.

## Limitations (after Phase 5)

* Payments are simulated unless you add a Stripe **test** key; real Stripe was tested only with a
  mocked Stripe in our tests (we have no Stripe account). Stripe webhooks need the API hosted publicly;
  on Streamlit use **Sync from Stripe**.
* Simulated renewals/trial endings run while the app is awake (background checker) or when the admin
  presses **Run lifecycle now**.
* Tax: HST/GST only (no PST/QST); refunds are records only — you refund in the Stripe Dashboard.
* Scheduled scans only run while the app is awake (see above).
* Passive checks of one page only — this is **not** a penetration test.
* DKIM: we can only find keys at common selector names or the ones you type in.
* AI is optional; the real Gemini/Groq connection was tested only with simulated replies (we had no
  key). Free AI tiers have small daily limits and may use submitted data.
* Threat intelligence matches by product name only (CISA KEV has no version ranges); Canadian
  Cyber Centre advisories are not included yet.
* The assistant's safety filter is keyword-based and may occasionally refuse or allow borderline
  wording; it never performs actions either way.
* SQLite only; data is not safe on ephemeral hosting.
* Email: simulated outbox by default; real SMTP sending was tested only with a fake mail server (we have no
  SMTP account). Scheduled reports and daily reminder drafts run only while the app is awake.
* Compliance is a self-assessment (20 + 20 controls), not a full SOC 2 / ISO 27001 control set, audit or certificate.
* Cloud Security does not connect to cloud accounts (coming soon); questionnaire answers are self-reported; the
  storage check only tells you whether a URL is publicly listable.
* Incident playbooks are guidance only; ShieldFlow takes no containment action and is not legal advice.
* PDF reports use basic fonts (accents are kept; emoji and some symbols are replaced); no logo/branding yet.

## Next exact step (Phase 6)

Update your codespace to Phase 5 (see "Already ran an earlier phase?"), run `python -m pytest -q`
(expect `318 passed`), then try steps 27–30 of Part D: mark a few compliance controls, answer the cloud
questionnaire, create an incident, download an Executive PDF and approve a scheduled report (it lands in the
outbox as SIMULATED). Then say **"Start Phase 6"**: security testing, PostgreSQL, production hosting checklist
and launch preparation with the 90-day plan.
