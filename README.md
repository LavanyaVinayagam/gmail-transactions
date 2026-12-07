# Gmail Transactions

View your recent and old transactions, pulled from the bank, card, UPI and wallet alert emails in your Gmail.

- Read-only Gmail access (`gmail.readonly`). Everything runs in your browser and nothing is sent to any other server.
- Date ranges: 7 days, 30 days, 3 months, 6 months, 1 year, all time, or custom dates. **Load older transactions** keeps going back in time.
- Totals for money out, money in and net, plus monthly subtotals.
- Search, filter by debit or credit, sort by date or amount.
- Click a transaction to see the original email, with a link to open it in Gmail.
- Export to CSV.

## One-time setup: Google OAuth Client ID (about 5 minutes)

1. Go to https://console.cloud.google.com/ and create a project (any name).
2. **APIs & Services → Library**: search for **Gmail API** and click **Enable**.
3. **APIs & Services → OAuth consent screen** (Google Auth Platform):
   - User type: **External**. Fill in the app name and your email.
   - Under **Data access / Scopes**, add `https://www.googleapis.com/auth/gmail.readonly`.
   - Under **Audience / Test users**, add the Gmail address(es) you will sign in with.
4. **APIs & Services → Credentials → Create credentials → OAuth client ID**:
   - Application type: **Web application**
   - Authorized JavaScript origins: `https://gmail-transactions.vercel.app` and `http://localhost:5500`
   - Copy the **Client ID** (`…apps.googleusercontent.com`).
5. Paste it into `config.js`, or open the app and paste it under **Settings**.

While the app is in "Testing" mode, Google shows an "unverified app" warning. Click **Continue**, because it's your own app.

## Run

```powershell
$env:Path = "C:\Users\THINKPAD\AppData\Local\Programs\node-v26.13.1-win-x64;$env:Path"
node serve.js
```

Then open http://localhost:5500 and click **Connect Gmail**. Click **try it with sample data** to preview the app without signing in.

## Tuning

If some of your bank's emails are missed, or promotional emails show up, change the Gmail search under **Settings**.
For example, limit it to your banks' senders:

```
from:(alerts@hdfcbank.net OR credit_cards@icicibank.com OR donotreply@sbi.co.in) {debited credited spent}
```
