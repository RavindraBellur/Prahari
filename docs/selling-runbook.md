# Selling runbook — from "yes" to an active plan

Internal. One page, so a bad day does not turn into a bad invoice.

## Every sale (customer on the portal — the normal case)

1. The customer registers on the portal (30-day trial starts by itself) and installs Prahari at each location.
2. They open **Plan & billing**, fill in billing details and press **Ask for an invoice**.
   You get an email "Prahari invoice request PR-…" with the bill-to details and the amount.
3. Raise the invoice in Zoho Books with that amount (+18% GST) and the reference PR-… in the notes.
4. When it is paid: portal -> **Registrations** -> the organisation -> **Licence** -> Active, monthly/yearly,
   *runs until* the paid-up date, locations = what they paid for, invoice number -> Save (emails the customer).
5. Their sites pick up the new plan with their next report (within a minute). Nothing to send.

## A site without internet (licence file)

```
python3 tools/make_licence.py issue --customer "Sunshine Hotels Pvt Ltd" --sites 1 --months 12 --id INV-0042
python3 tools/make_licence.py check licences/INV-0042.json
```

Email the file with the invoice. They paste it on the dashboard's `/licence` page, or run
`Prahari.exe --install-licence INV-0042.json`. To tie it to one PC, ask for `Prahari.exe --machine-id` first and
add `--machine <value>`.

The signing key is `~/.config/prahari-release/licence-signing-key.b64` on the publisher's Mac (and the portal's
LICENCE_KEY secret). Back it up offline. Anyone with it can make licences.

## Renewals

- The portal emails the customer 7 days and 1 day before the end, when it ends, and when the grace period is over.
- Registrations shows who is on trial, paying, ending soon, and who asked for an invoice.
- A late payer: their sites keep watching and alerting; scanning, portal reporting and updates pause after the
  7-day grace. Activating the plan turns everything back on with their next report.

## Refunds

As in /refunds on the portal: yearly plans refunded in full within 30 days of payment; after that, unused whole
months less one; monthly plans not refunded for a month that has started.
