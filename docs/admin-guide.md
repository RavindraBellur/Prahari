# Prahari — install and first run

Two pages. If something here does not match what you see, tell us; the guide is
part of the product.

## 1. Before you start

| Need | Why |
|---|---|
| A Windows 10/11 PC, wired to the same switch as your devices | Wi-Fi hides half the devices from discovery |
| The PC on all day | it is the monitor; a sleeping PC sees nothing |
| Administrator rights, once | for the installer and the firewall rule |
| SNMP read-only community string of one managed switch, if you have one | unlocks port-level detail and bandwidth per device |

## 2. Install

1. Sign in to the Prahari portal and open **Download**. Copy **Prahari.exe** to the PC.
2. Double-click it. If Windows says *"Windows protected your PC"*: **More info -> Run anyway**, then allow the
   *"make changes"* prompt once.
3. Paste your **organisation key** (shown on the portal next to Download) and type this location's name.
4. Prahari moves to the background by itself (a scheduled task that starts at boot as SYSTEM, so nobody has to
   stay signed in) and puts a **Prahari** icon on the desktop. The location appears on the portal within a minute.

One Prahari per network. A site with no internet: skip step 3 and install the licence file we send you (the **Licence** step in section 4).

## 3. First start

Open the shortcut. The console prints a dashboard address and a first-run
password:

```
http://192.168.1.20:8777/
user      : admin
password  : (printed once)
```

Sign in and change the password.

## 4. The first scan

The console scans the subnet it is plugged into. Leave it five minutes, then:

1. **Devices** — everything found, with the evidence for each classification.
   Rename the ones that matter (reception printer, gate camera, accounts server).
2. **Settings > SNMP** — add the switch community string. Devices that answer
   SNMP gain vendor, model and port detail.
3. **Settings > Alerts** — email or Telegram. Send a test. An alert you have not
   tested is not an alert.
4. **Licence** — connected to the Prahari portal, the plan arrives by itself. A site without internet: open `/licence` on the dashboard and paste the licence file we sent.

## 5. Reading it day to day

- **Overview** — what is down now, what changed in the last hour.
- **Incidents** — one per problem, with a diagnosis and what to do next. Close it
  when it is fixed; it comes back if it recurs.
- **Bandwidth** — who is using the internet, if your router exports NetFlow or
  answers SNMP counters. Without either, it says so instead of guessing.
- **Reports** — CSV or PDF for the month.

## 6. When something looks wrong

| Symptom | First thing to check |
|---|---|
| A device shows down but is working | the device may block ping; add it to the exceptions, or trust the TCP fallback |
| Bandwidth shows nothing | router flow export is off and SNMP counters are not readable |
| No alerts arrive | Settings > Alerts > Send test; check spam, then the SMTP settings |
| Dashboard unreachable from a laptop | firewall rule for port 8777, and that the PC's network profile is *Private* |
| "Licence ended" | renew under Plan & billing on the portal (or paste the renewal file on `/licence`); watching known devices and alerts never stopped |
| Camera password check does nothing | it needs a private LAN address, and it is off until an administrator turns it on |

## 7. Backup and moving to a new PC

Settings > Backup writes one file with everything: devices, history, incidents,
settings and the licence. On the new PC, install, then Settings > Backup >
Restore. The licence moves with the backup unless it was bound to one machine.

## 8. Uninstall

Apps & Features > Prahari. Your data stays in `%USERPROFILE%\.prahari`; delete
that folder to remove the history as well.
