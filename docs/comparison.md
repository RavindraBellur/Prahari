# Choosing a network monitor — Prahari vs the usual options

Written to be fair. If one of these fits you better, buy it.

| | **Prahari** | **PRTG** | **Zabbix** | **Spreadsheet + ping** |
|---|---|---|---|---|
| Where it runs | one Windows PC on your LAN | Windows server, on-prem or hosted | Linux server | your laptop |
| Cloud account needed | no | optional | no | no |
| Agent on devices | no | no (SNMP/WMI) | optional | no |
| Setup time to first useful screen | under an hour | a day, plus sensor design | days, needs a Linux admin | an hour, then manual forever |
| Pricing model | per site, per year | per sensor (grows with devices) | free, your time is the cost | free, your time is the cost |
| Knows what a device *is* (camera, DVR, KOT printer, AP) | yes, with evidence | partially | no, you label it | no |
| Which switch port a device sits on | yes | partial, needs config | possible, needs work | no |
| Who is using the internet | yes, from NetFlow/SNMP | yes, extra sensor | with extra work | no |
| Alerts to email/Telegram/push | yes | yes | yes | no |
| SLA report as a PDF | yes | yes | custom | no |
| Multi-site roll-up | via the portal | yes | yes | no |
| Scale | ~100 sites, ~300 devices each | thousands of sensors | very large | small |
| Who fixes it when it breaks | us, on a support contract | Paessler | you | you |
| Honest published limits | `LIMITS.md`, shipped | docs | docs | none |

## Pick Prahari when

- You have 50-300 devices in one or a few offices, no Linux admin, and no budget
  for a monitoring platform.
- You want the answer to "which port is the bad camera on", not a graph of it.
- You want it on your own PC, with no cloud account and no subscription to a
  foreign service.
- You would rather pay once a year for something that works than build something
  that nearly works.

## Pick something else when

- You need thousands of sensors, clustering, or HA: **Zabbix** or **PRTG**.
- You need deep packet inspection, NetFlow analytics at scale, or application
  performance monitoring: neither of these, look at a dedicated NPM/APM tool.
- You need an agent-based endpoint inventory with patch management: that is a
  different product category.
- You have no managed switch and no SNMP anywhere: Prahari still monitors
  uptime and tells you what is on the network, but half its value needs SNMP.

## What Prahari deliberately does not do

No deep packet inspection, no packet capture of user traffic, no vendor APIs
(UniFi, Omada, Aruba Central), no SNMP SET. It watches and reports; it does not
change your network except through two fenced features you must switch on.
