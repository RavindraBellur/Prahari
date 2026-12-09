# Data processing agreement — Prahari

Between [COMPANY LEGAL NAME] ("Processor") and [CUSTOMER LEGAL NAME] ("Controller").
Effective [DATE].

> Template for a Managed service or any engagement where we can see the
> customer's console data. Have a lawyer review it. Where the customer runs the
> software entirely on their own hardware and we never access it, this agreement
> is not needed — say so in the order form instead.

## 1. Roles and scope

The Controller determines why the data is processed. The Processor handles it only
on documented instructions, which are: operating, supporting and reporting on the
Prahari console for the sites named in the order form.

## 2. What is processed

| Category | Examples | Purpose |
|---|---|---|
| Network device data | IP, MAC, vendor, hostname, open ports, uptime, latency, interface counters | discovery, monitoring, reporting |
| Incident records | what went down, when, what was tried | alerting and SLA reporting |
| Operator identifiers | name and email of the people who sign in | accountability for actions |
| Configuration text | switch/router configs, where backup is enabled | change detection |

No end-user content, no traffic payloads, no credentials of the Controller's
staff. Prahari does not capture packets and does not store device passwords.

## 3. Processor obligations

1. Process only as instructed, and tell the Controller if an instruction appears
   unlawful.
2. Confidentiality: named staff only, bound in writing, trained on this agreement.
3. Security: access control with two-factor authentication, encryption of data at
   rest and in transit, logging of access, and a documented patch routine.
4. Sub-processors: listed in Annex A. A new sub-processor is notified 15 days in
   advance and the Controller may object.
5. Assistance: reasonable help with the Controller's own obligations — access,
   correction, erasure requests, and security assessments.
6. Breach: notify the Controller within 72 hours of becoming aware, with what
   happened, what data, what was done, and what is recommended.
7. Return or deletion: on termination, return the data in an open format and
   delete what is not required by law, within 30 days, certified in writing.

## 4. Controller obligations

Provide lawful instructions, ensure it may share the data with the Processor, and
keep its own copies where it needs them.

## 5. International transfers

Data is processed in India. If a sub-processor outside India is used, it is named
in Annex A and the transfer is made under the Act's permitted mechanisms.

## 6. Audits

Once a year, on 30 days' notice, during business hours, at the Controller's cost,
without disrupting other customers. A recent security summary may be accepted
instead.

## 7. Liability and term

Liability follows the main agreement. This agreement runs while the service runs
and for as long as the Processor holds the data.

## Annex A — sub-processors

| Name | Purpose | Location |
|---|---|---|
| [HOSTING / PORTAL PROVIDER] | portal hosting | [REGION] |
| [EMAIL PROVIDER] | alert and support email | [REGION] |
| [BACKUP PROVIDER] | encrypted backups | [REGION] |
