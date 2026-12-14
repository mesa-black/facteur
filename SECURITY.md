# Reporting a vulnerability

A flaw in Facteur is reported in private, from the **Security** tab of this
repository: "Report a vulnerability". Only we see the report. We answer within
seven days, say what we fix and when, and credit you if you wish.

## What counts

Facteur reads files that arrive as mail attachments, from anyone who can send
mail to a domain. So what counts first is anything such a file could make it
do:

- read, fetch or reveal a file or an address other than the report itself
  (the XML is read by Go's encoding/xml, which never resolves external
  entities);
- make it run out of memory or time (a report is refused past 64 MB
  decompressed, archives included);
- make it print a verdict that is not what the reports say: a failure counted
  as a pass, a domain declared ready for `p=reject` or `enforce` when a report
  says otherwise.
