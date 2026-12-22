# Roadmap

Directions for NetHawk, roughly in order. Nothing here is a promise, and pull
requests that move any of it forward are welcome.

## Near term

* Live capture on a chosen interface, in addition to reading files.
* A detector for connections to addresses that were resolved for the first time.
* The issuer and the validity of certificates, read from the TLS handshake.
* A mode that prints one line for each host.

## Later

* Suricata EVE JSON and Zeek logs as extra input, so that NetHawk can set its own
  findings beside the signatures you already run.
* Findings kept from one capture to the next, to compare them over time.
* The scoring weights in a configuration file.

## Out of scope

* Anything that sends or injects traffic. NetHawk reads captures and
  reconstructs what happened, and it stays on that side of the line.
