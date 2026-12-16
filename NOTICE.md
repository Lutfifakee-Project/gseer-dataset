# NOTICE — gseer-dataset

Code license: MIT (see LICENSE).

Data licenses per source (also embedded in every pack manifest):

- IANA registries (IPv4 address space, IPv4/IPv6 special-purpose,
  service names & port numbers) and the IANA root zone (InterNIC mirror):
  IANA Data Terms of Use.
- Public Suffix List: Mozilla Public License 2.0 (canonical origin only —
  mirrors prohibited).
- DB-IP Country Lite: CC BY 4.0 (Contains data from DB-IP.com).
- RIR delegated-extended statistics: RIPE NCC / ARIN / APNIC / LACNIC
  public statistics.
- iptoasn.com TSV: free with attribution.
- RIPE RIS route-origin dumps: RIPE NCC public data.
- DNS observations: collected by the GSEER Dataset collector via ordinary
  rate-limited lookups of root-zone nameserver hostnames (self-collected,
  OC-1 D-5).
- web-fingerprint probe observations: GSEER observation policy
  (authorized scopes only) — internal-only, owner-curated target list
  (`config/fingerprint-targets.toml`, one authorization basis per target).
  Records of this source never enter public packs.

Pack provenance documents carry per-source fetch metadata (URLs, content
hashes, counts), never record data. Fixture data used by tests is labeled
`fixture` and never shipped as production data.
